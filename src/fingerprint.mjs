import { join } from 'node:path';
import { generateChallenges, loadDetector, parseNumbers } from 'lmfpd-sdk';
import {
  CODEX_RESPONSES_URL,
  CODEX_USER_AGENT,
  parseUpstreamError,
  readCodexCredentialsMap,
} from './degrade.mjs';
import { GuardError, isRecord, normalizeAccountKey, readJson, writeJsonAtomic } from './files.mjs';
import { listMagpieProviders } from './magpie-store.mjs';
import { loadBindings, recordEvent, syncEngineFromBindings } from './planner.mjs';
import { proxiedRequest } from './socks-fetch.mjs';

const VALID_EFFORTS = new Set(['low', 'medium', 'high']);

const fingerprintFile = (dataDir) => join(dataDir, 'fingerprint.json');
const detectorCacheFile = (dataDir) => join(dataDir, 'lmfpd-data.bin');

export async function loadFingerprintState(dataDir) {
  const raw = await readJson(fingerprintFile(dataDir), null);
  if (!isRecord(raw)) {
    return { version: 1, updatedAt: 0, accounts: {} };
  }
  return {
    version: 1,
    updatedAt: Number(raw.updatedAt) || 0,
    accounts: isRecord(raw.accounts) ? raw.accounts : {},
  };
}

export async function saveFingerprintState(dataDir, state) {
  const next = {
    version: 1,
    updatedAt: Date.now(),
    accounts: isRecord(state.accounts) ? state.accounts : {},
  };
  await writeJsonAtomic(fingerprintFile(dataDir), next);
  return next;
}

export function parseFingerprintSseResponse(body) {
  let servedModel = '';
  let echoedEffort = null;
  let responseStatus = '';
  let deltaText = '';
  let completedText = '';
  let streamError = '';
  let outputTokens = null;
  let reasoningTokens = null;

  for (const line of String(body ?? '').split(/\r?\n/)) {
    if (!line.startsWith('data:')) continue;
    const raw = line.slice(5).trim();
    if (!raw || raw === '[DONE]') continue;
    let ev;
    try {
      ev = JSON.parse(raw);
    } catch {
      continue;
    }
    if (isRecord(ev?.response)) {
      if (typeof ev.response.model === 'string' && ev.response.model) {
        servedModel = ev.response.model;
      }
      if (typeof ev.response.status === 'string' && ev.response.status) {
        responseStatus = ev.response.status;
      }
      if (ev.response.reasoning && typeof ev.response.reasoning.effort === 'string') {
        echoedEffort = ev.response.reasoning.effort;
      }
      if (isRecord(ev.response.error) && typeof ev.response.error.message === 'string') {
        streamError = ev.response.error.message;
      }
      if (isRecord(ev.response.usage)) {
        const outTok = Number(ev.response.usage.output_tokens);
        if (Number.isFinite(outTok)) outputTokens = outTok;
        const rTok = Number(ev.response.usage.output_tokens_details?.reasoning_tokens);
        if (Number.isFinite(rTok)) reasoningTokens = rTok;
      }
      if (Array.isArray(ev.response.output)) {
        const parts = [];
        for (const item of ev.response.output) {
          if (!isRecord(item) || !Array.isArray(item.content)) continue;
          for (const part of item.content) {
            if (isRecord(part) && typeof part.text === 'string') {
              parts.push(part.text);
            }
          }
        }
        if (parts.length > 0) completedText = parts.join('');
      }
    }
    if (ev?.type === 'response.output_text.delta' && typeof ev.delta === 'string') {
      deltaText += ev.delta;
    } else if (ev?.type === 'error' && typeof ev.message === 'string') {
      streamError = ev.message;
    }
  }

  return {
    servedModel,
    echoedEffort,
    responseStatus,
    text: (deltaText || completedText).trim(),
    streamError: streamError.slice(0, 240),
    outputTokens,
    reasoningTokens,
  };
}

function modelMatches(candidate, expected) {
  const c = String(candidate ?? '').trim().toLowerCase();
  const e = String(expected ?? '').trim().toLowerCase();
  if (!c || !e) return false;
  return c === e || c.startsWith(`${e}-`);
}

function formatProbPct(prob) {
  return typeof prob === 'number' && Number.isFinite(prob)
    ? `${(prob * 100).toFixed(1)}%`
    : '置信度未校准';
}

export function classifyFingerprintAnalysis(targetModel, servedModel, analysis) {
  if (servedModel && !modelMatches(servedModel, targetModel)) {
    return {
      status: 'mismatch',
      reason: `接口返回模型不匹配：期望 ${targetModel}，实际 served=${servedModel}`,
    };
  }
  const decision = String(analysis?.decision || 'unscorable');
  if (decision !== 'scored' && decision !== 'partial') {
    return {
      status: 'uncertain',
      reason: `样本不足或输出分布异常 (${decision})，建议稍后重试`,
    };
  }
  const pred = String(analysis.prediction || '');
  const predName = String(analysis.prediction_name || pred || '未知模型');
  const pct = formatProbPct(analysis.probability);
  const used = Number(analysis.used_outputs) || 0;

  if (modelMatches(pred, targetModel)) {
    return {
      status: 'matched',
      reason: `本地指纹吻合：Top-1 ${predName} (${pct}，${used}/3 有效样本)`,
    };
  }
  const weakEvidence = decision === 'partial'
    || (typeof analysis.probability === 'number' && analysis.probability < 0.6);
  if (weakEvidence) {
    return {
      status: 'uncertain',
      reason: `本地指纹未定论：Top-1 ${predName} (${pct}，${used}/3 有效样本)，置信度偏低建议复测`,
    };
  }
  return {
    status: 'mismatch',
    reason: `疑似换模/降智：期望 ${targetModel}，本地指纹指向 ${predName} (${pct}，${used}/3 有效样本)`,
  };
}

async function sendChallengeRequest({ port, accessToken, accountId, model, effort, prompt, fetcher }) {
  const headers = {
    authorization: `Bearer ${accessToken}`,
    'content-type': 'application/json',
    accept: 'text/event-stream',
    originator: 'codex_cli_rs',
    'user-agent': CODEX_USER_AGENT,
  };
  if (accountId) {
    headers['chatgpt-account-id'] = accountId;
  }
  const body = JSON.stringify({
    model,
    instructions: 'You are a helpful assistant.',
    input: [{ role: 'user', content: prompt }],
    reasoning: { effort },
    store: false,
    stream: true,
  });
  let lastError = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      return await fetcher(CODEX_RESPONSES_URL, {
        proxy: `socks5://127.0.0.1:${port}`,
        method: 'POST',
        headers,
        body,
        timeoutMs: 90000,
        maxBytes: 512 * 1024,
        truncateOnMaxBytes: true,
      });
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError;
}

export async function probeCodexAccountFingerprint({
  port,
  exitIp = '',
  model = 'gpt-6.3-astra',
  effort = 'low',
  accessToken,
  accountId = '',
  detector,
  challengeGenerator = generateChallenges,
  numberParser = parseNumbers,
  fetcher = proxiedRequest,
  onSampleProgress = () => {},
}) {
  const startedAt = Date.now();
  const targetModel = String(model || 'gpt-6.3-astra').trim() || 'gpt-6.3-astra';
  const chosenEffort = VALID_EFFORTS.has(String(effort || '').trim().toLowerCase())
    ? String(effort).trim().toLowerCase()
    : 'low';

  const baseRecord = {
    model: targetModel,
    effort: chosenEffort,
    servedModel: '',
    decision: '',
    prediction: '',
    predictionName: '',
    familyPrediction: '',
    familyPredictionName: '',
    probability: null,
    probabilityStatus: 'unavailable',
    evidenceInsufficient: false,
    evidenceLabel: '',
    topCandidates: [],
    usedOutputs: 0,
    sampleCounts: [],
    bankBuiltAt: detector?.builtAt || '',
    exitIp,
    port,
    totalMs: 0,
    checkedAt: Date.now(),
    status: 'error',
    reason: '',
  };

  if (!accessToken) {
    return {
      ...baseRecord,
      status: 'auth_error',
      reason: '未找到本地 OAuth 凭据，请先在 Magpie 登录该账号',
      totalMs: Date.now() - startedAt,
      checkedAt: Date.now(),
    };
  }

  const challenges = challengeGenerator(3);
  const outputs = [];
  const sampleCounts = [];
  let servedModel = '';
  let retriesLeft = 1;

  for (let i = 0; i < challenges.length; i++) {
    const challenge = challenges[i];
    onSampleProgress(i + 1, challenges.length);

    let res;
    try {
      res = await sendChallengeRequest({
        port,
        accessToken,
        accountId,
        model: targetModel,
        effort: chosenEffort,
        prompt: challenge.prompt,
        fetcher,
      });
    } catch (error) {
      return {
        ...baseRecord,
        servedModel,
        sampleCounts,
        status: 'error',
        reason: `代理连接失败 (${error instanceof Error ? error.message : '网络错误'})`,
        totalMs: Date.now() - startedAt,
        checkedAt: Date.now(),
      };
    }

    if (res.status === 401 || res.status === 403) {
      const err = parseUpstreamError(res.body);
      return {
        ...baseRecord,
        servedModel,
        sampleCounts,
        status: 'auth_error',
        reason: `账号认证失效 (HTTP ${res.status}${err.message ? `: ${err.message.slice(0, 120)}` : ''})`,
        totalMs: Date.now() - startedAt,
        checkedAt: Date.now(),
      };
    }

    if (res.status === 429) {
      const err = parseUpstreamError(res.body);
      return {
        ...baseRecord,
        servedModel,
        sampleCounts,
        status: 'rate_limited',
        reason: `额度不足或触发限流 (HTTP 429${err.message ? `: ${err.message.slice(0, 120)}` : ''})，请等待额度恢复后再测`,
        totalMs: Date.now() - startedAt,
        checkedAt: Date.now(),
      };
    }

    if (res.status < 200 || res.status >= 300) {
      const err = parseUpstreamError(res.body);
      return {
        ...baseRecord,
        servedModel,
        sampleCounts,
        status: 'error',
        reason: `上游返回 HTTP ${res.status}${err.message ? `: ${err.message.slice(0, 140)}` : ''}`,
        totalMs: Date.now() - startedAt,
        checkedAt: Date.now(),
      };
    }

    const parsed = parseFingerprintSseResponse(res.body);
    if (parsed.servedModel) servedModel = parsed.servedModel;
    if (parsed.streamError && !parsed.text) {
      const isQuota = /limit|quota|rate|429/i.test(parsed.streamError);
      return {
        ...baseRecord,
        servedModel,
        sampleCounts,
        status: isQuota ? 'rate_limited' : 'error',
        reason: isQuota ? `额度不足或触发限流 (${parsed.streamError})` : `上游流式报错 (${parsed.streamError})`,
        totalMs: Date.now() - startedAt,
        checkedAt: Date.now(),
      };
    }

    const nums = numberParser(parsed.text);
    const minNeeded = Math.max(80, Math.ceil(challenge.expected_count * 0.55));
    if (nums.length < minNeeded && retriesLeft > 0) {
      retriesLeft -= 1;
      const [replacement] = challengeGenerator(1);
      if (replacement) {
        challenges[i] = replacement;
        i -= 1;
        continue;
      }
    }

    sampleCounts.push(nums.length);
    outputs.push({
      text: parsed.text,
      expected_count: challenge.expected_count,
    });
  }

  const analysis = detector.analyze(outputs, { strict: false });
  const verdict = classifyFingerprintAnalysis(targetModel, servedModel, analysis);
  const topCandidates = (analysis.results || []).slice(0, 5).map((r) => ({
    model: r.model,
    displayName: r.display_name || r.model,
    family: r.family || '',
    score: Number((Number(r.score) || 0).toFixed(4)),
    probability: typeof r.probability === 'number' && Number.isFinite(r.probability)
      ? Number(r.probability.toFixed(4))
      : null,
  }));

  return {
    ...baseRecord,
    servedModel,
    decision: String(analysis.decision || ''),
    prediction: String(analysis.prediction || ''),
    predictionName: String(analysis.prediction_name || analysis.prediction || ''),
    familyPrediction: String(analysis.family_prediction || ''),
    familyPredictionName: String(analysis.family_prediction_name || analysis.family_prediction || ''),
    probability: typeof analysis.probability === 'number' && Number.isFinite(analysis.probability)
      ? Number(analysis.probability.toFixed(4))
      : null,
    probabilityStatus: String(analysis.probability_status || 'unavailable'),
    evidenceInsufficient: Boolean(analysis.evidence?.insufficient),
    evidenceLabel: String(analysis.evidence?.label || ''),
    topCandidates,
    usedOutputs: Number(analysis.used_outputs) || 0,
    sampleCounts,
    status: verdict.status,
    reason: verdict.reason,
    totalMs: Date.now() - startedAt,
    checkedAt: Date.now(),
  };
}

export async function runFingerprintCheck({
  magpieDir,
  dataDir,
  config,
  engine = null,
  accountKey = '',
  model = '',
  effort = 'low',
  onProgress = () => {},
  detectorLoader = null,
  challengeGenerator = generateChallenges,
  numberParser = parseNumbers,
  fetcher = proxiedRequest,
  includeLiveCodex = true,
  codexHome = '',
}) {
  const filterKey = normalizeAccountKey(accountKey);
  if (!filterKey) {
    throw new GuardError('深度指纹复核仅支持手动指定单个账号执行，请先选择一个已绑定账号。');
  }

  const targetModel = String(model || config.degradeCheckModel || 'gpt-6.3-astra').trim() || 'gpt-6.3-astra';
  const chosenEffort = VALID_EFFORTS.has(String(effort || '').trim().toLowerCase())
    ? String(effort).trim().toLowerCase()
    : 'low';

  const [providers, bindingsStore, state, credsMap] = await Promise.all([
    listMagpieProviders(magpieDir, config),
    loadBindings(dataDir),
    loadFingerprintState(dataDir),
    readCodexCredentialsMap(magpieDir, { includeLiveCodex, codexHome }),
  ]);

  const codexProvider = providers.find((p) => p.id === 'codex');
  const codexBindings = bindingsStore.bindings.codex || {};
  const binding = codexBindings[filterKey];
  if (!binding) {
    throw new GuardError(`账号 ${accountKey} 尚未绑定独立出口端口，请先绑定后再执行深度指纹复核。`);
  }

  const accInfo = codexProvider?.accounts?.find((a) => a.accountKey === filterKey) || null;
  const label = accInfo?.label || filterKey;

  if (!state.accounts.codex || !isRecord(state.accounts.codex)) {
    state.accounts.codex = {};
  }

  const offUntilMs = accInfo?.offUntil ? Date.parse(accInfo.offUntil) : 0;
  if (Number.isFinite(offUntilMs) && offUntilMs > Date.now()) {
    const record = {
      model: targetModel,
      effort: chosenEffort,
      servedModel: '',
      decision: '',
      prediction: '',
      predictionName: '',
      familyPrediction: '',
      familyPredictionName: '',
      probability: null,
      probabilityStatus: 'unavailable',
      evidenceInsufficient: false,
      evidenceLabel: '',
      topCandidates: [],
      usedOutputs: 0,
      sampleCounts: [],
      bankBuiltAt: '',
      exitIp: binding.exitIp || '',
      port: binding.port,
      totalMs: 0,
      checkedAt: Date.now(),
      status: 'rate_limited',
      reason: `账号额度冷却中（恢复时间 ${new Date(offUntilMs).toLocaleString('zh-CN', { hour12: false })}），暂跳过指纹复核`,
    };
    state.accounts.codex[filterKey] = record;
    await saveFingerprintState(dataDir, state);
    return { accountKey: filterKey, label, result: record };
  }

  if (engine && !engine.running) {
    await syncEngineFromBindings({ dataDir, config, engine, bindingsStore });
  }

  onProgress({ done: 0, total: 3, nodeName: `${label} (加载本地指纹库)` });
  const detector = detectorLoader
    ? await detectorLoader()
    : await loadDetector({ cache: detectorCacheFile(dataDir) });

  const cred = credsMap.get(filterKey);
  const record = await probeCodexAccountFingerprint({
    port: binding.port,
    exitIp: binding.exitIp || '',
    model: targetModel,
    effort: chosenEffort,
    accessToken: cred?.accessToken || '',
    accountId: cred?.accountId || '',
    detector,
    challengeGenerator,
    numberParser,
    fetcher,
    onSampleProgress: (done, total) => {
      onProgress({ done: done - 1, total, nodeName: `${label} 样本 ${done}/${total}` });
    },
  });

  onProgress({ done: 3, total: 3, nodeName: label });

  state.accounts.codex[filterKey] = record;
  await saveFingerprintState(dataDir, state);

  await recordEvent(dataDir, {
    type: record.status === 'mismatch' ? 'FINGERPRINT_MISMATCH' : 'FINGERPRINT_CHECK',
    providerId: 'codex',
    accountKey: filterKey,
    port: binding.port,
    exitIp: binding.exitIp || '',
    detail: `手动本地指纹复核 ${label} (:${binding.port}, effort=${chosenEffort}): ${record.reason}`,
  });

  return { accountKey: filterKey, label, result: record };
}
