import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { isRecord, normalizeAccountKey, readJson, writeJsonAtomic } from './files.mjs';
import { listMagpieProviders } from './magpie-store.mjs';
import { loadBindings, recordEvent, syncEngineFromBindings } from './planner.mjs';
import { proxiedRequest } from './socks-fetch.mjs';

export const CODEX_RESPONSES_URL = 'https://chatgpt.com/backend-api/codex/responses';
const CODEX_PLATFORM_TAG = process.platform === 'win32'
  ? 'Windows 10.0'
  : process.platform === 'darwin'
    ? 'macOS'
    : 'Linux';
const CODEX_ARCH_TAG = process.arch === 'arm64' ? 'aarch64' : 'x86_64';
export const CODEX_USER_AGENT = `codex_cli_rs/0.179.0 (${CODEX_PLATFORM_TAG}; ${CODEX_ARCH_TAG})`;

const degradeFile = (dataDir) => join(dataDir, 'degrade.json');

function decodeJwtPayload(jwt) {
  if (typeof jwt !== 'string') return null;
  const parts = jwt.split('.');
  if (parts.length < 2) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function jwtExpiryMs(jwt) {
  const payload = decodeJwtPayload(jwt);
  const exp = Number(payload?.exp);
  return Number.isFinite(exp) && exp > 0 ? exp * 1000 : 0;
}

function formatCodexUser(email, plan) {
  const cleanEmail = String(email ?? '').trim();
  const lowerPlan = String(plan ?? '').trim().toLowerCase();
  if (!cleanEmail) return '';
  if (lowerPlan === 'team') return `${cleanEmail} · Team`;
  if (lowerPlan === 'business') return `${cleanEmail} · Business`;
  if (lowerPlan === 'enterprise') return `${cleanEmail} · Enterprise`;
  if (lowerPlan === 'edu') return `${cleanEmail} · Edu`;
  return cleanEmail;
}

export async function loadDegradeState(dataDir) {
  const saved = await readJson(degradeFile(dataDir), null);
  if (!isRecord(saved) || !isRecord(saved.accounts)) {
    return { version: 1, updatedAt: 0, lastRunAt: 0, accounts: {} };
  }
  return {
    version: 1,
    updatedAt: Number(saved.updatedAt) || 0,
    lastRunAt: Number(saved.lastRunAt) || 0,
    accounts: saved.accounts,
  };
}

export async function saveDegradeState(dataDir, state) {
  const next = {
    version: 1,
    updatedAt: Date.now(),
    lastRunAt: Number(state.lastRunAt) || Date.now(),
    accounts: isRecord(state.accounts) ? state.accounts : {},
  };
  await writeJsonAtomic(degradeFile(dataDir), next);
  return next;
}

export async function readCodexCredentialsMap(magpieDir, options = {}) {
  const creds = new Map();
  const register = (accountKey, tokens) => {
    const key = normalizeAccountKey(accountKey);
    if (!key || !isRecord(tokens)) return;
    const accessToken = typeof tokens.access_token === 'string' ? tokens.access_token.trim() : '';
    const accountId = typeof tokens.account_id === 'string' ? tokens.account_id.trim() : '';
    if (!accessToken) return;
    const expMs = jwtExpiryMs(accessToken);
    const prev = creds.get(key);
    if (!prev || (expMs > 0 && expMs > prev.expMs)) {
      creds.set(key, { accessToken, accountId, expMs });
    }
  };

  const loginsPath = join(magpieDir, 'logins.json');
  const rawLogins = await readJson(loginsPath, []);
  if (Array.isArray(rawLogins)) {
    for (const entry of rawLogins) {
      if (!isRecord(entry) || entry.hidden) continue;
      const pid = String(entry.agent || '').replace(/^plugin:/, '').trim().toLowerCase();
      if (pid !== 'codex' || typeof entry.user !== 'string') continue;
      register(entry.user, entry.auth?.tokens);
    }
  }

  const includeLiveCodex = options.includeLiveCodex !== false;
  if (includeLiveCodex) {
    const codexHome = options.codexHome || process.env.CODEX_HOME || join(homedir(), '.codex');
    const authPath = join(codexHome, 'auth.json');
    if (existsSync(authPath)) {
      const authData = await readJson(authPath, null);
      const tokens = isRecord(authData?.tokens) ? authData.tokens : null;
      if (tokens?.access_token) {
        const claims = decodeJwtPayload(tokens.id_token);
        const authClaims = isRecord(claims?.['https://api.openai.com/auth']) ? claims['https://api.openai.com/auth'] : {};
        const email = typeof claims?.email === 'string' ? claims.email : '';
        const plan = typeof authClaims.chatgpt_plan_type === 'string' ? authClaims.chatgpt_plan_type : '';
        const user = formatCodexUser(email, plan) || (typeof tokens.account_id === 'string' ? tokens.account_id : '');
        if (user) register(user, tokens);
      }
    }
  }

  return creds;
}

export function parseCodexSseResponse(body) {
  let servedModel = '';
  let echoedEffort = null;
  let responseStatus = '';
  let text = '';
  let reasoningTokens = null;
  let outputTokens = null;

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
      if (isRecord(ev.response.usage)) {
        const outTok = Number(ev.response.usage.output_tokens);
        if (Number.isFinite(outTok)) outputTokens = outTok;
        const rTok = Number(ev.response.usage.output_tokens_details?.reasoning_tokens);
        if (Number.isFinite(rTok)) reasoningTokens = rTok;
      }
    }
    if (ev?.type === 'response.output_text.delta' && typeof ev.delta === 'string') {
      text += ev.delta;
    }
  }

  return {
    servedModel,
    echoedEffort,
    responseStatus,
    text: text.trim().slice(0, 80),
    reasoningTokens,
    outputTokens,
  };
}

export function parseUpstreamError(body) {
  const raw = String(body ?? '').trim();
  let message = '';
  let code = '';
  let param = '';
  try {
    const parsed = JSON.parse(raw);
    const err = isRecord(parsed?.error) ? parsed.error : parsed;
    if (typeof err?.message === 'string') message = err.message;
    if (typeof err?.code === 'string') code = err.code;
    if (typeof err?.param === 'string') param = err.param;
    if (!message && typeof parsed?.detail === 'string') message = parsed.detail;
  } catch {
    message = raw.slice(0, 240);
  }
  const modelMatch = /with the '([^']+)' model/i.exec(message);
  return {
    message: message.slice(0, 280),
    code,
    param,
    mentionedModel: modelMatch ? modelMatch[1] : '',
  };
}

function modelMatchesExpected(served, expected) {
  const s = String(served ?? '').trim().toLowerCase();
  const e = String(expected ?? '').trim().toLowerCase();
  if (!s || !e) return true;
  return s === e || s.startsWith(`${e}-`);
}

function isNoneRejectTarget(model) {
  return /^gpt-6\.(2|3)-astra$/i.test(String(model ?? '').trim());
}

async function sendCodexProbeRequest({ port, accessToken, accountId, model, effort, fetcher }) {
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
    instructions: 'You are a concise assistant.',
    input: [{ role: 'user', content: 'Reply with OK.' }],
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
        timeoutMs: 25000,
        maxBytes: 131072,
        truncateOnMaxBytes: true,
      });
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError;
}

export async function probeCodexAccountDegrade({
  port,
  exitIp = '',
  model = 'gpt-6.3-astra',
  accessToken,
  accountId = '',
  fetcher = proxiedRequest,
}) {
  const startedAt = Date.now();
  const targetModel = String(model || 'gpt-6.3-astra').trim();
  const baseRecord = {
    model: targetModel,
    servedModel: '',
    effortProbe: '',
    noneRejectGuard: 'skipped',
    httpStatus: 0,
    totalMs: 0,
    exitIp,
    port,
    checkedAt: startedAt,
  };

  if (isNoneRejectTarget(targetModel)) {
    let noneRes;
    try {
      noneRes = await sendCodexProbeRequest({
        port,
        accessToken,
        accountId,
        model: targetModel,
        effort: 'none',
        fetcher,
      });
    } catch (error) {
      return {
        ...baseRecord,
        status: 'error',
        totalMs: Date.now() - startedAt,
        checkedAt: Date.now(),
        reason: `代理或网络异常：${error instanceof Error ? error.message : String(error)}`,
      };
    }

    if (noneRes.status === 401 || noneRes.status === 403) {
      const err = parseUpstreamError(noneRes.body);
      return {
        ...baseRecord,
        status: 'auth_error',
        httpStatus: noneRes.status,
        totalMs: Date.now() - startedAt,
        checkedAt: Date.now(),
        reason: `登录态无效或已吊销 (HTTP ${noneRes.status})${err.message ? `：${err.message}` : ''}`,
      };
    }

    if (noneRes.status === 429) {
      return {
        ...baseRecord,
        status: 'rate_limited',
        httpStatus: 429,
        totalMs: Date.now() - startedAt,
        checkedAt: Date.now(),
        reason: '触发限流或额度耗尽 (HTTP 429)，已跳过本次降智检测',
      };
    }

    if (noneRes.status === 200) {
      const sse = parseCodexSseResponse(noneRes.body);
      return {
        ...baseRecord,
        status: 'degraded',
        servedModel: sse.servedModel || '',
        noneRejectGuard: 'accepted_unexpectedly',
        httpStatus: 200,
        totalMs: Date.now() - startedAt,
        checkedAt: Date.now(),
        reason: `疑似降智：${targetModel} 正常应拒绝 effort=none，但上游返回 200${sse.servedModel ? `（served: ${sse.servedModel}）` : ''}`,
      };
    }

    if (noneRes.status === 400) {
      const err = parseUpstreamError(noneRes.body);
      if (err.mentionedModel && !modelMatchesExpected(err.mentionedModel, targetModel)) {
        return {
          ...baseRecord,
          status: 'degraded',
          servedModel: err.mentionedModel,
          noneRejectGuard: 'wrong_model_in_error',
          httpStatus: 400,
          totalMs: Date.now() - startedAt,
          checkedAt: Date.now(),
          reason: `疑似降智：拒绝 effort=none 时报错指向 ${err.mentionedModel} 而非 ${targetModel}`,
        };
      }
      baseRecord.noneRejectGuard = 'rejected_as_expected';
    } else {
      const err = parseUpstreamError(noneRes.body);
      return {
        ...baseRecord,
        status: 'error',
        httpStatus: noneRes.status,
        totalMs: Date.now() - startedAt,
        checkedAt: Date.now(),
        reason: `上游返回异常状态 HTTP ${noneRes.status}${err.message ? `：${err.message}` : ''}`,
      };
    }
  }

  let disabledRes;
  try {
    disabledRes = await sendCodexProbeRequest({
      port,
      accessToken,
      accountId,
      model: targetModel,
      effort: 'disabled',
      fetcher,
    });
  } catch (error) {
    return {
      ...baseRecord,
      status: 'error',
      totalMs: Date.now() - startedAt,
      checkedAt: Date.now(),
      reason: `代理或网络异常：${error instanceof Error ? error.message : String(error)}`,
    };
  }

  if (disabledRes.status === 401 || disabledRes.status === 403) {
    const err = parseUpstreamError(disabledRes.body);
    return {
      ...baseRecord,
      status: 'auth_error',
      httpStatus: disabledRes.status,
      totalMs: Date.now() - startedAt,
      checkedAt: Date.now(),
      reason: `登录态无效或已吊销 (HTTP ${disabledRes.status})${err.message ? `：${err.message}` : ''}`,
    };
  }

  if (disabledRes.status === 429) {
    return {
      ...baseRecord,
      status: 'rate_limited',
      httpStatus: 429,
      totalMs: Date.now() - startedAt,
      checkedAt: Date.now(),
      reason: '触发限流或额度耗尽 (HTTP 429)，已跳过本次降智检测',
    };
  }

  if (disabledRes.status === 400) {
    const err = parseUpstreamError(disabledRes.body);
    const rejectedEffort = err.param === 'reasoning.effort'
      || /reasoning\.effort|unsupported_value|invalid_value|disabled/i.test(`${err.code} ${err.message}`);
    if (rejectedEffort) {
      return {
        ...baseRecord,
        status: 'degraded',
        servedModel: err.mentionedModel || '',
        effortProbe: 'rejected',
        httpStatus: 400,
        totalMs: Date.now() - startedAt,
        checkedAt: Date.now(),
        reason: `疑似降智：上游拒绝了 effort=disabled（${err.message || 'HTTP 400'}）`,
      };
    }
    return {
      ...baseRecord,
      status: 'error',
      httpStatus: 400,
      totalMs: Date.now() - startedAt,
      checkedAt: Date.now(),
      reason: `上游返回 HTTP 400：${err.message || '请求参数错误'}`,
    };
  }

  if (disabledRes.status === 200) {
    const sse = parseCodexSseResponse(disabledRes.body);
    if (sse.servedModel && !modelMatchesExpected(sse.servedModel, targetModel)) {
      return {
        ...baseRecord,
        status: 'degraded',
        servedModel: sse.servedModel,
        effortProbe: 'model_mismatch',
        httpStatus: 200,
        totalMs: Date.now() - startedAt,
        checkedAt: Date.now(),
        reason: `疑似降智：请求 ${targetModel} 实际返回 ${sse.servedModel}`,
      };
    }
    const detail = baseRecord.noneRejectGuard === 'rejected_as_expected'
      ? `served=${sse.servedModel || targetModel}，接受 effort=disabled 且拒绝 effort=none`
      : `served=${sse.servedModel || targetModel}，接受 effort=disabled`;
    return {
      ...baseRecord,
      status: 'normal',
      servedModel: sse.servedModel || targetModel,
      effortProbe: sse.echoedEffort === 'disabled' ? 'accepted' : `echoed:${sse.echoedEffort || 'unknown'}`,
      httpStatus: 200,
      totalMs: Date.now() - startedAt,
      checkedAt: Date.now(),
      reason: `未降智（${detail}）`,
    };
  }

  const err = parseUpstreamError(disabledRes.body);
  return {
    ...baseRecord,
    status: 'error',
    httpStatus: disabledRes.status,
    totalMs: Date.now() - startedAt,
    checkedAt: Date.now(),
    reason: `上游返回 HTTP ${disabledRes.status}${err.message ? `：${err.message}` : ''}`,
  };
}

export async function runDegradeCheck({
  magpieDir,
  dataDir,
  config,
  engine,
  accountKey = '',
  onProgress,
  fetcher = proxiedRequest,
  includeLiveCodex,
  codexHome,
}) {
  const targetKey = accountKey ? normalizeAccountKey(accountKey) : '';
  const [providers, bindingsStore, state, credsMap] = await Promise.all([
    listMagpieProviders(magpieDir, config, includeLiveCodex === undefined ? {} : { includeLiveCodex }),
    loadBindings(dataDir),
    loadDegradeState(dataDir),
    readCodexCredentialsMap(magpieDir, { includeLiveCodex, codexHome }),
  ]);

  const codexProvider = providers.find((p) => p.id === 'codex');
  const boundMap = bindingsStore.bindings?.codex || {};
  const accounts = (codexProvider?.accounts || []).filter((acc) => {
    if (acc.kind !== 'login') return false;
    if (targetKey && acc.accountKey !== targetKey) return false;
    return true;
  });

  if (accounts.length === 0) {
    return { checked: 0, results: [], state };
  }

  const hasAnyBound = accounts.some((acc) => Boolean(boundMap[acc.accountKey]?.port));
  if (hasAnyBound && engine && !engine.running) {
    await syncEngineFromBindings({ dataDir, config, engine, bindingsStore });
  }

  if (!isRecord(state.accounts.codex)) {
    state.accounts.codex = {};
  }

  const model = String(config.degradeCheckModel || 'gpt-6.3-astra').trim() || 'gpt-6.3-astra';
  const results = [];
  const total = accounts.length;
  let done = 0;

  for (const acc of accounts) {
    onProgress?.({ done, total, nodeName: acc.label });
    const binding = boundMap[acc.accountKey] || null;
    const now = Date.now();
    let record;

    if (!binding?.port) {
      record = {
        status: 'skipped',
        model,
        servedModel: '',
        effortProbe: '',
        noneRejectGuard: 'skipped',
        httpStatus: 0,
        totalMs: 0,
        exitIp: '',
        port: 0,
        checkedAt: now,
        reason: '尚未绑定独立出口端口，跳过降智检测',
      };
    } else if (!targetKey && (acc.paused || acc.on === false)) {
      record = {
        status: 'skipped',
        model,
        servedModel: '',
        effortProbe: '',
        noneRejectGuard: 'skipped',
        httpStatus: 0,
        totalMs: 0,
        exitIp: binding.exitIp || '',
        port: binding.port,
        checkedAt: now,
        reason: '账号未勾选或已暂停，定时检测自动跳过',
      };
    } else if (acc.offUntil && Date.parse(acc.offUntil) > now) {
      record = {
        status: 'rate_limited',
        model,
        servedModel: '',
        effortProbe: '',
        noneRejectGuard: 'skipped',
        httpStatus: 0,
        totalMs: 0,
        exitIp: binding.exitIp || '',
        port: binding.port,
        checkedAt: now,
        reason: '账号正处于额度冷却期，自动跳过',
      };
    } else {
      const cred = credsMap.get(acc.accountKey);
      if (!cred?.accessToken) {
        record = {
          status: 'auth_error',
          model,
          servedModel: '',
          effortProbe: '',
          noneRejectGuard: 'skipped',
          httpStatus: 0,
          totalMs: 0,
          exitIp: binding.exitIp || '',
          port: binding.port,
          checkedAt: now,
          reason: '未找到本地登录令牌，请在 Magpie 中重新登录',
        };
      } else if (cred.expMs > 0 && cred.expMs < now - 30000) {
        record = {
          status: 'auth_error',
          model,
          servedModel: '',
          effortProbe: '',
          noneRejectGuard: 'skipped',
          httpStatus: 0,
          totalMs: 0,
          exitIp: binding.exitIp || '',
          port: binding.port,
          checkedAt: now,
          reason: '本地访问令牌已过期，请刷新额度或重新登录',
        };
      } else {
        record = await probeCodexAccountDegrade({
          port: binding.port,
          exitIp: binding.exitIp || '',
          model,
          accessToken: cred.accessToken,
          accountId: cred.accountId,
          fetcher,
        });
      }
    }

    state.accounts.codex[acc.accountKey] = record;
    results.push({
      providerId: 'codex',
      accountKey: acc.accountKey,
      label: acc.label,
      ...record,
    });

    if (record.status === 'degraded') {
      await recordEvent(dataDir, {
        type: 'DEGRADE_ALERT',
        providerId: 'codex',
        accountKey: acc.accountKey,
        port: record.port,
        exitIp: record.exitIp,
        detail: `${acc.label} (${record.exitIp || '-'}) ${record.reason}`,
      });
    } else if (record.status === 'auth_error') {
      await recordEvent(dataDir, {
        type: 'DEGRADE_AUTH',
        providerId: 'codex',
        accountKey: acc.accountKey,
        port: record.port,
        exitIp: record.exitIp,
        detail: `${acc.label} ${record.reason}`,
      });
    }

    done += 1;
    onProgress?.({ done, total, nodeName: acc.label });
  }

  const validKeys = new Set((codexProvider?.accounts || []).map((a) => a.accountKey));
  for (const existingKey of Object.keys(state.accounts.codex)) {
    if (!validKeys.has(existingKey)) {
      delete state.accounts.codex[existingKey];
    }
  }

  state.lastRunAt = Date.now();
  const savedState = await saveDegradeState(dataDir, state);

  const counts = { normal: 0, degraded: 0, auth_error: 0, rate_limited: 0, error: 0, skipped: 0 };
  for (const r of results) {
    if (r.status in counts) counts[r.status] += 1;
  }
  await recordEvent(dataDir, {
    type: 'DEGRADE_CHECK',
    detail: `模型降智检测 (${model}) 完成 ${results.length} 个账号：未降智 ${counts.normal}、疑似降智 ${counts.degraded}、认证异常 ${counts.auth_error}、限流/冷却 ${counts.rate_limited}、异常/跳过 ${counts.error + counts.skipped}`,
  });

  return { checked: results.length, counts, results, state: savedState };
}
