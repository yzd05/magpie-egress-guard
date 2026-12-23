import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { loadConfig } from '../src/config.mjs';
import { probeCodexAccountFingerprint, runFingerprintCheck } from '../src/fingerprint.mjs';
import { saveBindings } from '../src/planner.mjs';

function makeJwt(payload) {
  const head = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${head}.${body}.sig`;
}

function makeNumberSse(model, count) {
  const text = Array.from({ length: count }, (_, i) => ((i * 19 + 7) % 355) + 1).join(', ');
  return [
    'event: response.created',
    `data: ${JSON.stringify({ type: 'response.created', response: { model, status: 'in_progress' } })}`,
    '',
    'event: response.output_text.delta',
    `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: text })}`,
    '',
    'event: response.completed',
    `data: ${JSON.stringify({ type: 'response.completed', response: { model, status: 'completed' } })}`,
    '',
  ].join('\n');
}

function makeFakeChallenges(count) {
  return Array.from({ length: count }, (_, i) => ({
    id: `c-${i + 1}`,
    expected_count: 300 + i,
    prompt: `Pick ${300 + i} integers from 1 to 355.`,
  }));
}

test('probeCodexAccountFingerprint detects matched, mismatch, and fast-aborts on HTTP 429', async () => {
  const matchedDetector = {
    builtAt: '2026-12-22T00:00:00Z',
    analyze: () => ({
      decision: 'scored',
      prediction: 'gpt-6.3-astra',
      prediction_name: 'GPT-6.3 Astra',
      family_prediction: 'gpt',
      family_prediction_name: 'GPT',
      probability: 0.91,
      probability_status: 'reference_calibrated',
      used_outputs: 3,
      evidence: { insufficient: false, label: 'strong' },
      results: [
        { model: 'gpt-6.3-astra', display_name: 'GPT-6.3 Astra', family: 'gpt', score: 0.95, probability: 0.91 },
        { model: 'gpt-6.2-astra', display_name: 'GPT-6.2 Astra', family: 'gpt', score: 0.41, probability: 0.06 },
      ],
    }),
  };

  let matchedCalls = 0;
  const matched = await probeCodexAccountFingerprint({
    port: 35705,
    exitIp: '198.51.100.50',
    model: 'gpt-6.3-astra',
    effort: 'low',
    accessToken: 'tok-ok',
    detector: matchedDetector,
    challengeGenerator: makeFakeChallenges,
    fetcher: async (_url, opts) => {
      matchedCalls += 1;
      assert.equal(opts.proxy, 'socks5://127.0.0.1:35705');
      return { status: 200, body: makeNumberSse('gpt-6.3-astra', 300) };
    },
  });
  assert.equal(matchedCalls, 3);
  assert.equal(matched.status, 'matched');
  assert.equal(matched.prediction, 'gpt-6.3-astra');
  assert.equal(matched.topCandidates.length, 2);

  const mismatchDetector = {
    builtAt: '2026-12-22T00:00:00Z',
    analyze: () => ({
      decision: 'scored',
      prediction: 'gpt-6-luna',
      prediction_name: 'GPT-6 Luna',
      family_prediction: 'gpt',
      family_prediction_name: 'GPT',
      probability: 0.87,
      probability_status: 'reference_calibrated',
      used_outputs: 3,
      evidence: { insufficient: true, label: 'Calibrated ranking' },
      results: [
        { model: 'gpt-6-luna', display_name: 'GPT-6 Luna', family: 'gpt', score: 0.92, probability: 0.87 },
        { model: 'gpt-6.3-astra', display_name: 'GPT-6.3 Astra', family: 'gpt', score: 0.25, probability: 0.05 },
      ],
    }),
  };

  const mismatch = await probeCodexAccountFingerprint({
    port: 35706,
    exitIp: '203.0.113.60',
    model: 'gpt-6.3-astra',
    accessToken: 'tok-mis',
    detector: mismatchDetector,
    challengeGenerator: makeFakeChallenges,
    fetcher: async () => ({ status: 200, body: makeNumberSse('gpt-6.3-astra', 300) }),
  });
  assert.equal(mismatch.status, 'mismatch');
  assert.equal(mismatch.prediction, 'gpt-6-luna');

  let callsOn429 = 0;
  const limited = await probeCodexAccountFingerprint({
    port: 35707,
    exitIp: '192.0.2.70',
    model: 'gpt-6.3-astra',
    accessToken: 'tok-429',
    detector: matchedDetector,
    challengeGenerator: makeFakeChallenges,
    fetcher: async () => {
      callsOn429 += 1;
      return { status: 429, body: JSON.stringify({ error: { message: 'usage limit reached' } }) };
    },
  });
  assert.equal(callsOn429, 1);
  assert.equal(limited.status, 'rate_limited');
});

test('runFingerprintCheck requires explicit accountKey, skips cooled accounts, and persists zero secrets', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'egress-fp-'));
  const dataDir = join(dir, 'egress-guard');
  const secretToken = makeJwt({ exp: Math.floor(Date.now() / 1000) + 3600, sub: 'user-fp' });
  try {
    await writeFile(
      join(dir, 'logins.json'),
      JSON.stringify([
        {
          id: 'a1',
          agent: 'codex',
          user: 'Alice@Example.com · Team',
          plan: 'team',
          on: true,
          auth: { tokens: { access_token: secretToken, account_id: 'org-1' } },
        },
        {
          id: 'a2',
          agent: 'codex',
          user: 'Bob@Example.com',
          plan: 'plus',
          on: true,
          offUntil: new Date(Date.now() + 3600_000).toISOString(),
          auth: { tokens: { access_token: secretToken, account_id: 'org-2' } },
        },
      ]),
    );
    await writeFile(join(dir, 'providers.json'), JSON.stringify({ providers: [{ id: 'codex', accountProxies: {} }] }));
    await saveBindings(dataDir, {
      version: 1,
      bindings: {
        codex: {
          'alice@example.com · team': { port: 35705, exitIp: '198.51.100.50', pinnedCountry: 'TH', activeNode: 'th-1', backupNodes: [] },
          'bob@example.com': { port: 35706, exitIp: '203.0.113.60', pinnedCountry: 'KR', activeNode: 'kr-1', backupNodes: [] },
        },
      },
    });
    const config = await loadConfig(dataDir);

    await assert.rejects(
      () => runFingerprintCheck({ magpieDir: dir, dataDir, config, accountKey: '' }),
      /手动指定单个账号/,
    );

    const cooled = await runFingerprintCheck({
      magpieDir: dir,
      dataDir,
      config,
      accountKey: 'bob@example.com',
      includeLiveCodex: false,
    });
    assert.equal(cooled.result.status, 'rate_limited');

    const ok = await runFingerprintCheck({
      magpieDir: dir,
      dataDir,
      config,
      engine: { running: true },
      accountKey: 'Alice@Example.com · Team',
      effort: 'low',
      includeLiveCodex: false,
      challengeGenerator: makeFakeChallenges,
      detectorLoader: async () => ({
        builtAt: '2026-12-22T00:00:00Z',
        analyze: () => ({
          decision: 'scored',
          prediction: 'gpt-6.3-astra',
          prediction_name: 'GPT-6.3 Astra',
          family_prediction: 'gpt',
          family_prediction_name: 'GPT',
          probability: 0.94,
          probability_status: 'reference_calibrated',
          used_outputs: 3,
          evidence: { insufficient: false, label: 'strong' },
          results: [
            { model: 'gpt-6.3-astra', display_name: 'GPT-6.3 Astra', family: 'gpt', score: 0.96, probability: 0.94 },
          ],
        }),
      }),
      fetcher: async () => ({ status: 200, body: makeNumberSse('gpt-6.3-astra', 300) }),
    });
    assert.equal(ok.result.status, 'matched');

    const fpJson = await readFile(join(dataDir, 'fingerprint.json'), 'utf8');
    const evJson = await readFile(join(dataDir, 'events.json'), 'utf8');
    assert.equal(fpJson.includes(secretToken), false);
    assert.equal(evJson.includes(secretToken), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
