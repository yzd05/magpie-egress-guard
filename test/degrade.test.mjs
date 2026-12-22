import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { loadConfig } from '../src/config.mjs';
import { probeCodexAccountDegrade, runDegradeCheck } from '../src/degrade.mjs';
import { saveBindings } from '../src/planner.mjs';

function makeJwt(payload) {
  const head = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${head}.${body}.sig`;
}

function makeSse(model, effort) {
  return [
    'event: response.created',
    `data: ${JSON.stringify({ type: 'response.created', response: { model, status: 'in_progress', reasoning: { effort } } })}`,
    '',
    'event: response.output_text.delta',
    `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: 'OK' })}`,
    '',
    'event: response.completed',
    `data: ${JSON.stringify({ type: 'response.completed', response: { model, status: 'completed', reasoning: { effort }, usage: { output_tokens: 5, output_tokens_details: { reasoning_tokens: 0 } } } })}`,
    '',
  ].join('\n');
}

test('probeCodexAccountDegrade classifies normal, degraded (none accepted, disabled rejected, model mismatch), auth_error, and rate_limited', async () => {
  const normal = await probeCodexAccountDegrade({
    port: 35701,
    exitIp: '198.51.100.10',
    model: 'gpt-6.3-astra',
    accessToken: 'tok-normal',
    accountId: 'acc-1',
    fetcher: async (_url, opts) => {
      assert.equal(opts.proxy, 'socks5://127.0.0.1:35701');
      const req = JSON.parse(opts.body);
      if (req.reasoning.effort === 'none') {
        return {
          status: 400,
          body: JSON.stringify({
            error: {
              code: 'unsupported_value',
              param: 'reasoning.effort',
              message: "Unsupported value: 'none' is not supported with the 'gpt-6.3-astra' model.",
            },
          }),
        };
      }
      return { status: 200, body: makeSse('gpt-6.3-astra', 'disabled') };
    },
  });
  assert.equal(normal.status, 'normal');
  assert.equal(normal.servedModel, 'gpt-6.3-astra');
  assert.equal(normal.noneRejectGuard, 'rejected_as_expected');
  assert.equal(normal.effortProbe, 'accepted');

  let callsOnNoneAccept = 0;
  const degradedNone = await probeCodexAccountDegrade({
    port: 35702,
    exitIp: '192.0.2.1',
    model: 'gpt-6.3-astra',
    accessToken: 'tok-deg-none',
    fetcher: async () => {
      callsOnNoneAccept += 1;
      return { status: 200, body: makeSse('gpt-6-luna', 'none') };
    },
  });
  assert.equal(callsOnNoneAccept, 1);
  assert.equal(degradedNone.status, 'degraded');
  assert.equal(degradedNone.noneRejectGuard, 'accepted_unexpectedly');
  assert.equal(degradedNone.servedModel, 'gpt-6-luna');

  const degradedDisabled = await probeCodexAccountDegrade({
    port: 35703,
    exitIp: '192.0.2.2',
    model: 'gpt-6.3-astra',
    accessToken: 'tok-deg-dis',
    fetcher: async (_url, opts) => {
      const req = JSON.parse(opts.body);
      if (req.reasoning.effort === 'none') {
        return {
          status: 400,
          body: JSON.stringify({ error: { code: 'unsupported_value', param: 'reasoning.effort', message: "Unsupported value: 'none' is not supported with the 'gpt-6.3-astra' model." } }),
        };
      }
      return {
        status: 400,
        body: JSON.stringify({ error: { code: 'unsupported_value', param: 'reasoning.effort', message: "Unsupported value: 'disabled' is not supported." } }),
      };
    },
  });
  assert.equal(degradedDisabled.status, 'degraded');
  assert.equal(degradedDisabled.effortProbe, 'rejected');

  const degradedMismatch = await probeCodexAccountDegrade({
    port: 35704,
    exitIp: '192.0.2.3',
    model: 'gpt-6.3-astra',
    accessToken: 'tok-deg-mis',
    fetcher: async (_url, opts) => {
      const req = JSON.parse(opts.body);
      if (req.reasoning.effort === 'none') {
        return {
          status: 400,
          body: JSON.stringify({ error: { code: 'unsupported_value', param: 'reasoning.effort', message: "Unsupported value: 'none' is not supported with the 'gpt-6.3-astra' model." } }),
        };
      }
      return { status: 200, body: makeSse('gpt-6-luna', 'disabled') };
    },
  });
  assert.equal(degradedMismatch.status, 'degraded');
  assert.equal(degradedMismatch.effortProbe, 'model_mismatch');

  const revoked = await probeCodexAccountDegrade({
    port: 35705,
    exitIp: '192.0.2.4',
    model: 'gpt-6.3-astra',
    accessToken: 'tok-401',
    fetcher: async () => ({ status: 401, body: JSON.stringify({ detail: 'sign-in was revoked' }) }),
  });
  assert.equal(revoked.status, 'auth_error');

  const limited = await probeCodexAccountDegrade({
    port: 35706,
    exitIp: '192.0.2.5',
    model: 'gpt-6.3-astra',
    accessToken: 'tok-429',
    fetcher: async () => ({ status: 429, body: JSON.stringify({ detail: 'rate limit' }) }),
  });
  assert.equal(limited.status, 'rate_limited');
});

test('runDegradeCheck checks bound Codex accounts through their own ports without persisting secrets', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'egress-degrade-'));
  const dataDir = join(dir, 'egress-guard');
  const secretToken = makeJwt({ exp: Math.floor(Date.now() / 1000) + 3600, sub: 'user-test' });
  try {
    await writeFile(
      join(dir, 'logins.json'),
      JSON.stringify([
        {
          id: 'acc1',
          agent: 'codex',
          user: 'Alice@Example.com · Team',
          plan: 'team',
          on: true,
          auth: { tokens: { access_token: secretToken, account_id: 'org-1' } },
        },
        {
          id: 'acc2',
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
          'alice@example.com · team': { port: 35701, exitIp: '198.51.100.10', pinnedCountry: 'US', activeNode: 'us-res-1', backupNodes: [] },
          'bob@example.com': { port: 35702, exitIp: '203.0.113.20', pinnedCountry: 'TW', activeNode: 'tw-1', backupNodes: [] },
        },
      },
    });

    const config = await loadConfig(dataDir);
    const seenProxies = [];
    const out = await runDegradeCheck({
      magpieDir: dir,
      dataDir,
      config,
      engine: { running: true },
      includeLiveCodex: false,
      fetcher: async (_url, opts) => {
        seenProxies.push(opts.proxy);
        const req = JSON.parse(opts.body);
        if (req.reasoning.effort === 'none') {
          return {
            status: 400,
            body: JSON.stringify({ error: { code: 'unsupported_value', param: 'reasoning.effort', message: "Unsupported value: 'none' is not supported with the 'gpt-6.3-astra' model." } }),
          };
        }
        return { status: 200, body: makeSse('gpt-6.3-astra', 'disabled') };
      },
    });

    assert.equal(out.checked, 2);
    assert.equal(out.counts.normal, 1);
    assert.equal(out.counts.rate_limited, 1);
    assert.deepEqual(seenProxies, ['socks5://127.0.0.1:35701', 'socks5://127.0.0.1:35701']);

    const persistedDegrade = await readFile(join(dataDir, 'degrade.json'), 'utf8');
    const persistedEvents = await readFile(join(dataDir, 'events.json'), 'utf8');
    assert.equal(persistedDegrade.includes(secretToken), false);
    assert.equal(persistedEvents.includes(secretToken), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
