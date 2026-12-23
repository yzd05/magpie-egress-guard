import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { normalizeConfig } from '../src/config.mjs';
import { readJson } from '../src/files.mjs';
import { buildEgressMihomoConfig } from '../src/mihomo.mjs';
import {
  autoAssignAccounts,
  bindAccount,
  loadBindings,
  runHealthCheck,
  unbindAccount,
} from '../src/planner.mjs';
import { saveExits } from '../src/probe.mjs';
import { startGuardService } from '../src/server.mjs';
import { addSource } from '../src/sources.mjs';

function createMockEngine() {
  const selected = new Map();
  return {
    running: true,
    selected,
    async syncConfig({ activeBindings }) {
      this.running = true;
      for (const b of activeBindings) {
        selected.set(b.port, b.activeNode);
      }
    },
    async selectGroupNode(port, nodeName) {
      selected.set(port, nodeName);
    },
    async stop() {
      this.running = false;
    },
  };
}

test('enforces unique exit IPs, L1 same-IP failover, L2 same-country failover, L3 fail-closed, and restore on unbind', async () => {
  const root = await mkdtemp(join(tmpdir(), 'egress-plan-'));
  const magpieDir = join(root, 'magpie');
  const dataDir = join(root, 'data');
  try {
    await writeFile(
      join(root, 'tmp'),
      '',
    );
    await rm(join(root, 'tmp'));
    const { mkdir } = await import('node:fs/promises');
    await mkdir(magpieDir, { recursive: true });
    await mkdir(dataDir, { recursive: true });

    await writeFile(
      join(magpieDir, 'logins.json'),
      JSON.stringify([
        { id: '1', agent: 'codex', user: 'acct1@example.com · Team', plan: 'ChatGPT Team', on: true },
        { id: '2', agent: 'codex', user: 'acct2@example.com · Team', plan: 'ChatGPT Team', on: true },
      ]),
    );
    await writeFile(
      join(magpieDir, 'providers.json'),
      JSON.stringify({
        providers: [
          {
            id: 'codex',
            accountProxies: {
              'acct2@example.com · team': 'http://127.0.0.1:7890',
            },
          },
        ],
      }),
    );

    const yamlNodes = [
      'proxies:',
      '  - { name: "US-1-Main", type: socks5, server: 198.51.100.1, port: 1080 }',
      '  - { name: "US-1-HY2", type: socks5, server: 198.51.100.1, port: 1081 }',
      '  - { name: "US-2-Backup", type: socks5, server: 192.0.2.2, port: 1080 }',
      '  - { name: "JP-1-Main", type: socks5, server: 203.0.113.1, port: 1080 }',
    ].join('\n');
    await addSource(dataDir, { kind: 'yaml', name: 'TestSub', text: yamlNodes, exclusive: false });

    await saveExits(dataDir, {
      updatedAt: Date.now(),
      unreachable: [],
      groups: [
        {
          exitIp: '198.51.100.1',
          subnet24: '198.51.100.0/24',
          country: 'US',
          isp: 'Example-US-ISP',
          asn: 'AS64512',
          hosting: false,
          exclusive: false,
          grade: 'A',
          score: 84,
          verdictLabel: '共享家宽/ISP · 实测可用',
          bestNode: 'US-1-Main',
          ingresses: [{ name: 'US-1-Main', totalMs: 180 }, { name: 'US-1-HY2', totalMs: 210 }],
          checkedAt: Date.now(),
        },
        {
          exitIp: '203.0.113.1',
          subnet24: '203.0.113.0/24',
          country: 'JP',
          isp: 'Example-JP-ISP',
          asn: 'AS64513',
          hosting: false,
          exclusive: false,
          grade: 'A',
          score: 83,
          verdictLabel: '共享家宽/ISP · 实测可用',
          bestNode: 'JP-1-Main',
          ingresses: [{ name: 'JP-1-Main', totalMs: 110 }],
          checkedAt: Date.now(),
        },
        {
          exitIp: '192.0.2.2',
          subnet24: '192.0.2.0/24',
          country: 'US',
          isp: 'Example-US-ISP-2',
          asn: 'AS64514',
          hosting: false,
          exclusive: false,
          grade: 'B',
          score: 70,
          verdictLabel: '共享节点 · 实测可用',
          bestNode: 'US-2-Backup',
          ingresses: [{ name: 'US-2-Backup', totalMs: 250 }],
          checkedAt: Date.now(),
        },
      ],
    });

    const config = normalizeConfig({ failThreshold: 2, allowL2SameCountryFailover: false });
    const engine = createMockEngine();

    const assigned = await autoAssignAccounts({ magpieDir, dataDir, config, engine, providerId: 'codex' });
    assert.equal(assigned.assigned.length, 1);
    assert.equal(assigned.skipped.length, 1);
    assert.equal(assigned.assigned[0].accountKey, 'acct1@example.com · team');
    assert.equal(assigned.assigned[0].exitIp, '198.51.100.1');

    await assert.rejects(
      () => bindAccount({ magpieDir, dataDir, config, engine, providerId: 'codex', accountKey: 'acct2@example.com · Team', exitIp: '198.51.100.1' }),
      /禁止多账号共用同一 IP/,
    );

    await bindAccount({ magpieDir, dataDir, config, engine, providerId: 'codex', accountKey: 'acct2@example.com · Team', exitIp: '203.0.113.1' });

    const mihomoCfg = buildEgressMihomoConfig({
      allProxies: [
        { name: 'US-1-Main', type: 'socks5', server: '198.51.100.1', port: 1080 },
        { name: 'US-1-HY2', type: 'socks5', server: '198.51.100.1', port: 1081 },
        { name: 'JP-1-Main', type: 'socks5', server: '203.0.113.1', port: 1080 },
      ],
      activeBindings: [
        { port: 35701, activeNode: 'US-1-Main', backupNodes: ['US-1-HY2'] },
        { port: 35702, activeNode: 'JP-1-Main', backupNodes: [] },
      ],
      controllerPort: 35681,
      secret: 'test-secret',
    });
    assert.equal(mihomoCfg.listeners.length, 2);
    assert.equal(mihomoCfg.rules[0], 'MATCH,REJECT');
    assert.equal(mihomoCfg['proxy-groups'][0].proxies.at(-1), 'REJECT');
    assert.equal(mihomoCfg['tcp-concurrent'], true);
    assert.equal(mihomoCfg.dns.enable, true);
    assert.equal(mihomoCfg.dns['enhanced-mode'], 'redir-host');

    const l1 = await runHealthCheck({
      dataDir,
      config,
      engine,
      providerId: 'codex',
      accountKey: 'acct1@example.com · team',
      prober: async (port) => {
        if (engine.selected.get(port) === 'US-1-Main') {
          return { ok: false, ip: '', country: '', error: 'timeout' };
        }
        return { ok: true, ip: '198.51.100.1', country: 'US', hosting: false, openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, tlsMs: 80, totalMs: 160 };
      },
    });
    assert.equal(l1.results[0].action, 'L1_INGRESS_FAILOVER');
    assert.equal(l1.results[0].activeNode, 'US-1-HY2');
    assert.equal(l1.results[0].exitIp, '198.51.100.1');

    const failProber = async () => ({ ok: false, ip: '', country: '', error: 'down' });
    await runHealthCheck({ dataDir, config, engine, providerId: 'codex', accountKey: 'acct1@example.com · team', prober: failProber });
    const l3 = await runHealthCheck({ dataDir, config, engine, providerId: 'codex', accountKey: 'acct1@example.com · team', prober: failProber });
    assert.equal(l3.results[0].action, 'L3_FAIL_CLOSED');
    assert.equal(l3.results[0].status, 'circuit_open');

    const providersAfterL3 = await readJson(join(magpieDir, 'providers.json'));
    const codexAfterL3 = providersAfterL3.providers.find((p) => p.id === 'codex');
    assert.equal(codexAfterL3.accountProxies['acct1@example.com · team'], 'socks5://127.0.0.1:35701');

    const l2Config = normalizeConfig({ failThreshold: 2, allowL2SameCountryFailover: true });
    const l2 = await runHealthCheck({
      dataDir,
      config: l2Config,
      engine,
      providerId: 'codex',
      accountKey: 'acct1@example.com · team',
      prober: async (port) => {
        if (engine.selected.get(port) === 'US-2-Backup') {
          return { ok: true, ip: '192.0.2.2', country: 'US', hosting: false, openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, tlsMs: 90, totalMs: 200 };
        }
        return { ok: false, ip: '', country: '', error: 'down' };
      },
    });
    assert.equal(l2.results[0].action, 'L2_SAME_COUNTRY_FAILOVER');
    assert.equal(l2.results[0].exitIp, '192.0.2.2');

    const unbindRes = await unbindAccount({ magpieDir, dataDir, config, engine, providerId: 'codex', accountKey: 'acct2@example.com · Team' });
    assert.equal(unbindRes.restored, 'http://127.0.0.1:7890');
    const providersAfterUnbind = await readJson(join(magpieDir, 'providers.json'));
    const codexAfterUnbind = providersAfterUnbind.providers.find((p) => p.id === 'codex');
    assert.equal(codexAfterUnbind.accountProxies['acct2@example.com · team'], 'http://127.0.0.1:7890');

    const finalBindings = await loadBindings(dataDir);
    assert.equal('acct2@example.com · team' in (finalBindings.bindings.codex || {}), false);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('local HTTP server enforces session token, host header, and serves snapshot cleanly', async () => {
  const root = await mkdtemp(join(tmpdir(), 'egress-http-'));
  const magpieDir = join(root, 'magpie');
  const { mkdir } = await import('node:fs/promises');
  await mkdir(magpieDir, { recursive: true });
  await writeFile(join(magpieDir, 'providers.json'), JSON.stringify({ providers: [] }));
  await writeFile(join(magpieDir, 'logins.json'), JSON.stringify([]));

  const port = 36841;
  const service = await startGuardService({ magpieDir, portOverride: port });
  let second = null;
  try {
    const noToken = await fetch(`http://127.0.0.1:${port}/api/snapshot`);
    assert.equal(noToken.status, 403);
    const noTokenBody = await noToken.json();
    assert.equal(noTokenBody.code, 'INVALID_SESSION');

    const htmlRes = await fetch(`http://127.0.0.1:${port}/?theme=dark`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes(service.sessionToken));

    const snapRes = await fetch(`http://127.0.0.1:${port}/api/snapshot`, {
      headers: { 'X-Guard-Session': service.sessionToken },
    });
    assert.equal(snapRes.status, 200);
    const snap = await snapRes.json();
    const pkg = await readJson(new URL('../package.json', import.meta.url));
    assert.equal(snap.version, pkg.version);
    assert.deepEqual(snap.collisions, {});

    const persistedToken = service.sessionToken;
    await service.close();
    second = await startGuardService({ magpieDir, portOverride: port });
    assert.equal(second.sessionToken, persistedToken);

    const afterReloadRes = await fetch(`http://127.0.0.1:${port}/api/snapshot`, {
      headers: { 'X-Guard-Session': persistedToken },
    });
    assert.equal(afterReloadRes.status, 200);
  } finally {
    if (second) await second.close();
    else if (!service.closed) await service.close();
    await rm(root, { recursive: true, force: true });
  }
});
