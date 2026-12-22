import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { readJson, sha256Hex } from '../src/files.mjs';
import { applyAccountProxyUpdates, listMagpieProviders, pruneStaleAccountProxies } from '../src/magpie-store.mjs';

test('normalizes Team account keys, filters hidden and stale accounts, sorts active first, and prunes stale proxies', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'egress-store-'));
  try {
    await writeFile(
      join(dir, 'logins.json'),
      JSON.stringify([
        {
          id: 'id-1',
          agent: 'codex',
          user: 'alice@example.com · Team',
          plan: 'ChatGPT Team',
          on: true,
          auth: { access_token: 'secret-token-must-not-leak' },
        },
        {
          id: 'id-2',
          agent: 'codex',
          user: 'bob+plus@example.com',
          plan: 'ChatGPT Plus',
          on: false,
          auth: { access_token: 'another-secret' },
        },
        {
          id: 'id-hidden',
          agent: 'codex',
          user: 'removed@example.com · Team',
          plan: 'ChatGPT Team',
          hidden: 'removed-mark',
        },
        {
          id: 'id-3',
          agent: 'chatgpt-api',
          user: 'carol@example.com · Team',
          plan: 'Team',
          on: true,
        },
      ]),
    );
    await writeFile(
      join(dir, 'providers.json'),
      JSON.stringify({
        providers: [
          {
            id: 'codex',
            name: 'ChatGPT',
            accountProxies: {
              'alice@example.com · Team': 'socks5://127.0.0.1:17901',
              'bob+plus@example.com': '@ssh-tokyo-1',
              'ghost@example.com · team': 'socks5://127.0.0.1:17909',
            },
          },
          {
            id: 'openai',
            name: 'OpenAI API',
            key: 'sk-test-1234567890abcdef',
          },
        ],
      }),
    );

    const providers = await listMagpieProviders(dir, { portRangeStart: 35701, portRangeEnd: 35899 });
    const codex = providers.find((p) => p.id === 'codex');
    assert.ok(codex);
    assert.equal(codex.accounts.length, 2);
    assert.equal(codex.accounts[0].accountKey, 'alice@example.com · team');
    assert.equal(codex.staleProxyKeys.length, 1);
    assert.equal(codex.staleProxyKeys[0].accountKey, 'ghost@example.com · team');

    const alice = codex.accounts.find((a) => a.accountKey === 'alice@example.com · team');
    assert.ok(alice);
    assert.equal(alice.label, 'alice@example.com · Team');
    assert.equal(alice.caseMismatch, true);
    assert.equal(alice.externalLocalProxy, true);
    assert.equal('auth' in alice, false);

    const bob = codex.accounts.find((a) => a.accountKey === 'bob+plus@example.com');
    assert.ok(bob);
    assert.equal(bob.externalProxy, true);
    assert.equal(bob.externalLocalProxy, false);
    assert.equal(bob.currentProxy, '@ssh-tokyo-1');

    const pruned = await pruneStaleAccountProxies(dir, 'codex', { portRangeStart: 35701, portRangeEnd: 35899 });
    assert.deepEqual(pruned.removed, ['ghost@example.com · team']);

    const chatgptApi = providers.find((p) => p.id === 'chatgpt-api');
    assert.ok(chatgptApi);
    assert.equal(chatgptApi.inProvidersJson, false);

    const openai = providers.find((p) => p.id === 'openai');
    assert.ok(openai);
    assert.equal(openai.accounts[0].accountKey, sha256Hex('sk-test-1234567890abcdef', 10));

    await applyAccountProxyUpdates(dir, 'codex', {
      set: { 'alice@example.com · Team': 'socks5://127.0.0.1:35701' },
    });
    await applyAccountProxyUpdates(dir, 'chatgpt-api', {
      set: { 'carol@example.com · Team': 'socks5://127.0.0.1:35702' },
    });

    const saved = await readJson(join(dir, 'providers.json'));
    const savedCodex = saved.providers.find((p) => p.id === 'codex');
    assert.equal(savedCodex.accountProxies['alice@example.com · team'], 'socks5://127.0.0.1:35701');
    assert.equal('alice@example.com · Team' in savedCodex.accountProxies, false);
    assert.equal(savedCodex.accountProxies['bob+plus@example.com'], '@ssh-tokyo-1');

    const savedApi = saved.providers.find((p) => p.id === 'chatgpt-api');
    assert.ok(savedApi);
    assert.equal(savedApi.accountProxies['carol@example.com · team'], 'socks5://127.0.0.1:35702');
    assert.equal(existsSync(join(dir, 'providers.json.egress-guard.bak')), true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
