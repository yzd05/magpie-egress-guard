import assert from 'node:assert/strict';
import test from 'node:test';
import { DEFAULT_BLOCKED_COUNTRIES } from '../src/config.mjs';
import { classifyExitEvidence, enrichExitGroupsAsn, foldExitGroups, isBlockedRegionNodeName, parseCloudflareTrace } from '../src/probe.mjs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseNodesInput } from '../src/sources.mjs';

test('filters banner nodes, parses string ports, keeps dialer-proxy, and parses mixed proxy URIs', async () => {
  const yamlSample = [
    'proxies:',
    '  - { name: "剩余流量：100 GB", type: vless, server: cf.example.test, port: 8443, uuid: "11111111-1111-1111-1111-111111111111" }',
    '  - { name: "套餐到期：2099-12-31", type: vless, server: cf.example.test, port: 8443, uuid: "11111111-1111-1111-1111-111111111111" }',
    '  - { name: "invalid-host", type: socks5, server: info.invalid, port: 1080 }',
    '  - { name: "【1.5x】中转|美国静态家宽-01", type: vless, server: us.example.test, port: "33019", uuid: "11111111-1111-1111-1111-111111111111" }',
    '  - { name: "【8x】透传专线|美国静态家宽-01", type: vless, server: transit.example.test, port: 27359, uuid: "11111111-1111-1111-1111-111111111111" }',
  ].join('\n');

  const parsed = await parseNodesInput(yamlSample);
  assert.equal(parsed.filteredCount, 3);
  assert.equal(parsed.nodes.length, 2);
  assert.equal(parsed.nodes[0].port, 33019);

  const uriSample = [
    'socks5://user1:pass1@198.51.100.20:1080#Static-US-Res',
    'ssh://ubuntu:pw@203.0.113.10:22#VPS-Tokyo',
  ].join('\n');
  const parsedUri = await parseNodesInput(uriSample, { dialerProxy: 'VPS-Relay' });
  assert.equal(parsedUri.nodes.length, 2);
  assert.equal(parsedUri.nodes[0].type, 'socks5');
  assert.equal(parsedUri.nodes[0]['dialer-proxy'], 'VPS-Relay');
  assert.equal(parsedUri.nodes[1].type, 'ssh');
});

test('grades exits strictly by OpenAI evidence and folds same-IP multi-ingress routes', () => {
  const trace = parseCloudflareTrace('fl=123\nip=198.51.100.9\nloc=US\nwarp=off\n');
  assert.equal(trace.ip, '198.51.100.9');
  assert.equal(trace.loc, 'US');

  const hkVerdict = classifyExitEvidence(
    { ip: '203.0.113.5', country: 'HK', openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, hosting: true, totalMs: 40 },
    { exclusive: true },
    DEFAULT_BLOCKED_COUNTRIES,
  );
  assert.equal(hkVerdict.grade, 'BLOCKED');
  assert.ok(hkVerdict.flags.includes('BLOCKED_REGION'));

  const vpsVerdict = classifyExitEvidence(
    { ip: '203.0.113.9', country: 'JP', openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, hosting: true, totalMs: 120 },
    { exclusive: true },
    DEFAULT_BLOCKED_COUNTRIES,
  );
  assert.equal(vpsVerdict.grade, 'A');
  assert.ok(vpsVerdict.flags.includes('DATACENTER_ASN'));

  const resSharedVerdict = classifyExitEvidence(
    { ip: '198.51.100.9', country: 'US', openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, hosting: false, totalMs: 120 },
    { exclusive: false },
    DEFAULT_BLOCKED_COUNTRIES,
  );
  assert.equal(resSharedVerdict.grade, 'A');
  assert.ok(resSharedVerdict.score > vpsVerdict.score);

  const folded = foldExitGroups(
    [
      {
        nodeName: '【8x】透传专线|美国静态家宽-01',
        sourceMeta: { sourceId: 's1', sourceName: 'Sub', exclusive: false },
        probe: { ok: true, ip: '198.51.100.9', country: 'US', hosting: false, isp: 'Example-US-ISP', openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, tlsMs: 90, totalMs: 180 },
      },
      {
        nodeName: '【1.5x】中转|美国静态家宽-01',
        sourceMeta: { sourceId: 's1', sourceName: 'Sub', exclusive: false },
        probe: { ok: true, ip: '198.51.100.9', country: 'US', hosting: false, isp: 'Example-US-ISP', openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, tlsMs: 110, totalMs: 220 },
      },
      {
        nodeName: '【1x】HY2|美国静态家宽-01',
        sourceMeta: { sourceId: 's1', sourceName: 'Sub', exclusive: false },
        probe: { ok: true, ip: '198.51.100.9', country: 'US', hosting: false, isp: 'Example-US-ISP', openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, tlsMs: 130, totalMs: 260 },
      },
      {
        nodeName: 'VPS-HK',
        sourceMeta: { sourceId: 's2', sourceName: 'VPS', exclusive: true },
        probe: { ok: false, ip: '203.0.113.5', country: 'HK', hosting: true, openaiAuthOk: false, cfChallenge: false, openaiBlocked: true, tlsMs: 30, totalMs: 60 },
      },
    ],
    DEFAULT_BLOCKED_COUNTRIES,
  );

  assert.equal(folded.groups.length, 2);
  const usGroup = folded.groups.find((g) => g.exitIp === '198.51.100.9');
  assert.ok(usGroup);
  assert.equal(usGroup.ingresses.length, 3);
  assert.equal(usGroup.bestNode, '【1x】HY2|美国静态家宽-01');
  const hkGroup = folded.groups.find((g) => g.exitIp === '203.0.113.5');
  assert.equal(hkGroup.grade, 'BLOCKED');
});

test('enrichExitGroupsAsn batches unique IPs and upgrades residential grades', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'egress-asn-'));
  try {
    const folded = foldExitGroups(
      [
        {
          nodeName: '【1.5x】中转|美国静态家宽-01',
          sourceMeta: { sourceId: 's1', sourceName: 'Sub', exclusive: false },
          probe: { ok: true, ip: '198.51.100.81', country: 'US', hosting: null, isp: '', asn: '', openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, tlsMs: 120, totalMs: 250 },
        },
      ],
      DEFAULT_BLOCKED_COUNTRIES,
    );
    assert.equal(folded.groups[0].grade, 'B');

    let calls = 0;
    const enriched = await enrichExitGroupsAsn(
      folded,
      dir,
      { asnLookupEnabled: true, blockedCountries: DEFAULT_BLOCKED_COUNTRIES },
      {
        fetcher: async (_url, init) => {
          calls++;
          assert.equal(init.method, 'POST');
          return {
            status: 200,
            headers: {},
            body: JSON.stringify([
              {
                status: 'success',
                query: '198.51.100.81',
                countryCode: 'US',
                city: 'Dallas',
                isp: 'Example Residential ISP',
                as: 'AS64512 Example Residential ISP',
                hosting: false,
                proxy: false,
              },
            ]),
          };
        },
      },
    );
    assert.equal(calls, 1);
    assert.equal(enriched.groups[0].grade, 'A');
    assert.equal(enriched.groups[0].hosting, false);
    assert.equal(enriched.groups[0].isp, 'Example Residential ISP');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('excludes Hong Kong named nodes even when upstream redirects OpenAI exit to TW or JP', () => {
  assert.equal(isBlockedRegionNodeName('【1x】HY2|香港节点-01🇭🇰', DEFAULT_BLOCKED_COUNTRIES), true);
  assert.equal(isBlockedRegionNodeName('【1.5x】中转|香港BGP🇭🇰', DEFAULT_BLOCKED_COUNTRIES), true);
  assert.equal(isBlockedRegionNodeName('Hong Kong 01', DEFAULT_BLOCKED_COUNTRIES), true);
  assert.equal(isBlockedRegionNodeName('VPS-HK', DEFAULT_BLOCKED_COUNTRIES), true);
  assert.equal(isBlockedRegionNodeName('【1.5x】中转|台湾住宅-01🇹🇼', DEFAULT_BLOCKED_COUNTRIES), false);
  assert.equal(isBlockedRegionNodeName('【8x】透传专线|台湾住宅-01🇹🇼', DEFAULT_BLOCKED_COUNTRIES), false);
  assert.equal(isBlockedRegionNodeName('【1.5x】中转|美国静态家宽-01🇺🇸', DEFAULT_BLOCKED_COUNTRIES), false);

  const folded = foldExitGroups(
    [
      {
        nodeName: '【1x】HY2|香港节点-01🇭🇰',
        sourceMeta: { sourceId: 's1', sourceName: 'Sub', exclusive: false },
        probe: { ok: true, ip: '203.0.113.59', country: 'TW', hosting: false, isp: 'Example-TW-ISP', openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, tlsMs: 70, totalMs: 140 },
      },
      {
        nodeName: '【1.5x】中转|台湾住宅-01🇹🇼',
        sourceMeta: { sourceId: 's1', sourceName: 'Sub', exclusive: false },
        probe: { ok: true, ip: '203.0.113.59', country: 'TW', hosting: false, isp: 'Example-TW-ISP', openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, tlsMs: 90, totalMs: 180 },
      },
      {
        nodeName: '【8x】透传专线|台湾住宅-01🇹🇼',
        sourceMeta: { sourceId: 's1', sourceName: 'Sub', exclusive: false },
        probe: { ok: true, ip: '203.0.113.59', country: 'TW', hosting: false, isp: 'Example-TW-ISP', openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, tlsMs: 85, totalMs: 170 },
      },
      {
        nodeName: '【1.5x】中转|香港BGP🇭🇰',
        sourceMeta: { sourceId: 's1', sourceName: 'Sub', exclusive: false },
        probe: { ok: true, ip: '2001:db8::1', country: 'JP', hosting: false, isp: 'Example-JP-ISP', openaiAuthOk: true, cfChallenge: false, openaiBlocked: false, tlsMs: 60, totalMs: 120 },
      },
    ],
    DEFAULT_BLOCKED_COUNTRIES,
  );

  assert.equal(folded.groups.length, 1);
  assert.equal(folded.groups[0].exitIp, '203.0.113.59');
  assert.deepEqual(
    folded.groups[0].ingresses.map((i) => i.name),
    ['【1.5x】中转|台湾住宅-01🇹🇼', '【8x】透传专线|台湾住宅-01🇹🇼'],
  );
  assert.equal(folded.groups[0].bestNode, '【1.5x】中转|台湾住宅-01🇹🇼');
  assert.equal(folded.unreachable.length, 2);
});
