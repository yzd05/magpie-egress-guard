import { detectBrowserBinary } from './browser.mjs';
import { defaultMagpieDir, loadConfig, resolveDataDir } from './config.mjs';
import { runDegradeCheck } from './degrade.mjs';
import { runFingerprintCheck } from './fingerprint.mjs';
import { listMagpieProviders } from './magpie-store.mjs';
import { probeNodesWithTempMihomo } from './mihomo.mjs';
import { installMihomoBinary } from './mihomo-download.mjs';
import { resolveMihomoBinary } from './mihomo-locate.mjs';
import { detectIpCollisions, loadBindings, recordEvent } from './planner.mjs';
import { enrichExitGroupsAsn, foldExitGroups, isBlockedRegionNodeName, saveExits } from './probe.mjs';
import { startGuardService } from './server.mjs';
import { collectAllNodes } from './sources.mjs';

const command = process.argv[2] || 'serve';
const magpieDir = defaultMagpieDir();
const dataDir = resolveDataDir(magpieDir);

if (command === 'doctor') {
  const config = await loadConfig(dataDir);
  const mihomo = resolveMihomoBinary(config.mihomoPath, dataDir);
  const browser = detectBrowserBinary(config.browserPath);
  const providers = await listMagpieProviders(magpieDir, config);
  const bindings = await loadBindings(dataDir);
  const collisions = detectIpCollisions(bindings);
  const caseMismatches = [];
  for (const p of providers) {
    for (const a of p.accounts) {
      if (a.caseMismatch) {
        caseMismatches.push({ provider: p.id, label: a.label, expectedKey: a.accountKey, currentProxy: a.currentProxy });
      }
    }
  }
  console.log(JSON.stringify({
    magpieDir,
    dataDir,
    servicePort: config.servicePort,
    mihomo,
    browser,
    providerCount: providers.length,
    providers: providers.map((p) => ({
      id: p.id,
      inProvidersJson: p.inProvidersJson,
      switchOnly: p.switchOnly,
      accountCount: p.accounts.length,
    })),
    caseMismatches,
    collisions,
  }, null, 2));
} else if (command === 'install-mihomo') {
  const config = await loadConfig(dataDir);
  const mirror = process.argv[3] || '';
  const installed = await installMihomoBinary(dataDir, { mirror, proxy: config.subscriptionProxy });
  console.log(JSON.stringify(installed, null, 2));
} else if (command === 'probe') {
  const config = await loadConfig(dataDir);
  const { proxies, metaByName } = await collectAllNodes(dataDir);
  if (proxies.length === 0) {
    console.error('No nodes imported.');
    process.exit(1);
  }
  const targetNodes = proxies.filter((n) => !isBlockedRegionNodeName(n.name, config.blockedCountries));
  const skippedBlockedCount = proxies.length - targetNodes.length;
  const probed = await probeNodesWithTempMihomo({
    dataDir,
    config,
    allProxies: proxies,
    targetNodes,
    metaByName,
    onLog: (stream, msg) => console.error(`[${stream}] ${msg}`),
  });
  const folded = await enrichExitGroupsAsn(
    foldExitGroups(probed, config.blockedCountries),
    dataDir,
    config,
  );
  await saveExits(dataDir, folded);
  await recordEvent(dataDir, {
    type: 'PROBE',
    detail: `探测 ${targetNodes.length} 个节点（跳过受限名节点 ${skippedBlockedCount} 个）-> 折叠为 ${folded.groups.length} 个独立出口 IP（不可达 ${folded.unreachable.length} 个）`,
  });
  console.log(JSON.stringify({
    totalNodes: proxies.length,
    exitGroupCount: folded.groups.length,
    unreachableCount: folded.unreachable.length,
    groups: folded.groups.map((g) => ({
      exitIp: g.exitIp,
      country: g.country,
      city: g.city,
      isp: g.isp,
      asn: g.asn,
      hosting: g.hosting,
      grade: g.grade,
      score: g.score,
      verdictLabel: g.verdictLabel,
      openaiAuthOk: g.openaiAuthOk,
      cfChallenge: g.cfChallenge,
      openaiBlocked: g.openaiBlocked,
      totalMs: g.totalMs,
      bestNode: g.bestNode,
      ingressCount: g.ingresses.length,
      ingresses: g.ingresses.map((x) => x.name),
    })),
  }, null, 2));
} else if (command === 'degrade-check') {
  const config = await loadConfig(dataDir);
  const accountKey = process.argv[3] || '';
  const result = await runDegradeCheck({ magpieDir, dataDir, config, accountKey });
  console.log(JSON.stringify({ checked: result.checked, counts: result.counts, results: result.results }, null, 2));
} else if (command === 'fingerprint') {
  const config = await loadConfig(dataDir);
  const accountKey = process.argv[3] || '';
  const effort = process.argv[4] || 'low';
  const model = process.argv[5] || '';
  if (!accountKey) {
    console.error('Usage: node src/cli.mjs fingerprint <accountKey> [low|medium|high] [model]');
    process.exit(1);
  }
  const out = await runFingerprintCheck({ magpieDir, dataDir, config, accountKey, effort, model });
  console.log(JSON.stringify(out, null, 2));
} else if (command === 'serve') {
  const service = await startGuardService({ magpieDir });
  console.log(`Magpie Egress Guard listening on http://127.0.0.1:${service.port}/`);
  const shutdown = async () => {
    await service.close();
    process.exit(0);
  };
  process.once('SIGINT', () => void shutdown());
  process.once('SIGTERM', () => void shutdown());
} else {
  console.error('Usage: node src/cli.mjs [serve|doctor|probe|degrade-check [accountKey]|fingerprint <accountKey> [effort] [model]|install-mihomo [mirrorUrl]]');
  process.exit(1);
}
