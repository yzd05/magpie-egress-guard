import { join } from 'node:path';
import {
  GuardError,
  isRecord,
  normalizeAccountKey,
  readJson,
  subnet24Of,
  writeJsonAtomic,
} from './files.mjs';
import { applyAccountProxyUpdates, listMagpieProviders } from './magpie-store.mjs';
import { classifyExitEvidence, isBlockedRegionNodeName, loadExits, probeThroughLocalPort } from './probe.mjs';
import { collectAllNodes } from './sources.mjs';

const GRADE_RANK = { S: 4, A: 3, B: 2, C: 1, BLOCKED: 0 };

const bindingsFile = (dataDir) => join(dataDir, 'bindings.json');
const eventsFile = (dataDir) => join(dataDir, 'events.json');

export async function loadBindings(dataDir) {
  const data = await readJson(bindingsFile(dataDir), null);
  if (!isRecord(data) || !isRecord(data.bindings)) {
    return { version: 1, bindings: {} };
  }
  return data;
}

export async function saveBindings(dataDir, store) {
  await writeJsonAtomic(bindingsFile(dataDir), {
    version: 1,
    updatedAt: Date.now(),
    bindings: store.bindings,
  });
}

export async function loadEvents(dataDir) {
  const data = await readJson(eventsFile(dataDir), []);
  return Array.isArray(data) ? data : [];
}

export async function recordEvent(dataDir, event) {
  const events = await loadEvents(dataDir);
  events.unshift({
    at: Date.now(),
    ...event,
  });
  if (events.length > 200) events.length = 200;
  await writeJsonAtomic(eventsFile(dataDir), events);
  return events[0];
}

export function flattenBindings(store) {
  const list = [];
  for (const [providerId, accounts] of Object.entries(store?.bindings || {})) {
    if (!isRecord(accounts)) continue;
    for (const [accountKey, binding] of Object.entries(accounts)) {
      if (!isRecord(binding)) continue;
      list.push({ providerId, accountKey, ...binding });
    }
  }
  return list;
}

export function allocatePort(config, store) {
  const used = new Set();
  for (const item of flattenBindings(store)) {
    if (Number.isInteger(item.port)) used.add(item.port);
  }
  const reserved = new Set([config.servicePort, config.controllerPort, config.probeControllerPort]);
  const probeEnd = config.probePortStart + config.probePortCount;
  for (let p = config.portRangeStart; p <= config.portRangeEnd; p++) {
    if (used.has(p) || reserved.has(p)) continue;
    if (p >= config.probePortStart && p < probeEnd) continue;
    return p;
  }
  throw new GuardError('出口端口段已用尽，请在设置中扩大端口范围。', 'NO_PORT', 409);
}

export function detectIpCollisions(store) {
  const byIp = new Map();
  for (const item of flattenBindings(store)) {
    if (!item.exitIp) continue;
    if (!byIp.has(item.exitIp)) byIp.set(item.exitIp, []);
    byIp.get(item.exitIp).push({
      providerId: item.providerId,
      accountKey: item.accountKey,
      port: item.port,
    });
  }
  const collisions = {};
  for (const [ip, owners] of byIp.entries()) {
    if (owners.length > 1) collisions[ip] = owners;
  }
  return collisions;
}

function allowedIngressesForGroup(group, blockedCountries = []) {
  const ingresses = Array.isArray(group?.ingresses) ? group.ingresses : [];
  if (!Array.isArray(blockedCountries) || blockedCountries.length === 0) return ingresses;
  return ingresses.filter((i) => !isBlockedRegionNodeName(i.name, blockedCountries));
}

export function chooseBestExitGroup(exits, usedIps, usedSubnets, usedCountries, options = {}) {
  const { requireCountry = '', minGrade = 'B', allowFallbackC = true, blockedCountries = [] } = options;
  const minRank = GRADE_RANK[minGrade] ?? 2;
  const groups = Array.isArray(exits?.groups) ? exits.groups : [];

  const pickWithRank = (threshold) => {
    const candidates = groups.filter((g) => {
      if (!g.exitIp || !g.bestNode) return false;
      if ((GRADE_RANK[g.grade] ?? 0) < threshold) return false;
      if (usedIps.has(g.exitIp)) return false;
      if (requireCountry && g.country !== requireCountry.toUpperCase()) return false;
      if (blockedCountries.length > 0 && allowedIngressesForGroup(g, blockedCountries).length === 0) return false;
      return true;
    });

    candidates.sort((a, b) => {
      const aScore = a.score
        + (a.subnet24 && !usedSubnets.has(a.subnet24) ? 14 : 0)
        + (a.country && !usedCountries.has(a.country) ? 6 : 0);
      const bScore = b.score
        + (b.subnet24 && !usedSubnets.has(b.subnet24) ? 14 : 0)
        + (b.country && !usedCountries.has(b.country) ? 6 : 0);
      return bScore - aScore || (a.totalMs ?? 99999) - (b.totalMs ?? 99999);
    });
    return candidates[0] || null;
  };

  const primary = pickWithRank(minRank);
  if (primary) return primary;
  if (allowFallbackC && minRank > 1) return pickWithRank(1);
  return null;
}

function collectUsedResources(store, excludeKey = '') {
  const usedIps = new Set();
  const usedSubnets = new Set();
  const usedCountries = new Set();
  for (const item of flattenBindings(store)) {
    const id = `${item.providerId}:${item.accountKey}`;
    if (id === excludeKey) continue;
    if (item.exitIp) usedIps.add(item.exitIp);
    if (item.subnet24) usedSubnets.add(item.subnet24);
    if (item.pinnedCountry) usedCountries.add(item.pinnedCountry);
  }
  return { usedIps, usedSubnets, usedCountries };
}

export async function syncEngineFromBindings({ dataDir, config, engine, bindingsStore }) {
  const store = bindingsStore || (await loadBindings(dataDir));
  const { proxies } = await collectAllNodes(dataDir);
  const activeBindings = flattenBindings(store);
  if (activeBindings.length === 0) {
    await engine.stop();
    return { running: false, count: 0 };
  }
  await engine.syncConfig({
    allProxies: proxies,
    activeBindings,
    controllerPort: config.controllerPort,
    configuredBinary: config.mihomoPath,
  });
  return { running: true, count: activeBindings.length };
}

export async function bindAccount({
  magpieDir,
  dataDir,
  config,
  engine,
  providerId,
  accountKey,
  exitIp = '',
  nodeName = '',
  requireCountry = '',
}) {
  const pid = String(providerId ?? '').trim().toLowerCase();
  const key = normalizeAccountKey(accountKey);
  if (!pid || !key) throw new GuardError('缺少供应商或账号标识。');

  const exits = await loadExits(dataDir);
  const store = await loadBindings(dataDir);
  const providers = await listMagpieProviders(magpieDir, config);
  const providerInfo = providers.find((p) => p.id === pid);
  const accountInfo = providerInfo?.accounts.find((a) => a.accountKey === key);

  const existing = store.bindings[pid]?.[key] || null;
  const { usedIps, usedSubnets, usedCountries } = collectUsedResources(store, `${pid}:${key}`);

  if (nodeName && isBlockedRegionNodeName(nodeName, config.blockedCountries)) {
    throw new GuardError(`节点 ${nodeName} 名称属受限地区 (HK/香港)，已禁止绑定。`);
  }

  let targetGroup = null;
  let chosenNode = '';

  if (exitIp) {
    targetGroup = exits.groups.find((g) => g.exitIp === exitIp) || null;
    if (!targetGroup) throw new GuardError(`找不到出口 IP ${exitIp}，请先运行探测。`);
    if (targetGroup.grade === 'BLOCKED') {
      throw new GuardError(`出口 ${exitIp} (${targetGroup.verdictLabel}) 已被标记为不可用，拒绝绑定。`);
    }
    if (usedIps.has(targetGroup.exitIp)) {
      throw new GuardError(`出口 IP ${targetGroup.exitIp} 已被其他账号占用，禁止多账号共用同一 IP。`, 'IP_COLLISION', 409);
    }
    const allowedIngresses = allowedIngressesForGroup(targetGroup, config.blockedCountries);
    if (allowedIngresses.length === 0) {
      throw new GuardError(`出口 ${exitIp} 下没有可用的非受限地区入口。`);
    }
    chosenNode = nodeName && allowedIngresses.some((i) => i.name === nodeName) ? nodeName : allowedIngresses[0].name;
  } else if (nodeName) {
    targetGroup = exits.groups.find((g) => g.ingresses.some((i) => i.name === nodeName)) || null;
    if (targetGroup) {
      if (targetGroup.grade === 'BLOCKED') {
        throw new GuardError(`节点 ${nodeName} 所在出口 (${targetGroup.verdictLabel}) 不可用。`);
      }
      if (usedIps.has(targetGroup.exitIp)) {
        throw new GuardError(`节点 ${nodeName} 的出口 IP ${targetGroup.exitIp} 已被其他账号占用，禁止撞车。`, 'IP_COLLISION', 409);
      }
      chosenNode = nodeName;
    } else {
      throw new GuardError(`节点 ${nodeName} 尚未完成 OpenAI 纯净度探测，请先运行探测验证后再绑定。`);
    }
  } else {
    targetGroup = chooseBestExitGroup(exits, usedIps, usedSubnets, usedCountries, {
      requireCountry,
      blockedCountries: config.blockedCountries,
    });
    if (!targetGroup) {
      throw new GuardError('没有可用的未占用纯净出口，请添加更多来源或先执行探测。', 'NO_EXIT', 409);
    }
    const allowedIngresses = allowedIngressesForGroup(targetGroup, config.blockedCountries);
    chosenNode = allowedIngresses[0]?.name || targetGroup.bestNode;
  }

  const port = existing?.port || allocatePort(config, store);
  const backupNodes = allowedIngressesForGroup(targetGroup, config.blockedCountries)
    .map((i) => i.name)
    .filter((n) => n !== chosenNode);
  const previousProxy = existing
    ? existing.previousProxy
    : accountInfo && !accountInfo.currentProxy.startsWith(`socks5://127.0.0.1:${port}`)
      ? accountInfo.currentProxy
      : '';

  if (!store.bindings[pid]) store.bindings[pid] = {};
  const nextBinding = {
    port,
    exitIp: targetGroup.exitIp,
    subnet24: targetGroup.subnet24 || subnet24Of(targetGroup.exitIp),
    pinnedCountry: targetGroup.country,
    city: targetGroup.city || '',
    isp: targetGroup.isp || '',
    asn: targetGroup.asn || '',
    hosting: targetGroup.hosting,
    exclusive: Boolean(targetGroup.exclusive),
    grade: targetGroup.grade,
    verdictLabel: targetGroup.verdictLabel,
    activeNode: chosenNode,
    backupNodes,
    previousProxy,
    status: 'healthy',
    consecutiveFailures: 0,
    boundAt: existing?.boundAt || Date.now(),
    lastCheckedAt: targetGroup.checkedAt || Date.now(),
    lastFailover: existing ? `手动改绑至 ${targetGroup.exitIp} (${targetGroup.country})` : '',
  };

  store.bindings[pid][key] = nextBinding;
  await saveBindings(dataDir, store);

  await syncEngineFromBindings({ dataDir, config, engine, bindingsStore: store });
  await applyAccountProxyUpdates(magpieDir, pid, {
    set: { [key]: `socks5://127.0.0.1:${port}` },
  });

  await recordEvent(dataDir, {
    type: existing ? 'REBIND' : 'BIND',
    providerId: pid,
    accountKey: key,
    port,
    exitIp: targetGroup.exitIp,
    country: targetGroup.country,
    node: chosenNode,
    detail: `${pid}/${key} -> 127.0.0.1:${port} -> ${targetGroup.exitIp} (${targetGroup.country} · ${targetGroup.grade})`,
  });

  return nextBinding;
}

export async function switchSameIpIngress({ dataDir, config, engine, providerId, accountKey, nodeName }) {
  const pid = String(providerId ?? '').trim().toLowerCase();
  const key = normalizeAccountKey(accountKey);
  const store = await loadBindings(dataDir);
  const binding = store.bindings[pid]?.[key];
  if (!binding) throw new GuardError('该账号尚未绑定出口。', 'NOT_FOUND', 404);
  if (isBlockedRegionNodeName(nodeName, config.blockedCountries)) {
    throw new GuardError(`节点 ${nodeName} 名称属受限地区 (HK/香港)，已禁止切换。`);
  }
  const allGroupNodes = [binding.activeNode, ...(binding.backupNodes || [])].filter(
    (n) => !isBlockedRegionNodeName(n, config.blockedCountries),
  );
  if (!allGroupNodes.includes(nodeName)) {
    throw new GuardError('所选节点不属于该账号当前锚定出口组（同 IP 换入口只能选择同出口 IP 下的线路）。');
  }
  await engine.selectGroupNode(binding.port, nodeName);
  binding.backupNodes = allGroupNodes.filter((n) => n !== nodeName);
  binding.activeNode = nodeName;
  binding.lastFailover = `手动同 IP 换入口 -> ${nodeName}`;
  await saveBindings(dataDir, store);
  await recordEvent(dataDir, {
    type: 'L1_MANUAL_INGRESS',
    providerId: pid,
    accountKey: key,
    port: binding.port,
    exitIp: binding.exitIp,
    node: nodeName,
    detail: `同出口 IP ${binding.exitIp} 热切入口至 ${nodeName}`,
  });
  return binding;
}

export async function unbindAccount({ magpieDir, dataDir, config, engine, providerId, accountKey }) {
  const pid = String(providerId ?? '').trim().toLowerCase();
  const key = normalizeAccountKey(accountKey);
  const store = await loadBindings(dataDir);
  const binding = store.bindings[pid]?.[key];
  if (!binding) throw new GuardError('该账号当前没有由出口卫士管理的绑定。', 'NOT_FOUND', 404);

  const restoreValue = typeof binding.previousProxy === 'string' ? binding.previousProxy.trim() : '';
  if (restoreValue) {
    await applyAccountProxyUpdates(magpieDir, pid, { set: { [key]: restoreValue } });
  } else {
    await applyAccountProxyUpdates(magpieDir, pid, { remove: [key] });
  }

  delete store.bindings[pid][key];
  if (Object.keys(store.bindings[pid]).length === 0) {
    delete store.bindings[pid];
  }
  await saveBindings(dataDir, store);
  await syncEngineFromBindings({ dataDir, config, engine, bindingsStore: store });

  await recordEvent(dataDir, {
    type: 'UNBIND',
    providerId: pid,
    accountKey: key,
    port: binding.port,
    exitIp: binding.exitIp,
    detail: restoreValue ? `解绑并恢复原代理 ${restoreValue}` : '解绑并清除 accountProxies 项',
  });

  return { unbound: true, restored: restoreValue || null };
}

export async function autoAssignAccounts({ magpieDir, dataDir, config, engine, providerId = '', takeoverLocalProxies = false }) {
  const providers = await listMagpieProviders(magpieDir, config);
  const targetIds = providerId
    ? [String(providerId).trim().toLowerCase()]
    : config.managedProviders;

  const store = await loadBindings(dataDir);
  const exits = await loadExits(dataDir);
  const assigned = [];
  const skipped = [];
  const failed = [];
  const proxyUpdatesByProvider = new Map();

  for (const pid of targetIds) {
    const prov = providers.find((p) => p.id === pid);
    if (!prov) continue;
    for (const acc of prov.accounts) {
      const existing = store.bindings[pid]?.[acc.accountKey];
      if (existing) {
        if (acc.caseMismatch || acc.currentProxy !== `socks5://127.0.0.1:${existing.port}`) {
          if (!proxyUpdatesByProvider.has(pid)) proxyUpdatesByProvider.set(pid, {});
          proxyUpdatesByProvider.get(pid)[acc.accountKey] = `socks5://127.0.0.1:${existing.port}`;
        }
        continue;
      }
      if (acc.externalProxy && !(takeoverLocalProxies && acc.externalLocalProxy)) {
        skipped.push({ providerId: pid, accountKey: acc.accountKey, reason: `保留外部代理 (${acc.currentProxy})` });
        continue;
      }
      const { usedIps, usedSubnets, usedCountries } = collectUsedResources(store);
      const group = chooseBestExitGroup(exits, usedIps, usedSubnets, usedCountries);
      if (!group) {
        failed.push({ providerId: pid, accountKey: acc.accountKey, reason: '无更多未占用的纯净出口' });
        continue;
      }
      const port = allocatePort(config, store);
      const backupNodes = group.ingresses.map((i) => i.name).filter((n) => n !== group.bestNode);
      if (!store.bindings[pid]) store.bindings[pid] = {};
      store.bindings[pid][acc.accountKey] = {
        port,
        exitIp: group.exitIp,
        subnet24: group.subnet24 || subnet24Of(group.exitIp),
        pinnedCountry: group.country,
        city: group.city || '',
        isp: group.isp || '',
        asn: group.asn || '',
        hosting: group.hosting,
        exclusive: Boolean(group.exclusive),
        grade: group.grade,
        verdictLabel: group.verdictLabel,
        activeNode: group.bestNode,
        backupNodes,
        previousProxy: acc.currentProxy || '',
        status: 'healthy',
        consecutiveFailures: 0,
        boundAt: Date.now(),
        lastCheckedAt: group.checkedAt || Date.now(),
        lastFailover: '',
      };
      if (!proxyUpdatesByProvider.has(pid)) proxyUpdatesByProvider.set(pid, {});
      proxyUpdatesByProvider.get(pid)[acc.accountKey] = `socks5://127.0.0.1:${port}`;
      assigned.push({
        providerId: pid,
        accountKey: acc.accountKey,
        port,
        exitIp: group.exitIp,
        country: group.country,
        grade: group.grade,
        node: group.bestNode,
      });
    }
  }

  if (assigned.length > 0) {
    await saveBindings(dataDir, store);
    await syncEngineFromBindings({ dataDir, config, engine, bindingsStore: store });
  }

  for (const [pid, setMap] of proxyUpdatesByProvider.entries()) {
    await applyAccountProxyUpdates(magpieDir, pid, { set: setMap });
  }

  if (assigned.length > 0) {
    await recordEvent(dataDir, {
      type: 'AUTO_ASSIGN',
      detail: `一键分配 ${assigned.length} 个账号，跳过 ${skipped.length} 个，未分配 ${failed.length} 个`,
    });
  }

  return { assigned, skipped, failed };
}

export async function pruneOrphanBindings({ magpieDir, dataDir, config, engine, providerId = '' }) {
  const providers = await listMagpieProviders(magpieDir, config);
  const store = await loadBindings(dataDir);
  const removed = [];

  for (const [pid, accountMap] of Object.entries(store.bindings)) {
    if (providerId && pid !== providerId.toLowerCase()) continue;
    if (!isRecord(accountMap)) continue;
    const prov = providers.find((p) => p.id === pid);
    if (!prov || prov.accounts.length === 0) continue;
    const activeKeys = new Set(prov.accounts.map((a) => a.accountKey));
    for (const accKey of Object.keys(accountMap)) {
      if (activeKeys.has(accKey)) continue;
      removed.push({ providerId: pid, accountKey: accKey, port: accountMap[accKey]?.port });
      delete store.bindings[pid][accKey];
    }
    if (Object.keys(store.bindings[pid]).length === 0) {
      delete store.bindings[pid];
    }
  }

  if (removed.length > 0) {
    await saveBindings(dataDir, store);
    await syncEngineFromBindings({ dataDir, config, engine, bindingsStore: store });
    await recordEvent(dataDir, {
      type: 'PRUNE_ORPHANS',
      detail: `已清理 ${removed.length} 个在 Magpie 中删除的账号绑定并释放端口`,
    });
  }
  return { removed };
}

export async function runHealthCheck({ dataDir, config, engine, providerId = '', accountKey = '', prober = probeThroughLocalPort }) {
  const store = await loadBindings(dataDir);
  const exits = await loadExits(dataDir);
  const blocked = new Set((config.blockedCountries || []).map((c) => c.toUpperCase()));
  const items = flattenBindings(store).filter((b) => {
    if (providerId && b.providerId !== providerId.toLowerCase()) return false;
    if (accountKey && b.accountKey !== normalizeAccountKey(accountKey)) return false;
    return true;
  });

  if (items.length === 0) {
    return { checked: 0, results: [] };
  }

  if (!engine.running) {
    await syncEngineFromBindings({ dataDir, config, engine, bindingsStore: store });
  }

  const results = [];

  for (const item of items) {
    const binding = store.bindings[item.providerId]?.[item.accountKey];
    if (!binding) continue;

    const { usedIps, usedSubnets, usedCountries } = collectUsedResources(store, `${item.providerId}:${item.accountKey}`);
    if (Array.isArray(binding.backupNodes)) {
      binding.backupNodes = binding.backupNodes.filter((n) => !isBlockedRegionNodeName(n, config.blockedCountries));
    }
    const activeBlockedByName = isBlockedRegionNodeName(binding.activeNode, config.blockedCountries);
    let probe = await prober(binding.port, config, { dataDir });
    let healthy = Boolean(!activeBlockedByName && probe.ok && probe.ip && !blocked.has(probe.country));
    let collision = Boolean(probe.ip && usedIps.has(probe.ip));
    let action = 'ok';

    if (!healthy && Array.isArray(binding.backupNodes) && binding.backupNodes.length > 0) {
      for (const altNode of [...binding.backupNodes]) {
        if (isBlockedRegionNodeName(altNode, config.blockedCountries)) continue;
        try {
          await engine.selectGroupNode(binding.port, altNode);
          const altProbe = await prober(binding.port, config, { dataDir });
          if (altProbe.ok && altProbe.ip && !blocked.has(altProbe.country) && !usedIps.has(altProbe.ip)) {
            const oldNode = binding.activeNode;
            binding.activeNode = altNode;
            binding.backupNodes = [
              ...(activeBlockedByName ? [] : [oldNode]),
              ...binding.backupNodes.filter((n) => n !== altNode),
            ];
            probe = altProbe;
            healthy = true;
            collision = false;
            action = 'L1_INGRESS_FAILOVER';
            binding.lastFailover = `L1 同 IP 切入口：${oldNode} -> ${altNode}`;
            await recordEvent(dataDir, {
              type: 'L1_INGRESS_FAILOVER',
              providerId: item.providerId,
              accountKey: item.accountKey,
              port: binding.port,
              exitIp: altProbe.ip,
              node: altNode,
              detail: binding.lastFailover,
            });
            break;
          }
        } catch {
        }
      }
      if (!healthy) {
        await engine.selectGroupNode(binding.port, binding.activeNode).catch(() => {});
      }
    }

    if (healthy && !collision) {
      const verdict = classifyExitEvidence(probe, { exclusive: binding.exclusive }, config.blockedCountries);
      binding.exitIp = probe.ip;
      binding.subnet24 = subnet24Of(probe.ip);
      binding.pinnedCountry = binding.pinnedCountry || probe.country;
      binding.grade = verdict.grade;
      binding.verdictLabel = verdict.label;
      if (probe.isp) binding.isp = probe.isp;
      if (probe.asn) binding.asn = probe.asn;
      if (probe.hosting !== null) binding.hosting = probe.hosting;
      binding.status = 'healthy';
      binding.consecutiveFailures = 0;
      binding.lastCheckedAt = Date.now();
    } else if (healthy && collision) {
      binding.exitIp = probe.ip;
      binding.subnet24 = subnet24Of(probe.ip);
      binding.status = 'collision';
      binding.consecutiveFailures = (binding.consecutiveFailures || 0) + 1;
      binding.lastCheckedAt = Date.now();
      action = 'IP_COLLISION';
      await recordEvent(dataDir, {
        type: 'IP_COLLISION',
        providerId: item.providerId,
        accountKey: item.accountKey,
        port: binding.port,
        exitIp: probe.ip,
        detail: `动态 IP 漂移导致与其它账号碰撞：${probe.ip}`,
      });
    } else {
      binding.consecutiveFailures = (binding.consecutiveFailures || 0) + 1;
      binding.lastCheckedAt = Date.now();

      if (config.allowL2SameCountryFailover && binding.consecutiveFailures >= config.failThreshold && binding.pinnedCountry) {
        const l2ExcludedIps = new Set(usedIps);
        if (binding.exitIp) l2ExcludedIps.add(binding.exitIp);
        const replacement = chooseBestExitGroup(exits, l2ExcludedIps, usedSubnets, usedCountries, {
          requireCountry: binding.pinnedCountry,
          minGrade: 'B',
          allowFallbackC: false,
          blockedCountries: config.blockedCountries,
        });
        if (replacement) {
          const allowedRepIngresses = allowedIngressesForGroup(replacement, config.blockedCountries);
          const repNode = allowedRepIngresses[0]?.name || replacement.bestNode;
          try {
            await engine.selectGroupNode(binding.port, repNode);
            const repProbe = await prober(binding.port, config, { dataDir });
            if (repProbe.ok && repProbe.ip && !usedIps.has(repProbe.ip) && repProbe.country === binding.pinnedCountry) {
              binding.exitIp = repProbe.ip;
              binding.subnet24 = subnet24Of(repProbe.ip);
              binding.activeNode = repNode;
              binding.backupNodes = allowedRepIngresses.map((i) => i.name).filter((n) => n !== repNode);
              binding.grade = replacement.grade;
              binding.verdictLabel = replacement.verdictLabel;
              binding.isp = replacement.isp || repProbe.isp || '';
              binding.asn = replacement.asn || repProbe.asn || '';
              binding.hosting = replacement.hosting;
              binding.exclusive = Boolean(replacement.exclusive);
              binding.status = 'healthy';
              binding.consecutiveFailures = 0;
              binding.lastFailover = `L2 同国(${binding.pinnedCountry})换绑 -> ${repProbe.ip}`;
              action = 'L2_SAME_COUNTRY_FAILOVER';
              await recordEvent(dataDir, {
                type: 'L2_SAME_COUNTRY_FAILOVER',
                providerId: item.providerId,
                accountKey: item.accountKey,
                port: binding.port,
                exitIp: repProbe.ip,
                country: binding.pinnedCountry,
                node: replacement.bestNode,
                detail: binding.lastFailover,
              });
            } else {
              await engine.selectGroupNode(binding.port, binding.activeNode).catch(() => {});
            }
          } catch {
            await engine.selectGroupNode(binding.port, binding.activeNode).catch(() => {});
          }
        }
      }

      if (action !== 'L2_SAME_COUNTRY_FAILOVER') {
        binding.status = binding.consecutiveFailures >= config.failThreshold ? 'circuit_open' : 'degraded';
        action = binding.status === 'circuit_open' ? 'L3_FAIL_CLOSED' : 'DEGRADED';
        await recordEvent(dataDir, {
          type: action,
          providerId: item.providerId,
          accountKey: item.accountKey,
          port: binding.port,
          exitIp: binding.exitIp,
          detail: binding.status === 'circuit_open'
            ? `连续失败 ${binding.consecutiveFailures} 次，触发 L3 Fail-Closed 熔断（保持独立端口不回退全局）`
            : `巡检失败 (${probe.error || '不可达'})，计数 ${binding.consecutiveFailures}/${config.failThreshold}`,
        });
      }
    }

    results.push({
      providerId: item.providerId,
      accountKey: item.accountKey,
      port: binding.port,
      status: binding.status,
      exitIp: binding.exitIp,
      activeNode: binding.activeNode,
      action,
      tlsMs: probe.tlsMs,
      totalMs: probe.totalMs,
      error: probe.error || '',
    });
  }

  await saveBindings(dataDir, store);
  return { checked: results.length, results };
}
