import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, watch } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { createServer } from 'node:http';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { detectBrowserBinary, launchIsolatedBrowser } from './browser.mjs';
import { loadConfig, resolveDataDir, saveConfig } from './config.mjs';
import { loadDegradeState, runDegradeCheck } from './degrade.mjs';
import { loadFingerprintState, runFingerprintCheck } from './fingerprint.mjs';
import { GuardError, isMissing, isRecord, readJson, writeJsonAtomic } from './files.mjs';
import { listMagpieProviders, pruneStaleAccountProxies } from './magpie-store.mjs';
import { MihomoEngine, probeNodesWithTempMihomo } from './mihomo.mjs';
import { installMihomoBinary, MIHOMO_VERSION } from './mihomo-download.mjs';
import {
  autoAssignAccounts,
  bindAccount,
  detectIpCollisions,
  flattenBindings,
  loadBindings,
  loadEvents,
  pruneOrphanBindings,
  recordEvent,
  runHealthCheck,
  switchSameIpIngress,
  syncEngineFromBindings,
  unbindAccount,
} from './planner.mjs';
import { enrichExitGroupsAsn, foldExitGroups, isBlockedRegionNodeName, loadExits, saveExits } from './probe.mjs';
import { addSource, collectAllNodes, loadSources, refreshSubscriptionSource, removeSource } from './sources.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const UI_DIR = join(__dirname, '..', 'ui');
const PKG_VERSION = (() => {
  try {
    const parsed = JSON.parse(readFileSync(join(__dirname, '..', 'package.json'), 'utf8'));
    return typeof parsed?.version === 'string' && parsed.version.trim() ? parsed.version.trim() : '0.1.0';
  } catch {
    return '0.1.0';
  }
})();
const MAX_BODY_BYTES = 5 * 1024 * 1024;

function readRequestBody(req, limit = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(new GuardError('请求体超过允许大小。', 'PAYLOAD_TOO_LARGE', 413));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function handoffProof(key, host, nonce) {
  return createHmac('sha256', key).update(`egress-guard-handoff:${host}:${nonce}`).digest('hex');
}

function contentTypeFor(pathname) {
  if (pathname.endsWith('.js')) return 'application/javascript; charset=utf-8';
  if (pathname.endsWith('.css')) return 'text/css; charset=utf-8';
  if (pathname.endsWith('.svg')) return 'image/svg+xml';
  if (pathname.endsWith('.html')) return 'text/html; charset=utf-8';
  return 'application/octet-stream';
}

export async function startGuardService({ magpieDir, hostOptions = {}, portOverride }) {
  const dataDir = resolveDataDir(magpieDir);
  let currentHostOptions = isRecord(hostOptions) ? { ...hostOptions } : {};
  let config = await loadConfig(dataDir, currentHostOptions);
  const servicePort = portOverride || config.servicePort;
  const sessionPath = join(dataDir, `session-${servicePort}.json`);
  const savedSession = await readJson(sessionPath, null);
  const sessionToken = typeof savedSession === 'string' && /^[\da-f-]{36}$/i.test(savedSession)
    ? savedSession
    : randomUUID();
  if (sessionToken !== savedSession) {
    await writeJsonAtomic(sessionPath, sessionToken);
  }
  const leaseKey = randomUUID();
  const leasePath = join(dataDir, `lease-${servicePort}.json`);
  const localHost = `127.0.0.1:${servicePort}`;
  const engine = new MihomoEngine(dataDir);

  let closing = false;
  let activeTask = null;
  let healthTimer = null;
  let degradeTimer = null;
  let degradeStartupTimer = null;
  let syncRevision = 1;
  let dirWatcher = null;
  let watchDebounce = null;

  async function computeMagpieStamp() {
    const codexHome = process.env.CODEX_HOME || join(homedir(), '.codex');
    const paths = [
      join(magpieDir, 'logins.json'),
      join(magpieDir, 'providers.json'),
      join(codexHome, 'auth.json'),
    ];
    const parts = [];
    for (const p of paths) {
      try {
        const s = await stat(p);
        parts.push(`${Math.trunc(s.mtimeMs)}:${s.size}`);
      } catch {
        parts.push('0:0');
      }
    }
    return parts.join('|');
  }

  function startMagpieWatcher() {
    if (!existsSync(magpieDir)) return;
    try {
      dirWatcher = watch(magpieDir, { persistent: false }, (_eventType, filename) => {
        const name = String(filename || '').toLowerCase();
        if (name && !name.includes('logins.json') && !name.includes('providers.json')) return;
        syncRevision++;
        if (watchDebounce) clearTimeout(watchDebounce);
        watchDebounce = setTimeout(() => {
          watchDebounce = null;
          if (closing || activeTask) return;
          void runExclusive('自动同步 Magpie 账号', async () => {
            await pruneOrphanBindings({ magpieDir, dataDir, config, engine });
            if (config.autoBindNewAccounts) {
              await autoAssignAccounts({ magpieDir, dataDir, config, engine });
            }
            syncRevision++;
          }).catch(() => {});
        }, 400);
        watchDebounce.unref?.();
      });
      dirWatcher.on('error', () => {});
    } catch {
    }
  }

  const baseHeaders = {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
  };

  const apiHeaders = {
    ...baseHeaders,
    'Access-Control-Allow-Origin': 'null',
    'Access-Control-Allow-Headers': 'X-Guard-Session, Content-Type',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  };

  const cspHeader = [
    "default-src 'none'",
    `script-src 'self' http://${localHost} http://localhost:${servicePort}`,
    `style-src 'self' 'unsafe-inline' http://${localHost} http://localhost:${servicePort}`,
    `connect-src 'self' http://${localHost} http://localhost:${servicePort}`,
    `img-src 'self' data: http://${localHost}`,
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'self' http://wails.localhost http://127.0.0.1:* http://localhost:* wails:",
  ].join('; ');

  function sendJson(res, status, payload) {
    const body = JSON.stringify(payload);
    res.writeHead(status, { ...apiHeaders, 'Content-Type': 'application/json; charset=utf-8' });
    res.end(body);
  }

  async function buildSnapshot() {
    const [providers, bindingsStore, sourcesStore, exits, events, degradeState, fingerprintState] = await Promise.all([
      listMagpieProviders(magpieDir, config),
      loadBindings(dataDir),
      loadSources(dataDir),
      loadExits(dataDir),
      loadEvents(dataDir),
      loadDegradeState(dataDir),
      loadFingerprintState(dataDir),
    ]);
    const collisions = detectIpCollisions(bindingsStore);
    const managedSet = new Set(config.managedProviders);
    let degradedCount = 0;
    let normalCount = 0;
    let authErrorCount = 0;
    let totalChecked = 0;
    const enrichedProviders = providers.map((p) => {
      const boundMap = bindingsStore.bindings[p.id] || {};
      const degradeMap = degradeState.accounts?.[p.id] || {};
      const fingerprintMap = fingerprintState.accounts?.[p.id] || {};
      return {
        ...p,
        managed: managedSet.has(p.id),
        accounts: p.accounts.map((acc) => {
          const binding = boundMap[acc.accountKey] || null;
          const degrade = degradeMap[acc.accountKey] || null;
          const fingerprint = fingerprintMap[acc.accountKey] || null;
          if (degrade && degrade.status && degrade.status !== 'skipped') {
            totalChecked += 1;
            if (degrade.status === 'degraded') degradedCount += 1;
            else if (degrade.status === 'normal') normalCount += 1;
            else if (degrade.status === 'auth_error') authErrorCount += 1;
          }
          const isColliding = Boolean(binding?.exitIp && collisions[binding.exitIp]);
          return {
            ...acc,
            binding,
            degrade,
            fingerprint,
            colliding: isColliding,
          };
        }),
      };
    });

    return {
      version: PKG_VERSION,
      syncRevision,
      magpieStamp: await computeMagpieStamp(),
      magpieDir,
      dataDir,
      config,
      mihomo: engine.getStatus(config.mihomoPath),
      browser: detectBrowserBinary(config.browserPath),
      providers: enrichedProviders,
      collisions,
      degradeSummary: {
        lastRunAt: degradeState.lastRunAt || 0,
        degradedCount,
        normalCount,
        authErrorCount,
        totalChecked,
        model: config.degradeCheckModel,
        intervalMin: config.degradeCheckIntervalMin,
      },
      sources: sourcesStore.sources.map((s) => ({
        id: s.id,
        name: s.name,
        kind: s.kind,
        exclusive: Boolean(s.exclusive),
        dialerProxy: s.dialerProxy || '',
        nodeCount: Array.isArray(s.nodes) ? s.nodes.length : 0,
        filteredCount: s.filteredCount || 0,
        updatedAt: s.updatedAt || 0,
        error: s.error || '',
        hasUrl: Boolean(s.url),
      })),
      exits,
      events: events.slice(0, 60),
      task: activeTask,
    };
  }

  async function runExclusive(name, fn) {
    if (activeTask) {
      throw new GuardError(`正在执行「${activeTask.name}」，请稍候完成后再操作。`, 'BUSY', 409);
    }
    activeTask = { name, startedAt: Date.now(), done: 0, total: 0, currentNode: '' };
    try {
      return await fn((progress) => {
        if (activeTask) {
          activeTask.done = progress.done ?? activeTask.done;
          activeTask.total = progress.total ?? activeTask.total;
          activeTask.currentNode = progress.nodeName ?? activeTask.currentNode;
        }
      });
    } finally {
      activeTask = null;
    }
  }

  function scheduleHealthCheck() {
    if (healthTimer) {
      clearInterval(healthTimer);
      healthTimer = null;
    }
    if (!config.checkIntervalMin || config.checkIntervalMin <= 0) return;
    const intervalMs = config.checkIntervalMin * 60 * 1000;
    healthTimer = setInterval(() => {
      if (closing || activeTask) return;
      void runExclusive('定时健康巡检', async () => {
        const store = await loadBindings(dataDir);
        if (flattenBindings(store).length === 0) return;
        await runHealthCheck({ dataDir, config, engine });
        syncRevision += 1;
      }).catch(() => {});
    }, intervalMs);
    healthTimer.unref?.();
  }

  function scheduleDegradeCheck() {
    if (degradeTimer) {
      clearInterval(degradeTimer);
      degradeTimer = null;
    }
    if (degradeStartupTimer) {
      clearTimeout(degradeStartupTimer);
      degradeStartupTimer = null;
    }
    if (!config.degradeCheckIntervalMin || config.degradeCheckIntervalMin <= 0) return;
    const intervalMs = config.degradeCheckIntervalMin * 60 * 1000;

    const triggerDegrade = () => {
      if (closing || activeTask) return;
      void runExclusive('定时模型降智检测', async (onProgress) => {
        const store = await loadBindings(dataDir);
        const codexBound = Object.keys(store.bindings?.codex || {});
        if (codexBound.length === 0) return;
        await runDegradeCheck({ magpieDir, dataDir, config, engine, onProgress });
        syncRevision += 1;
      }).catch(() => {});
    };

    degradeStartupTimer = setTimeout(() => {
      degradeStartupTimer = null;
      if (closing || activeTask) return;
      void loadDegradeState(dataDir).then((state) => {
        if (closing || activeTask) return;
        const elapsed = Date.now() - (state.lastRunAt || 0);
        if (elapsed >= intervalMs) {
          triggerDegrade();
        }
      }).catch(() => {});
    }, 25000);
    degradeStartupTimer.unref?.();

    degradeTimer = setInterval(triggerDegrade, intervalMs);
    degradeTimer.unref?.();
  }

  async function handleApi(req, res, pathname) {
    const origin = req.headers.origin;
    if (origin && origin !== 'null' && origin !== `http://${localHost}` && origin !== `http://localhost:${servicePort}`) {
      res.writeHead(403, baseHeaders);
      res.end();
      return;
    }
    if (req.method === 'OPTIONS') {
      res.writeHead(204, apiHeaders);
      res.end();
      return;
    }
    if (req.headers['x-guard-session'] !== sessionToken) {
      sendJson(res, 403, { error: '会话令牌无效，请刷新页面。', code: 'INVALID_SESSION' });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/revision') {
      sendJson(res, 200, {
        revision: syncRevision,
        magpieStamp: await computeMagpieStamp(),
        task: activeTask,
      });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/snapshot') {
      sendJson(res, 200, await buildSnapshot());
      return;
    }

    if (req.method !== 'POST') {
      sendJson(res, 405, { error: '不支持的请求方法。' });
      return;
    }

    const rawBody = await readRequestBody(req);
    let body = {};
    if (rawBody.trim()) {
      try {
        body = JSON.parse(rawBody);
      } catch {
        throw new GuardError('请求 JSON 格式无效。');
      }
      if (!isRecord(body)) throw new GuardError('请求体必须为 JSON 对象。');
    }

    switch (pathname) {
      case '/api/sources/add': {
        const added = await runExclusive('导入节点来源', () => addSource(dataDir, body, config.subscriptionProxy));
        await recordEvent(dataDir, {
          type: 'SOURCE_ADD',
          detail: `导入来源「${added.name}」：有效 ${added.nodes.length} 个，过滤 ${added.filteredCount} 个`,
        });
        sendJson(res, 200, { added: { id: added.id, name: added.name, nodeCount: added.nodes.length, filteredCount: added.filteredCount }, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/sources/refresh': {
        const refreshed = await runExclusive('刷新订阅来源', () => refreshSubscriptionSource(dataDir, String(body.id || ''), config.subscriptionProxy));
        await recordEvent(dataDir, {
          type: 'SOURCE_REFRESH',
          detail: `刷新来源「${refreshed.name}」：有效 ${refreshed.nodes.length} 个`,
        });
        sendJson(res, 200, { snapshot: await buildSnapshot() });
        return;
      }

      case '/api/sources/remove': {
        await runExclusive('删除节点来源', () => removeSource(dataDir, String(body.id || '')));
        sendJson(res, 200, { snapshot: await buildSnapshot() });
        return;
      }

      case '/api/probe': {
        const exits = await runExclusive('OpenAI 纯净度探测与同 IP 折叠', async (onProgress) => {
          const { proxies, metaByName } = await collectAllNodes(dataDir);
          const sourceFilter = typeof body.sourceId === 'string' && body.sourceId.trim() ? body.sourceId.trim() : '';
          const sourceNodes = sourceFilter
            ? proxies.filter((n) => metaByName.get(n.name)?.sourceId === sourceFilter)
            : proxies;
          const targetNodes = sourceNodes.filter((n) => !isBlockedRegionNodeName(n.name, config.blockedCountries));
          const skippedBlockedCount = sourceNodes.length - targetNodes.length;
          if (targetNodes.length === 0) {
            throw new GuardError('当前没有可探测的非受限地区节点，请先导入订阅或手动添加节点。');
          }
          const probed = await probeNodesWithTempMihomo({
            dataDir,
            config,
            allProxies: proxies,
            targetNodes,
            metaByName,
            onProgress,
            onLog: (stream, text) => engine.pushLog(stream, text),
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
          return folded;
        });
        sendJson(res, 200, { summary: { groups: exits.groups.length, unreachable: exits.unreachable.length }, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/bind': {
        const binding = await runExclusive('绑定账号独立出口', () => bindAccount({
          magpieDir,
          dataDir,
          config,
          engine,
          providerId: String(body.providerId || ''),
          accountKey: String(body.accountKey || ''),
          exitIp: typeof body.exitIp === 'string' ? body.exitIp.trim() : '',
          nodeName: typeof body.nodeName === 'string' ? body.nodeName.trim() : '',
          requireCountry: typeof body.requireCountry === 'string' ? body.requireCountry.trim() : '',
        }));
        sendJson(res, 200, { binding, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/auto-assign': {
        const result = await runExclusive('一键分配独立出口', () => autoAssignAccounts({
          magpieDir,
          dataDir,
          config,
          engine,
          providerId: typeof body.providerId === 'string' ? body.providerId : '',
          takeoverLocalProxies: Boolean(body.takeoverLocalProxies),
        }));
        syncRevision++;
        sendJson(res, 200, { result, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/providers/prune-stale': {
        const pid = String(body.providerId || '').trim().toLowerCase();
        const pruned = await runExclusive('清理已删账号旧代理残留', async () => {
          const r1 = await pruneStaleAccountProxies(magpieDir, pid, config);
          const r2 = await pruneOrphanBindings({ magpieDir, dataDir, config, engine, providerId: pid });
          return { staleRemoved: r1.removed, orphanRemoved: r2.removed };
        });
        if (pruned.staleRemoved.length > 0) {
          await recordEvent(dataDir, {
            type: 'PRUNE_STALE',
            providerId: pid,
            detail: `已从 providers.json 清理 ${pruned.staleRemoved.length} 条已删账号的旧代理：${pruned.staleRemoved.join(', ')}`,
          });
        }
        syncRevision++;
        sendJson(res, 200, { pruned, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/switch-ingress': {
        const binding = await runExclusive('同 IP 切换入口线路', () => switchSameIpIngress({
          dataDir,
          config,
          engine,
          providerId: String(body.providerId || ''),
          accountKey: String(body.accountKey || ''),
          nodeName: String(body.nodeName || ''),
        }));
        sendJson(res, 200, { binding, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/unbind': {
        const result = await runExclusive('解绑账号出口', () => unbindAccount({
          magpieDir,
          dataDir,
          config,
          engine,
          providerId: String(body.providerId || ''),
          accountKey: String(body.accountKey || ''),
        }));
        sendJson(res, 200, { result, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/check': {
        const result = await runExclusive('出口健康巡检', () => runHealthCheck({
          dataDir,
          config,
          engine,
          providerId: typeof body.providerId === 'string' ? body.providerId : '',
          accountKey: typeof body.accountKey === 'string' ? body.accountKey : '',
        }));
        syncRevision += 1;
        sendJson(res, 200, { result, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/degrade-check': {
        const result = await runExclusive('模型降智检测', (onProgress) => runDegradeCheck({
          magpieDir,
          dataDir,
          config,
          engine,
          accountKey: typeof body.accountKey === 'string' ? body.accountKey : '',
          onProgress,
        }));
        syncRevision += 1;
        sendJson(res, 200, { result, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/fingerprint-check': {
        const result = await runExclusive('手动深度指纹复核', (onProgress) => runFingerprintCheck({
          magpieDir,
          dataDir,
          config,
          engine,
          accountKey: typeof body.accountKey === 'string' ? body.accountKey : '',
          model: typeof body.model === 'string' ? body.model : '',
          effort: typeof body.effort === 'string' ? body.effort : 'low',
          onProgress,
        }));
        syncRevision += 1;
        sendJson(res, 200, { result, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/browser/open': {
        const store = await loadBindings(dataDir);
        const pid = String(body.providerId || '').trim().toLowerCase();
        const key = String(body.accountKey || '').trim().toLowerCase();
        const binding = store.bindings[pid]?.[key];
        if (!binding) {
          throw new GuardError('请先为该账号绑定独立出口，再启动同 IP 隔离浏览器。');
        }
        if (!engine.running) {
          await syncEngineFromBindings({ dataDir, config, engine, bindingsStore: store });
        }
        const launched = await launchIsolatedBrowser({
          dataDir,
          config,
          providerId: pid,
          accountKey: key,
          port: binding.port,
          targetUrl: typeof body.url === 'string' ? body.url : '',
        });
        await recordEvent(dataDir, {
          type: 'BROWSER_OPEN',
          providerId: pid,
          accountKey: key,
          port: binding.port,
          exitIp: binding.exitIp,
          detail: `已通过 ${launched.browser} 打开隔离登录窗口 (${launched.proxy})`,
        });
        sendJson(res, 200, { launched, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/config': {
        config = await runExclusive('保存配置', async () => {
          const next = await saveConfig(dataDir, body, {});
          const prevMihomo = config.mihomoPath;
          const prevCtrl = config.controllerPort;
          config = next;
          scheduleHealthCheck();
          scheduleDegradeCheck();
          const store = await loadBindings(dataDir);
          if (flattenBindings(store).length > 0 && (next.mihomoPath !== prevMihomo || next.controllerPort !== prevCtrl)) {
            await syncEngineFromBindings({ dataDir, config: next, engine, bindingsStore: store }).catch(() => {});
          }
          return next;
        });
        sendJson(res, 200, { config, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/mihomo/install': {
        const installed = await runExclusive(`下载并校验标准 Mihomo v${MIHOMO_VERSION}`, () => installMihomoBinary(dataDir, {
          mirror: typeof body.mirror === 'string' ? body.mirror : '',
          proxy: config.subscriptionProxy,
        }));
        config = await saveConfig(dataDir, { mihomoPath: installed.path }, {});
        await recordEvent(dataDir, {
          type: 'MIHOMO_INSTALL',
          detail: `已下载并通过 SHA-256 校验 Mihomo v${installed.version} -> ${installed.path}`,
        });
        sendJson(res, 200, { installed, snapshot: await buildSnapshot() });
        return;
      }

      case '/api/engine/restart': {
        await runExclusive('重建并启动 Mihomo', async () => {
          await engine.stop();
          await syncEngineFromBindings({ dataDir, config, engine });
        });
        sendJson(res, 200, { snapshot: await buildSnapshot() });
        return;
      }

      default:
        sendJson(res, 404, { error: '未知接口路径。' });
    }
  }

  const server = createServer(async (req, res) => {
    try {
      if (closing) {
        res.writeHead(503, baseHeaders);
        res.end();
        return;
      }
      const host = String(req.headers.host || '');
      if (host !== localHost && host !== `localhost:${servicePort}`) {
        res.writeHead(403, baseHeaders);
        res.end();
        return;
      }
      const url = new URL(req.url || '/', `http://${localHost}`);
      const pathname = url.pathname;

      if (pathname === '/_handoff' && req.method === 'POST' && !req.headers.origin) {
        const nonce = String(req.headers['x-handoff-nonce'] || '');
        const sig = String(req.headers['x-handoff-proof'] || '');
        const expected = handoffProof(leaseKey, localHost, nonce);
        if (!/^[\da-f-]{36}$/.test(nonce) || !/^[\da-f]{64}$/.test(sig) || !timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
          res.writeHead(403, baseHeaders);
          res.end();
          return;
        }
        if (activeTask) {
          res.writeHead(409, baseHeaders);
          res.end();
          return;
        }
        closing = true;
        res.writeHead(202, baseHeaders);
        res.end();
        setTimeout(() => {
          void close();
        }, 0);
        return;
      }

      if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        const theme = url.searchParams.get('theme') === 'dark' ? 'dark' : 'light';
        const html = (await readFile(join(UI_DIR, 'index.html'), 'utf8'))
          .replace('__SESSION__', sessionToken)
          .replace('__THEME__', theme);
        res.writeHead(200, {
          ...baseHeaders,
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': cspHeader,
        });
        res.end(html);
        return;
      }

      if (req.method === 'GET' && ['/app.js', '/style.css', '/icon.svg'].includes(pathname)) {
        const fileBuf = await readFile(join(UI_DIR, pathname.slice(1)));
        res.writeHead(200, {
          ...apiHeaders,
          'Content-Type': contentTypeFor(pathname),
        });
        res.end(fileBuf);
        return;
      }

      if (pathname.startsWith('/api/')) {
        await handleApi(req, res, pathname);
        return;
      }

      res.writeHead(404, baseHeaders);
      res.end();
    } catch (error) {
      if (error instanceof GuardError) {
        sendJson(res, error.status || 400, { error: error.message, code: error.code });
        return;
      }
      sendJson(res, 500, { error: error instanceof Error ? error.message : '服务内部错误。' });
    }
  });

  async function tryListen() {
    const deadline = Date.now() + 6000;
    let handoffSent = false;
    while (true) {
      try {
        await new Promise((resolve, reject) => {
          const onError = (err) => {
            server.off('listening', onListening);
            reject(err);
          };
          const onListening = () => {
            server.off('error', onError);
            resolve();
          };
          server.once('error', onError);
          server.once('listening', onListening);
          server.listen(servicePort, '127.0.0.1');
        });
        return;
      } catch (error) {
        const code = error && typeof error === 'object' && 'code' in error ? error.code : '';
        if (code !== 'EADDRINUSE') throw error;
        if (!handoffSent) {
          const oldLease = await readJson(leasePath, null);
          if (typeof oldLease === 'string' && oldLease.length > 0) {
            const nonce = randomUUID();
            const reply = await fetch(`http://${localHost}/_handoff`, {
              method: 'POST',
              signal: AbortSignal.timeout(800),
              headers: {
                'X-Handoff-Nonce': nonce,
                'X-Handoff-Proof': handoffProof(oldLease, localHost, nonce),
              },
            }).catch(() => null);
            handoffSent = reply?.status !== 409;
          }
        }
        if (Date.now() >= deadline) {
          throw new GuardError(`本地服务端口 ${servicePort} 已被占用，请在插件设置中修改端口。`, 'PORT_IN_USE', 409);
        }
        await sleep(180);
      }
    }
  }

  await tryListen();
  await writeJsonAtomic(leasePath, leaseKey);

  const initialBindings = await loadBindings(dataDir);
  if (flattenBindings(initialBindings).length > 0) {
    void syncEngineFromBindings({ dataDir, config, engine, bindingsStore: initialBindings }).catch((error) => {
      engine.pushLog('startup', error instanceof Error ? error.message : String(error));
    });
  }
  scheduleHealthCheck();
  scheduleDegradeCheck();
  startMagpieWatcher();

  const onExit = () => {
    if (healthTimer) clearInterval(healthTimer);
    if (degradeTimer) clearInterval(degradeTimer);
    if (degradeStartupTimer) clearTimeout(degradeStartupTimer);
    if (watchDebounce) clearTimeout(watchDebounce);
    if (dirWatcher) dirWatcher.close();
    if (engine.child && engine.child.exitCode === null) {
      try {
        engine.child.kill('SIGTERM');
      } catch {
      }
    }
  };
  process.once('exit', onExit);

  async function close() {
    closing = true;
    if (healthTimer) {
      clearInterval(healthTimer);
      healthTimer = null;
    }
    if (degradeTimer) {
      clearInterval(degradeTimer);
      degradeTimer = null;
    }
    if (degradeStartupTimer) {
      clearTimeout(degradeStartupTimer);
      degradeStartupTimer = null;
    }
    if (watchDebounce) {
      clearTimeout(watchDebounce);
      watchDebounce = null;
    }
    if (dirWatcher) {
      dirWatcher.close();
      dirWatcher = null;
    }
    while (activeTask) {
      await sleep(50);
    }
    await engine.stop();
    await new Promise((resolve) => server.close(() => resolve()));
    process.off('exit', onExit);
  }

  async function configure(nextOptions) {
    currentHostOptions = isRecord(nextOptions) ? { ...nextOptions } : {};
    config = await loadConfig(dataDir, currentHostOptions);
    scheduleHealthCheck();
    scheduleDegradeCheck();
    const store = await loadBindings(dataDir);
    if (flattenBindings(store).length > 0 && !engine.running) {
      await syncEngineFromBindings({ dataDir, config, engine, bindingsStore: store }).catch(() => {});
    }
  }

  return {
    port: servicePort,
    sessionToken,
    dataDir,
    engine,
    get closed() {
      return closing;
    },
    configure,
    close,
    buildSnapshot,
  };
}
