import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdir, unlink } from 'node:fs/promises';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { GuardError, isMissing, isRecord, readText, writeFileAtomic, writeJsonAtomic } from './files.mjs';
import { resolveMihomoBinary } from './mihomo-locate.mjs';
import { probeThroughLocalPort } from './probe.mjs';

function isPortAvailable(port) {
  return new Promise((resolve) => {
    const srv = createServer();
    srv.once('error', () => resolve(false));
    srv.listen(port, '127.0.0.1', () => {
      srv.close(() => resolve(true));
    });
  });
}

async function findAvailablePort(startPort, maxTries = 64, reserved = new Set()) {
  const base = Math.max(1024, Math.min(65000, Number(startPort) || 35900));
  for (let offset = 0; offset < maxTries; offset++) {
    const port = base + offset;
    if (port > 65535 || reserved.has(port)) continue;
    if (await isPortAvailable(port)) {
      reserved.add(port);
      return port;
    }
  }
  return null;
}

function buildCleanSpawnEnv() {
  const env = { ...process.env };
  for (const key of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy']) {
    delete env[key];
  }
  return env;
}

export function buildMihomoDnsConfig() {
  return {
    enable: true,
    ipv6: true,
    'enhanced-mode': 'redir-host',
    'use-hosts': true,
    'use-system-hosts': true,
    'default-nameserver': ['223.5.5.5', '119.29.29.29', '1.1.1.1', '8.8.8.8'],
    nameserver: [
      'https://223.5.5.5/dns-query',
      'https://1.12.12.12/dns-query',
      'https://1.1.1.1/dns-query',
      'https://8.8.8.8/dns-query',
      '223.5.5.5',
      '1.1.1.1',
    ],
    'proxy-server-nameserver': [
      'https://223.5.5.5/dns-query',
      'https://1.12.12.12/dns-query',
      'https://1.1.1.1/dns-query',
      'https://8.8.8.8/dns-query',
      '223.5.5.5',
      '1.1.1.1',
    ],
  };
}

function collectProxyDependencies(allProxies, initialNames) {
  const byName = new Map();
  for (const p of allProxies) {
    if (p && typeof p.name === 'string' && !byName.has(p.name)) {
      byName.set(p.name, p);
    }
  }
  const needed = new Set();
  const queue = [...initialNames];
  while (queue.length > 0) {
    const name = queue.shift();
    if (!name || needed.has(name)) continue;
    const node = byName.get(name);
    if (!node) continue;
    needed.add(name);
    const dialer = node['dialer-proxy'];
    if (typeof dialer === 'string' && dialer && !needed.has(dialer)) {
      queue.push(dialer);
    }
  }
  return [...needed].map((name) => byName.get(name)).filter(Boolean);
}

export function validateMihomoConfig(cfg) {
  const errors = [];
  const proxyNames = new Set();
  for (const p of cfg.proxies || []) {
    if (!p?.name) {
      errors.push('存在无名称的代理节点');
      continue;
    }
    if (proxyNames.has(p.name)) {
      errors.push(`代理节点名称重复：${p.name}`);
    }
    proxyNames.add(p.name);
  }
  const groupNames = new Set();
  for (const g of cfg['proxy-groups'] || []) {
    if (!g?.name) {
      errors.push('存在无名称的策略组');
      continue;
    }
    if (groupNames.has(g.name) || proxyNames.has(g.name)) {
      errors.push(`策略组名称冲突：${g.name}`);
    }
    groupNames.add(g.name);
  }
  const ports = new Set();
  for (const l of cfg.listeners || []) {
    if (!Number.isInteger(l?.port) || l.port < 1 || l.port > 65535) {
      errors.push(`监听端口无效：${l?.port}`);
      continue;
    }
    if (ports.has(l.port)) {
      errors.push(`监听端口重复：${l.port}`);
    }
    ports.add(l.port);
    if (l.proxy && !groupNames.has(l.proxy) && !proxyNames.has(l.proxy) && l.proxy !== 'REJECT') {
      errors.push(`监听器 ${l.name} 指向不存在的策略组：${l.proxy}`);
    }
  }
  for (const p of cfg.proxies || []) {
    const dialer = p['dialer-proxy'];
    if (typeof dialer === 'string' && dialer && !proxyNames.has(dialer) && !groupNames.has(dialer)) {
      errors.push(`节点 ${p.name} 的 dialer-proxy 不存在：${dialer}`);
    }
  }
  return errors;
}

export function buildEgressMihomoConfig({ allProxies, activeBindings, controllerPort, secret }) {
  const uniqueAll = [];
  const seenNames = new Set();
  for (const p of allProxies || []) {
    if (!p?.name || seenNames.has(p.name)) continue;
    seenNames.add(p.name);
    uniqueAll.push(p);
  }

  const allNodeNames = uniqueAll.map((p) => p.name);
  const proxyGroups = [];
  const listeners = [];

  for (const b of activeBindings || []) {
    if (!Number.isInteger(b.port)) continue;
    const groupName = `EG-${b.port}`;
    const ordered = [];
    const added = new Set();
    const pushName = (n) => {
      if (n && seenNames.has(n) && !added.has(n)) {
        added.add(n);
        ordered.push(n);
      }
    };
    pushName(b.activeNode);
    for (const alt of b.backupNodes || []) pushName(alt);
    for (const anyName of allNodeNames) pushName(anyName);
    ordered.push('REJECT');

    proxyGroups.push({
      name: groupName,
      type: 'select',
      proxies: ordered,
    });

    listeners.push({
      name: `in-${b.port}`,
      type: 'mixed',
      port: b.port,
      listen: '127.0.0.1',
      proxy: groupName,
    });
  }

  const cfg = {
    'allow-lan': false,
    'bind-address': '127.0.0.1',
    'external-controller': `127.0.0.1:${controllerPort}`,
    secret,
    mode: 'rule',
    ipv6: true,
    'tcp-concurrent': true,
    'unified-delay': true,
    'log-level': 'warning',
    profile: { 'store-selected': false },
    dns: buildMihomoDnsConfig(),
    proxies: uniqueAll,
    'proxy-groups': proxyGroups,
    listeners,
    rules: ['MATCH,REJECT'],
  };

  const errors = validateMihomoConfig(cfg);
  if (errors.length > 0) {
    throw new GuardError(`Mihomo 配置自检失败：${errors.slice(0, 3).join('；')}`);
  }
  return cfg;
}

export class MihomoEngine {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.workDir = join(dataDir, 'mihomo');
    this.configPath = join(this.workDir, 'mihomo-egress.json');
    this.pidPath = join(this.workDir, 'mihomo-egress.pid');
    this.secret = randomUUID();
    this.controllerPort = 35681;
    this.child = null;
    this.running = false;
    this.binaryPath = '';
    this.binarySource = '';
    this.issue = '';
    this.logs = [];
  }

  pushLog(stream, chunk) {
    const lines = String(chunk ?? '').split(/\r?\n/).filter(Boolean);
    const stamp = new Date().toISOString();
    for (const line of lines) {
      this.logs.push(`[${stamp}] [${stream}] ${line}`);
    }
    if (this.logs.length > 250) {
      this.logs.splice(0, this.logs.length - 250);
    }
  }

  getStatus(configuredBinary = '') {
    const resolved = resolveMihomoBinary(configuredBinary, this.dataDir);
    return {
      running: this.running,
      pid: this.child?.pid ?? null,
      controllerPort: this.controllerPort,
      binary: this.binaryPath || resolved.binary,
      binarySource: this.binarySource || resolved.source,
      candidates: resolved.candidates,
      issue: this.issue,
      logs: this.logs.slice(-80),
    };
  }

  async cleanupStalePid() {
    const raw = await readText(this.pidPath, null);
    if (!raw) return;
    const pid = Number(raw.trim());
    if (Number.isInteger(pid) && pid > 0 && pid !== process.pid) {
      try {
        process.kill(pid, 'SIGTERM');
        await sleep(300);
      } catch {
      }
    }
    await unlink(this.pidPath).catch((error) => {
      if (!isMissing(error)) throw error;
    });
  }

  async api(path, init = {}) {
    const headers = {
      Authorization: `Bearer ${this.secret}`,
      'Content-Type': 'application/json',
      ...(init.headers || {}),
    };
    return fetch(`http://127.0.0.1:${this.controllerPort}${path}`, {
      ...init,
      headers,
      signal: init.signal || AbortSignal.timeout(4000),
    });
  }

  async waitUntilReady(timeoutMs = 8000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (!this.child || this.child.exitCode !== null) {
        return false;
      }
      try {
        const res = await this.api('/version', { signal: AbortSignal.timeout(800) });
        if (res.ok) return true;
      } catch {
      }
      await sleep(120);
    }
    return false;
  }

  async syncConfig({ allProxies, activeBindings, controllerPort, configuredBinary }) {
    this.controllerPort = controllerPort;
    const resolved = resolveMihomoBinary(configuredBinary, this.dataDir);
    if (!resolved.binary) {
      this.issue = '未找到 Mihomo 可执行文件，请在设置中指定 mihomo.exe 路径。';
      throw new GuardError(this.issue, 'NO_MIHOMO', 400);
    }
    this.binaryPath = resolved.binary;
    this.binarySource = resolved.source;

    await mkdir(this.workDir, { recursive: true, mode: 0o700 });
    const cfg = buildEgressMihomoConfig({
      allProxies,
      activeBindings,
      controllerPort,
      secret: this.secret,
    });
    await writeJsonAtomic(this.configPath, cfg);

    if (this.running && this.child && this.child.exitCode === null) {
      try {
        const res = await this.api('/configs?force=true', {
          method: 'PUT',
          body: JSON.stringify({ path: this.configPath }),
          signal: AbortSignal.timeout(5000),
        });
        if (res.ok || res.status === 204) {
          this.issue = '';
          return { reloaded: true, restarted: false };
        }
        const detail = await res.text().catch(() => '');
        this.pushLog('api', `reload returned ${res.status}: ${detail}`);
      } catch (error) {
        this.pushLog('api', `reload failed: ${error instanceof Error ? error.message : String(error)}`);
      }
    }

    await this.stop();
    await this.cleanupStalePid();

    const free = await isPortAvailable(controllerPort);
    if (!free) {
      this.issue = `Mihomo 控制端口 ${controllerPort} 已被占用，请在设置中更换。`;
      throw new GuardError(this.issue, 'PORT_IN_USE', 409);
    }

    const child = spawn(this.binaryPath, ['-d', this.workDir, '-f', this.configPath], {
      windowsHide: true,
      env: buildCleanSpawnEnv(),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    this.child = child;
    child.stdout?.on('data', (chunk) => this.pushLog('stdout', chunk));
    child.stderr?.on('data', (chunk) => this.pushLog('stderr', chunk));
    child.once('exit', (code, signal) => {
      if (this.child !== child) return;
      this.running = false;
      this.child = null;
      this.pushLog('exit', `Mihomo exited (code=${code}, signal=${signal})`);
      if (code !== 0 && code !== null) {
        this.issue = `Mihomo 异常退出 (code=${code})，请查看日志。`;
      }
    });

    if (child.pid) {
      await writeFileAtomic(this.pidPath, `${child.pid}\n`);
    }

    const ok = await this.waitUntilReady(8000);
    if (!ok) {
      await this.stop();
      const tail = this.logs.slice(-4).join(' | ');
      this.issue = `Mihomo 启动失败。${tail ? `最近日志：${tail}` : ''}`;
      throw new GuardError(this.issue, 'MIHOMO_START_FAILED', 500);
    }

    this.running = true;
    this.issue = '';
    return { reloaded: false, restarted: true };
  }

  async selectGroupNode(port, nodeName) {
    if (!this.running) {
      throw new GuardError('Mihomo 未运行，无法热切换节点。', 'MIHOMO_NOT_RUNNING', 409);
    }
    const groupName = `EG-${port}`;
    const res = await this.api(`/proxies/${encodeURIComponent(groupName)}`, {
      method: 'PUT',
      body: JSON.stringify({ name: nodeName }),
      signal: AbortSignal.timeout(4000),
    });
    if (res.status !== 204 && !res.ok) {
      const text = await res.text().catch(() => '');
      throw new GuardError(`Mihomo 拒绝切换 ${groupName} -> ${nodeName} (HTTP ${res.status}): ${text}`);
    }
  }

  async stop() {
    const child = this.child;
    this.child = null;
    this.running = false;
    if (child && child.exitCode === null) {
      try {
        child.kill('SIGTERM');
      } catch {
      }
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
          }
          resolve();
        }, 2500);
        child.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    await unlink(this.pidPath).catch((error) => {
      if (!isMissing(error)) throw error;
    });
  }
}

async function runWithConcurrency(items, concurrency, worker) {
  const results = new Array(items.length);
  let cursor = 0;
  const run = async () => {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await worker(items[idx], idx);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, run));
  return results;
}

export async function probeNodesWithTempMihomo({
  dataDir,
  config,
  allProxies,
  targetNodes,
  metaByName,
  onProgress,
  onLog,
}) {
  const resolved = resolveMihomoBinary(config.mihomoPath, dataDir);
  if (!resolved.binary) {
    throw new GuardError('未找到 Mihomo 可执行文件，请先在设置中配置 mihomo.exe 路径。', 'NO_MIHOMO', 400);
  }
  const probeDir = join(dataDir, 'probe-run');
  await mkdir(probeDir, { recursive: true, mode: 0o700 });
  const batchSize = Math.max(4, Math.min(config.probePortCount || 24, 32));
  const totalBatches = Math.ceil(targetNodes.length / batchSize);
  const probed = [];
  let doneCount = 0;

  const logLine = (stream, message) => {
    if (typeof onLog === 'function' && message) {
      onLog(stream, message);
    }
  };

  for (let offset = 0, batchIndex = 1; offset < targetNodes.length; offset += batchSize, batchIndex++) {
    const slice = targetNodes.slice(offset, offset + batchSize);
    const deps = collectProxyDependencies(allProxies, slice.map((n) => n.name));
    const depNames = new Set(deps.map((d) => d.name));
    const reserved = new Set();
    const ctrlPort = await findAvailablePort(config.probeControllerPort, 64, reserved);
    if (!ctrlPort) {
      throw new GuardError(`探测控制端口 ${config.probeControllerPort} 附近无可用端口。`, 'PORT_IN_USE', 409);
    }

    const listeners = [];
    const slotMap = [];
    let nextPort = config.probePortStart;

    for (let i = 0; i < slice.length; i++) {
      const node = slice[i];
      if (!depNames.has(node.name)) continue;
      const port = await findAvailablePort(nextPort, 200, reserved);
      if (!port) {
        throw new GuardError(`探测监听端口段 ${config.probePortStart} 附近无可用端口。`, 'PORT_IN_USE', 409);
      }
      nextPort = port + 1;
      listeners.push({
        name: `probe-${i}`,
        type: 'socks',
        port,
        listen: '127.0.0.1',
        proxy: node.name,
      });
      slotMap.push({ node, port });
    }

    if (slotMap.length === 0) continue;

    const secret = randomUUID();
    const cfgPath = join(probeDir, 'probe-config.json');
    const probeCfg = {
      'allow-lan': false,
      'bind-address': '127.0.0.1',
      'external-controller': `127.0.0.1:${ctrlPort}`,
      secret,
      mode: 'rule',
      ipv6: true,
      'tcp-concurrent': true,
      'unified-delay': true,
      'log-level': 'warning',
      profile: { 'store-selected': false },
      dns: buildMihomoDnsConfig(),
      proxies: deps,
      listeners,
      rules: ['MATCH,REJECT'],
    };
    await writeJsonAtomic(cfgPath, probeCfg);

    logLine('probe', `启动探测批次 ${batchIndex}/${totalBatches}（${slotMap.length} 个节点，控制端口 ${ctrlPort}）`);

    const child = spawn(resolved.binary, ['-d', probeDir, '-f', cfgPath], {
      windowsHide: true,
      env: buildCleanSpawnEnv(),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const stderrLines = [];
    let loggedWarnings = 0;
    const captureOutput = (stream, chunk) => {
      const text = String(chunk ?? '');
      stderrLines.push(text);
      for (const line of text.split(/\r?\n/).filter(Boolean)) {
        if (/level=(warning|error|fatal)/i.test(line) && loggedWarnings < 25) {
          loggedWarnings++;
          logLine(stream, line);
        }
      }
    };
    child.stdout?.on('data', (c) => captureOutput('probe', c));
    child.stderr?.on('data', (c) => captureOutput('probe-err', c));

    try {
      const deadline = Date.now() + 7000;
      let ready = false;
      while (Date.now() < deadline && child.exitCode === null) {
        try {
          const res = await fetch(`http://127.0.0.1:${ctrlPort}/version`, {
            headers: { Authorization: `Bearer ${secret}` },
            signal: AbortSignal.timeout(600),
          });
          if (res.ok) {
            ready = true;
            break;
          }
        } catch {
        }
        await sleep(100);
      }

      if (!ready) {
        const msg = stderrLines.join('').trim().slice(-240);
        logLine('probe-err', `探测 Mihomo 启动失败：${msg || '端口冲突或配置不兼容'}`);
        throw new GuardError(`探测用 Mihomo 启动失败：${msg || '端口冲突或配置不兼容'}`);
      }

      const batchResults = await runWithConcurrency(slotMap, Math.min(12, slotMap.length), async (slot) => {
        const probe = await probeThroughLocalPort(slot.port, config, { dataDir, skipAsn: true });
        doneCount++;
        if (typeof onProgress === 'function') {
          onProgress({ done: doneCount, total: targetNodes.length, nodeName: slot.node.name, probe });
        }
        return {
          nodeName: slot.node.name,
          sourceMeta: metaByName.get(slot.node.name) || { exclusive: false },
          probe,
        };
      });

      const batchReachable = batchResults.filter((r) => Boolean(r.probe?.ip)).length;
      logLine('probe', `批次 ${batchIndex}/${totalBatches} 完成：获取公网 IP ${batchReachable}/${batchResults.length}`);
      probed.push(...batchResults);
    } finally {
      if (child.exitCode === null) {
        try {
          child.kill('SIGTERM');
        } catch {
        }
        await new Promise((resolve) => {
          const timer = setTimeout(() => {
            try {
              child.kill('SIGKILL');
            } catch {
            }
            resolve();
          }, 1500);
          child.once('exit', () => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
      await sleep(120);
    }
  }

  return probed;
}

export function isRecordValidProxy(value) {
  return isRecord(value) && typeof value.name === 'string' && typeof value.type === 'string';
}
