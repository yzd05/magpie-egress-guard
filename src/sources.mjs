import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { GuardError, isRecord, parseYamlText, readJson, writeJsonAtomic } from './files.mjs';
import { proxiedRequest } from './socks-fetch.mjs';

const SUPPORTED_PROTOCOLS = new Set([
  'ss',
  'ssr',
  'vmess',
  'vless',
  'trojan',
  'hysteria',
  'hysteria2',
  'tuic',
  'socks5',
  'http',
  'wireguard',
  'anytls',
  'snell',
  'mieru',
  'ssh',
]);

const RESERVED_NAMES = /^(DIRECT|REJECT|REJECT-DROP|PASS|COMPATIBLE|GLOBAL)$/i;

const FAKE_BANNER_PATTERN = /剩余流量|套餐到期|距离下次重置|到期时间|官网地址|防失联|发布页|更新订阅|重置剩余|倍率说明|公告|客服|群组|邀请|续费|expire|traffic|remaining/i;

export function isFakeInfoNode(node) {
  const host = String(node.server ?? '').trim().replace(/\.$/, '').toLowerCase();
  if (!host || host === 'invalid' || host.endsWith('.invalid')) return true;
  if (FAKE_BANNER_PATTERN.test(String(node.name ?? ''))) return true;
  return false;
}

function normalizePort(raw) {
  const num = typeof raw === 'string' ? Number(raw.trim()) : Number(raw);
  if (!Number.isInteger(num) || num < 1 || num > 65535) return null;
  return num;
}

function parseVlessUri(line) {
  const url = new URL(line);
  const port = normalizePort(url.port || '443');
  if (!url.hostname || !port || !url.username) return null;
  const params = url.searchParams;
  const name = decodeURIComponent(url.hash ? url.hash.slice(1) : '') || `vless-${url.hostname}-${port}`;
  const security = (params.get('security') || '').toLowerCase();
  const network = (params.get('type') || 'tcp').toLowerCase();
  const node = {
    name: name.trim(),
    type: 'vless',
    server: url.hostname,
    port,
    uuid: decodeURIComponent(url.username),
    udp: true,
    tls: security === 'tls' || security === 'reality',
    network,
  };
  const sni = params.get('sni') || params.get('servername');
  if (sni) node.servername = sni;
  const flow = params.get('flow');
  if (flow) node.flow = flow;
  const fp = params.get('fp');
  if (fp) node['client-fingerprint'] = fp;
  const pbk = params.get('pbk');
  if (security === 'reality' && pbk) {
    node['reality-opts'] = {
      'public-key': pbk,
      ...(params.get('sid') ? { 'short-id': params.get('sid') } : {}),
    };
  }
  if (network === 'ws') {
    const wsPath = params.get('path') || '/';
    const wsHost = params.get('host') || sni || '';
    node['ws-opts'] = {
      path: wsPath,
      ...(wsHost ? { headers: { Host: wsHost } } : {}),
    };
  }
  return node;
}

function parseProxyUriLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('vless://')) {
    try {
      return parseVlessUri(trimmed);
    } catch {
      return null;
    }
  }
  const match = /^(socks5|socks5h|http|https|ssh):\/\/(?:([^:@/\s]+)(?::([^@/\s]*))?@)?(\[[^\]]+\]|[^:@/\s]+):(\d+)(?:#(.+))?$/i.exec(trimmed);
  if (!match) return null;
  const [, rawScheme, rawUser, rawPass, rawHost, rawPort, rawTag] = match;
  const scheme = rawScheme.toLowerCase();
  const host = rawHost.replace(/^\[|\]$/g, '');
  const port = normalizePort(rawPort);
  if (!host || !port) return null;
  const tag = rawTag ? decodeURIComponent(rawTag).trim() : '';
  const type = scheme === 'socks5h' ? 'socks5' : scheme === 'https' ? 'http' : scheme;
  const node = {
    name: tag || `${type}-${host}-${port}`,
    type,
    server: host,
    port,
  };
  if (scheme === 'https') node.tls = true;
  if (type === 'socks5') node.udp = true;
  if (rawUser !== undefined) node.username = decodeURIComponent(rawUser);
  if (rawPass !== undefined) node.password = decodeURIComponent(rawPass);
  return node;
}

export async function parseNodesInput(text, options = {}) {
  const { dialerProxy = '', keepBannerNodes = false } = options;
  const raw = String(text ?? '').trim();
  if (!raw) throw new GuardError('输入内容为空。');

  const lines = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const uriNodes = [];
  let allUri = lines.length > 0;
  for (const line of lines) {
    const parsed = parseProxyUriLine(line);
    if (!parsed) {
      allUri = false;
      break;
    }
    uriNodes.push(parsed);
  }

  let rawList;
  if (allUri && uriNodes.length > 0) {
    rawList = uriNodes;
  } else {
    let doc;
    try {
      doc = await parseYamlText(raw);
    } catch {
      throw new GuardError('无法解析内容：请提供 Clash/Mihomo YAML 配置或代理 URI 列表。');
    }
    if (Array.isArray(doc)) {
      rawList = doc;
    } else if (isRecord(doc) && Array.isArray(doc.proxies)) {
      rawList = doc.proxies;
    } else if (isRecord(doc) && typeof doc.type === 'string' && typeof doc.server === 'string') {
      rawList = [doc];
    } else {
      throw new GuardError('YAML 中未找到有效的 proxies 节点列表。');
    }
  }

  const seenNames = new Set();
  const nodes = [];
  let filteredCount = 0;

  for (const item of rawList) {
    if (!isRecord(item)) {
      filteredCount++;
      continue;
    }
    const type = typeof item.type === 'string' ? item.type.trim().toLowerCase() : '';
    const name = typeof item.name === 'string' ? item.name.trim() : '';
    const server = typeof item.server === 'string' ? item.server.trim() : '';
    const port = normalizePort(item.port);
    if (!SUPPORTED_PROTOCOLS.has(type) || !name || !server || !port || RESERVED_NAMES.test(name)) {
      filteredCount++;
      continue;
    }
    if (!keepBannerNodes && isFakeInfoNode({ name, server })) {
      filteredCount++;
      continue;
    }
    if (seenNames.has(name)) {
      filteredCount++;
      continue;
    }
    seenNames.add(name);
    const cleaned = {
      ...item,
      name,
      type,
      server,
      port,
    };
    if (dialerProxy && !cleaned['dialer-proxy']) {
      cleaned['dialer-proxy'] = dialerProxy;
    }
    nodes.push(cleaned);
    if (nodes.length > 2000) {
      throw new GuardError('单个来源节点数不能超过 2000 个。');
    }
  }

  if (nodes.length === 0) {
    throw new GuardError('解析后没有可用的代理节点（可能全部被识别为无效或信息节点）。');
  }

  return { nodes, filteredCount };
}

export async function fetchSubscriptionText(link, subscriptionProxy = '') {
  let target;
  try {
    target = new URL(String(link ?? '').trim());
  } catch {
    throw new GuardError('请输入有效的 HTTPS 订阅链接。');
  }
  if (target.protocol !== 'https:') {
    throw new GuardError('订阅链接必须使用 https:// 协议。');
  }

  const userAgents = ['clash.meta', 'Clash'];
  let lastError = null;

  for (const ua of userAgents) {
    let currentUrl = target.href;
    for (let redirects = 0; redirects <= 5; redirects++) {
      let response;
      try {
        response = await proxiedRequest(currentUrl, {
          proxy: subscriptionProxy,
          method: 'GET',
          headers: { 'User-Agent': ua },
          timeoutMs: 18000,
          maxBytes: 4 * 1024 * 1024,
        });
      } catch (error) {
        lastError = error;
        break;
      }

      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.headers.location;
        if (!location || redirects === 5) {
          throw new GuardError('订阅重定向次数过多或缺少 Location。');
        }
        const nextUrl = new URL(location, currentUrl);
        if (nextUrl.protocol !== 'https:') {
          throw new GuardError('订阅只允许重定向到 HTTPS 地址。');
        }
        currentUrl = nextUrl.href;
        continue;
      }

      if (response.status < 200 || response.status >= 300) {
        lastError = new GuardError(`订阅服务器返回 HTTP ${response.status}。`);
        break;
      }

      try {
        await parseNodesInput(response.body);
        return response.body;
      } catch (parseError) {
        lastError = parseError;
        break;
      }
    }
  }

  if (lastError instanceof GuardError) throw lastError;
  throw new GuardError(`下载订阅失败：${lastError instanceof Error ? lastError.message : '网络错误'}`);
}

const sourcesFile = (dataDir) => join(dataDir, 'sources.json');

export async function loadSources(dataDir) {
  const data = await readJson(sourcesFile(dataDir), null);
  if (!isRecord(data) || !Array.isArray(data.sources)) {
    return { version: 1, sources: [] };
  }
  return data;
}

export async function saveSources(dataDir, store) {
  await writeJsonAtomic(sourcesFile(dataDir), { version: 1, sources: store.sources });
}

export async function addSource(dataDir, payload, subscriptionProxy = '') {
  const kind = payload?.kind === 'subscription' ? 'subscription' : payload?.kind === 'manual' ? 'manual' : 'yaml';
  const exclusive = Boolean(payload?.exclusive);
  const dialerProxy = typeof payload?.dialerProxy === 'string' ? payload.dialerProxy.trim() : '';
  const name = typeof payload?.name === 'string' && payload.name.trim()
    ? payload.name.trim()
    : kind === 'subscription'
      ? '订阅来源'
      : kind === 'manual'
        ? '手动独享节点'
        : 'YAML 来源';

  let rawText = '';
  let url = '';
  if (kind === 'subscription') {
    url = String(payload?.url ?? '').trim();
    rawText = await fetchSubscriptionText(url, subscriptionProxy);
  } else {
    rawText = String(payload?.text ?? '');
  }

  const parsed = await parseNodesInput(rawText, { dialerProxy });
  const store = await loadSources(dataDir);
  const entry = {
    id: randomUUID().slice(0, 8),
    name,
    kind,
    exclusive,
    ...(url ? { url } : {}),
    ...(dialerProxy ? { dialerProxy } : {}),
    filteredCount: parsed.filteredCount,
    updatedAt: Date.now(),
    error: '',
    nodes: parsed.nodes,
  };
  store.sources.push(entry);
  await saveSources(dataDir, store);
  return entry;
}

export async function refreshSubscriptionSource(dataDir, sourceId, subscriptionProxy = '') {
  const store = await loadSources(dataDir);
  const entry = store.sources.find((s) => s.id === sourceId);
  if (!entry) throw new GuardError('找不到指定的节点来源。', 'NOT_FOUND', 404);
  if (entry.kind !== 'subscription' || !entry.url) {
    throw new GuardError('只有订阅链接来源支持在线刷新。');
  }
  try {
    const rawText = await fetchSubscriptionText(entry.url, subscriptionProxy);
    const parsed = await parseNodesInput(rawText, { dialerProxy: entry.dialerProxy || '' });
    entry.nodes = parsed.nodes;
    entry.filteredCount = parsed.filteredCount;
    entry.updatedAt = Date.now();
    entry.error = '';
    await saveSources(dataDir, store);
    return entry;
  } catch (error) {
    entry.error = error instanceof Error ? error.message : '刷新失败';
    await saveSources(dataDir, store);
    throw error;
  }
}

export async function removeSource(dataDir, sourceId) {
  const store = await loadSources(dataDir);
  const before = store.sources.length;
  store.sources = store.sources.filter((s) => s.id !== sourceId);
  if (store.sources.length === before) {
    throw new GuardError('找不到指定的节点来源。', 'NOT_FOUND', 404);
  }
  await saveSources(dataDir, store);
  return store;
}

export async function collectAllNodes(dataDir) {
  const store = await loadSources(dataDir);
  const usedNames = new Set();
  const proxies = [];
  const metaByName = new Map();

  for (const source of store.sources) {
    for (const rawNode of source.nodes || []) {
      let name = rawNode.name;
      if (usedNames.has(name)) {
        name = `${rawNode.name} [${source.id}]`;
      }
      if (usedNames.has(name)) continue;
      usedNames.add(name);
      const node = name === rawNode.name ? rawNode : { ...rawNode, name };
      proxies.push(node);
      metaByName.set(name, {
        name,
        sourceId: source.id,
        sourceName: source.name,
        sourceKind: source.kind,
        exclusive: Boolean(source.exclusive),
        dialerProxy: node['dialer-proxy'] || '',
      });
    }
  }

  return { proxies, metaByName, sources: store.sources };
}
