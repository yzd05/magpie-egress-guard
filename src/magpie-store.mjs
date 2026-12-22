import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { defaultMagpieDir } from './config.mjs';
import {
  GuardError,
  isRecord,
  maskSecretKey,
  normalizeAccountKey,
  readJson,
  readText,
  sha256Hex,
  writeJsonAtomic,
} from './files.mjs';

export function parseLocalProxyPort(proxyUrl) {
  const text = String(proxyUrl ?? '').trim();
  if (!text) return null;
  try {
    const parsed = new URL(text.includes('://') ? text : `http://${text}`);
    if (!['127.0.0.1', 'localhost', '::1', '[::1]'].includes(parsed.hostname)) return null;
    const port = Number(parsed.port);
    return Number.isInteger(port) && port > 0 && port <= 65535 ? port : null;
  } catch {
    return null;
  }
}

export function isPortInRange(port, start, end) {
  return Number.isInteger(port) && port >= start && port <= end;
}

export function isLocalExternalProxy(proxyUrl, start, end) {
  const text = String(proxyUrl ?? '').trim();
  if (!text || text.startsWith('@')) return false;
  const port = parseLocalProxyPort(text);
  return port !== null && !isPortInRange(port, start, end);
}

function decodeJwtPayload(jwt) {
  if (typeof jwt !== 'string') return null;
  const parts = jwt.split('.');
  if (parts.length < 2) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function formatCodexUser(email, plan) {
  const cleanEmail = String(email ?? '').trim();
  const lowerPlan = String(plan ?? '').trim().toLowerCase();
  if (!cleanEmail) return '';
  if (lowerPlan === 'team') return `${cleanEmail} · Team`;
  if (lowerPlan === 'business') return `${cleanEmail} · Business`;
  if (lowerPlan === 'enterprise') return `${cleanEmail} · Enterprise`;
  if (lowerPlan === 'edu') return `${cleanEmail} · Edu`;
  return cleanEmail;
}

export async function readLiveCodexLoginMeta() {
  const codexHome = process.env.CODEX_HOME || join(homedir(), '.codex');
  const authPath = join(codexHome, 'auth.json');
  if (!existsSync(authPath)) return null;
  const data = await readJson(authPath, null);
  if (!isRecord(data) || data.auth_mode === 'apikey') return null;
  const tokens = isRecord(data.tokens) ? data.tokens : null;
  if (!tokens || typeof tokens.access_token !== 'string' || !tokens.access_token) return null;
  const claims = decodeJwtPayload(tokens.id_token);
  const authClaims = isRecord(claims?.['https://api.openai.com/auth']) ? claims['https://api.openai.com/auth'] : {};
  const email = typeof claims?.email === 'string' ? claims.email : '';
  const plan = typeof authClaims.chatgpt_plan_type === 'string' ? authClaims.chatgpt_plan_type : '';
  const user = formatCodexUser(email, plan) || (typeof tokens.account_id === 'string' ? tokens.account_id : '');
  if (!user) return null;
  return {
    user,
    accountKey: normalizeAccountKey(user),
    plan,
  };
}

export async function listMagpieProviders(magpieDir, config = {}, options = {}) {
  const sameAsDefault = resolve(magpieDir).toLowerCase() === resolve(defaultMagpieDir()).toLowerCase();
  const includeLiveCodex = options.includeLiveCodex !== undefined
    ? Boolean(options.includeLiveCodex)
    : (sameAsDefault || Boolean(process.env.CODEX_HOME));
  const providersPath = join(magpieDir, 'providers.json');
  const loginsPath = join(magpieDir, 'logins.json');
  const rawProviders = await readJson(providersPath, { providers: [] });
  const rawLogins = await readJson(loginsPath, []);
  const providersArr = Array.isArray(rawProviders?.providers) ? rawProviders.providers : [];
  const loginsArr = Array.isArray(rawLogins) ? rawLogins : [];
  const liveCodex = includeLiveCodex ? await readLiveCodexLoginMeta() : null;

  const loginsByProvider = new Map();
  for (const entry of loginsArr) {
    if (!isRecord(entry) || typeof entry.agent !== 'string' || typeof entry.user !== 'string') continue;
    if (entry.hidden) continue;
    const pid = entry.agent.replace(/^plugin:/, '').trim().toLowerCase();
    const user = entry.user.trim();
    if (!pid || !user) continue;
    if (!loginsByProvider.has(pid)) loginsByProvider.set(pid, []);
    const accountKey = normalizeAccountKey(user);
    loginsByProvider.get(pid).push({
      stableId: typeof entry.id === 'string' ? entry.id : '',
      user,
      accountKey,
      plan: typeof entry.plan === 'string' ? entry.plan : '',
      on: entry.on === undefined ? false : Boolean(entry.on),
      paused: Boolean(entry.paused),
      order: Number.isFinite(Number(entry.order)) ? Number(entry.order) : 0,
      first: Boolean(entry.first),
      isLive: Boolean(pid === 'codex' && liveCodex && liveCodex.accountKey === accountKey),
      lapsed: typeof entry.lapsed === 'string' ? entry.lapsed : '',
      offUntil: typeof entry.offUntil === 'string' ? entry.offUntil : '',
    });
  }

  if (liveCodex) {
    const codexList = loginsByProvider.get('codex') || [];
    if (!codexList.some((item) => item.accountKey === liveCodex.accountKey)) {
      codexList.unshift({
        stableId: '',
        user: liveCodex.user,
        accountKey: liveCodex.accountKey,
        plan: liveCodex.plan,
        on: true,
        paused: false,
        order: 0,
        first: true,
        isLive: true,
        lapsed: '',
        offUntil: '',
      });
      loginsByProvider.set('codex', codexList);
    }
  }

  const providerMap = new Map();
  for (const item of providersArr) {
    if (!isRecord(item) || typeof item.id !== 'string') continue;
    const pid = item.id.trim().toLowerCase();
    if (!pid) continue;
    providerMap.set(pid, item);
  }

  const allIds = [...new Set([...providerMap.keys(), ...loginsByProvider.keys()])];
  const portStart = config.portRangeStart ?? 35701;
  const portEnd = config.portRangeEnd ?? 35899;
  const result = [];

  for (const pid of allIds) {
    const p = providerMap.get(pid) || null;
    if (p?.hidden) continue;
    const rawProxies = isRecord(p?.accountProxies) ? p.accountProxies : {};
    const rawNames = isRecord(p?.accountNames) ? p.accountNames : {};
    const proxyByLower = new Map();
    const rawKeyByLower = new Map();
    for (const [k, v] of Object.entries(rawProxies)) {
      if (typeof v !== 'string' || !v.trim()) continue;
      const lower = normalizeAccountKey(k);
      if (!proxyByLower.has(lower) || k === lower) {
        proxyByLower.set(lower, v.trim());
        rawKeyByLower.set(lower, k);
      }
    }

    const accounts = new Map();
    const loginEntries = loginsByProvider.get(pid) || [];
    for (const login of loginEntries) {
      const currentProxy = proxyByLower.get(login.accountKey) || '';
      const rawKey = rawKeyByLower.get(login.accountKey) || '';
      const caseMismatch = Boolean(rawKey && rawKey !== login.accountKey);
      const alias = typeof rawNames[login.accountKey] === 'string'
        ? rawNames[login.accountKey]
        : typeof rawNames[login.user] === 'string'
          ? rawNames[login.user]
          : '';
      accounts.set(login.accountKey, {
        accountKey: login.accountKey,
        label: login.user,
        alias,
        stableId: login.stableId,
        kind: 'login',
        plan: login.plan,
        on: login.on,
        paused: login.paused,
        order: login.order,
        first: login.first,
        isLive: login.isLive,
        lapsed: login.lapsed,
        offUntil: login.offUntil,
        currentProxy,
        caseMismatch,
        externalProxy: Boolean(currentProxy) && !isPortInRange(parseLocalProxyPort(currentProxy), portStart, portEnd),
        externalLocalProxy: isLocalExternalProxy(currentProxy, portStart, portEnd),
      });
    }

    const keyValues = [];
    if (typeof p?.key === 'string' && p.key.trim()) keyValues.push(p.key.trim());
    if (Array.isArray(p?.keys)) {
      for (const kItem of p.keys) {
        if (isRecord(kItem) && typeof kItem.key === 'string' && kItem.key.trim()) {
          keyValues.push(kItem.key.trim());
        }
      }
    }
    for (const rawKeyVal of keyValues) {
      const keyId = sha256Hex(rawKeyVal, 10);
      if (accounts.has(keyId)) continue;
      const currentProxy = proxyByLower.get(keyId) || '';
      accounts.set(keyId, {
        accountKey: keyId,
        label: maskSecretKey(rawKeyVal),
        alias: '',
        stableId: keyId,
        kind: 'key',
        plan: 'API Key',
        on: true,
        paused: false,
        order: 0,
        first: false,
        isLive: false,
        lapsed: '',
        offUntil: '',
        currentProxy,
        caseMismatch: false,
        externalProxy: Boolean(currentProxy) && !isPortInRange(parseLocalProxyPort(currentProxy), portStart, portEnd),
        externalLocalProxy: isLocalExternalProxy(currentProxy, portStart, portEnd),
      });
    }

    const staleProxyKeys = [];
    for (const lower of proxyByLower.keys()) {
      if (!lower || accounts.has(lower)) continue;
      staleProxyKeys.push({
        accountKey: lower,
        rawKey: rawKeyByLower.get(lower) || lower,
        currentProxy: proxyByLower.get(lower) || '',
      });
    }

    if (accounts.size === 0 && staleProxyKeys.length === 0) continue;

    const sortedAccounts = [...accounts.values()].sort((a, b) => {
      if (a.isLive !== b.isLive) return a.isLive ? -1 : 1;
      if (a.first !== b.first) return a.first ? -1 : 1;
      if (a.on !== b.on) return a.on ? -1 : 1;
      const aOrd = a.order > 0 ? a.order : 999999;
      const bOrd = b.order > 0 ? b.order : 999999;
      if (aOrd !== bOrd) return aOrd - bOrd;
      return a.accountKey.localeCompare(b.accountKey);
    });

    const providerName = typeof p?.name === 'string' && p.name.trim() ? p.name.trim() : pid;
    const providerProxy = typeof p?.proxy === 'string' ? p.proxy.trim() : '';
    result.push({
      id: pid,
      name: providerName,
      inProvidersJson: Boolean(p),
      providerProxy,
      switchOnly: Boolean(p?.switchOnly),
      accounts: sortedAccounts,
      staleProxyKeys,
    });
  }

  return result;
}

export async function applyAccountProxyUpdates(magpieDir, providerId, changes) {
  const pid = String(providerId ?? '').trim().toLowerCase();
  if (!pid) throw new GuardError('缺少供应商 ID。');
  const providersPath = join(magpieDir, 'providers.json');
  const originalText = await readText(providersPath, null);
  let root;
  if (originalText === null) {
    root = { providers: [] };
  } else {
    const clean = originalText.charCodeAt(0) === 0xfeff ? originalText.slice(1) : originalText;
    try {
      root = JSON.parse(clean);
    } catch {
      throw new GuardError('无法解析 Magpie 的 providers.json，拒绝覆盖。', 'INVALID_PROVIDERS', 500);
    }
    if (!isRecord(root) || !Array.isArray(root.providers)) {
      throw new GuardError('Magpie 的 providers.json 结构异常，拒绝覆盖。', 'INVALID_PROVIDERS', 500);
    }
  }

  const providers = root.providers.map((item) => (isRecord(item) ? { ...item } : item));
  let idx = providers.findIndex((item) => isRecord(item) && typeof item.id === 'string' && item.id.trim().toLowerCase() === pid);
  if (idx < 0) {
    providers.push({ id: pid, accountProxies: {} });
    idx = providers.length - 1;
  }

  const target = { ...providers[idx] };
  const nextProxies = isRecord(target.accountProxies) ? { ...target.accountProxies } : {};
  const setEntries = isRecord(changes?.set) ? changes.set : {};
  const removeKeys = Array.isArray(changes?.remove) ? changes.remove : [];

  const touchedLowers = new Set([
    ...Object.keys(setEntries).map(normalizeAccountKey),
    ...removeKeys.map(normalizeAccountKey),
  ]);

  let modified = false;

  for (const existingKey of Object.keys(nextProxies)) {
    const lower = normalizeAccountKey(existingKey);
    if (touchedLowers.has(lower) && existingKey !== lower) {
      delete nextProxies[existingKey];
      modified = true;
    }
  }

  for (const [key, val] of Object.entries(setEntries)) {
    const lower = normalizeAccountKey(key);
    const trimmed = String(val ?? '').trim();
    if (!lower) continue;
    if (!trimmed) {
      if (lower in nextProxies) {
        delete nextProxies[lower];
        modified = true;
      }
      continue;
    }
    if (nextProxies[lower] !== trimmed) {
      nextProxies[lower] = trimmed;
      modified = true;
    }
  }

  for (const key of removeKeys) {
    const lower = normalizeAccountKey(key);
    if (lower && lower in nextProxies) {
      delete nextProxies[lower];
      modified = true;
    }
  }

  if (!modified && originalText !== null) {
    return { wrote: false, accountProxies: nextProxies };
  }

  if (Object.keys(nextProxies).length > 0) {
    target.accountProxies = nextProxies;
  } else {
    delete target.accountProxies;
  }
  providers[idx] = target;

  await writeJsonAtomic(
    providersPath,
    { ...root, providers },
    {
      expectedPrevious: originalText === null ? undefined : originalText,
      backupOnce: true,
    },
  );

  return { wrote: true, accountProxies: nextProxies };
}

export async function pruneStaleAccountProxies(magpieDir, providerId, config = {}) {
  const pid = String(providerId ?? '').trim().toLowerCase();
  const providers = await listMagpieProviders(magpieDir, config);
  const target = providers.find((p) => p.id === pid);
  if (!target || target.staleProxyKeys.length === 0) {
    return { removed: [] };
  }
  const removeKeys = target.staleProxyKeys.map((item) => item.accountKey);
  await applyAccountProxyUpdates(magpieDir, pid, { remove: removeKeys });
  return { removed: removeKeys };
}
