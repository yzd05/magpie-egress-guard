import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { GuardError, isRecord, readJson, stripOuterQuotes, writeJsonAtomic } from './files.mjs';

export const DEFAULT_BLOCKED_COUNTRIES = [
  'CN',
  'HK',
  'MO',
  'RU',
  'BY',
  'KP',
  'IR',
  'SY',
  'CU',
  'VE',
];

export const DEFAULT_CONFIG = Object.freeze({
  servicePort: 35680,
  controllerPort: 35681,
  probeControllerPort: 35682,
  portRangeStart: 35701,
  portRangeEnd: 35899,
  probePortStart: 35900,
  probePortCount: 24,
  mihomoPath: '',
  subscriptionProxy: '',
  browserPath: '',
  blockedCountries: DEFAULT_BLOCKED_COUNTRIES,
  checkIntervalMin: 15,
  degradeCheckIntervalMin: 360,
  degradeCheckModel: 'gpt-6.3-astra',
  failThreshold: 3,
  allowL2SameCountryFailover: false,
  autoBindNewAccounts: false,
  asnLookupEnabled: true,
  managedProviders: ['codex', 'chatgpt-api'],
});

export function defaultMagpieDir() {
  if (process.env.MAGPIE_EGRESS_MAGPIE_DIR) {
    return stripOuterQuotes(process.env.MAGPIE_EGRESS_MAGPIE_DIR);
  }
  if (process.env.MAGPIE_DATA_DIR) {
    return stripOuterQuotes(process.env.MAGPIE_DATA_DIR);
  }
  const home = homedir();
  const candidates = process.platform === 'win32'
    ? [
        join(home, '.config', 'magpie'),
        process.env.APPDATA ? join(process.env.APPDATA, 'magpie') : '',
        process.env.LOCALAPPDATA ? join(process.env.LOCALAPPDATA, 'magpie') : '',
      ].filter(Boolean)
    : [
        process.env.XDG_CONFIG_HOME ? join(process.env.XDG_CONFIG_HOME, 'magpie') : '',
        join(home, '.config', 'magpie'),
      ].filter(Boolean);
  for (const dir of candidates) {
    if (existsSync(join(dir, 'providers.json')) || existsSync(join(dir, 'logins.json'))) {
      return dir;
    }
  }
  return candidates[0] || join(home, '.config', 'magpie');
}

export function resolveDataDir(magpieDir) {
  if (process.env.MAGPIE_EGRESS_DATA_DIR) {
    return stripOuterQuotes(process.env.MAGPIE_EGRESS_DATA_DIR);
  }
  return join(magpieDir, 'egress-guard');
}

export function validatePort(value, label) {
  const num = Number(value);
  if (!Number.isInteger(num) || num < 1024 || num > 65535) {
    throw new GuardError(`${label} 必须是 1024 至 65535 之间的整数。`);
  }
  return num;
}

export function validateSubscriptionProxy(value) {
  const trimmed = String(value ?? '').trim();
  if (!trimmed) return '';
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new GuardError('订阅下载代理地址格式无效，例如 http://127.0.0.1:7890。');
  }
  if (!['http:', 'https:', 'socks5:', 'socks5h:'].includes(parsed.protocol)) {
    throw new GuardError('订阅下载代理仅支持 http://、https:// 或 socks5:// 协议。');
  }
  return parsed.href;
}

export function normalizeConfig(raw, hostOptions = {}) {
  const source = isRecord(raw) ? raw : {};
  const opts = isRecord(hostOptions) ? hostOptions : {};
  const merged = {
    ...DEFAULT_CONFIG,
    ...source,
  };
  if (opts.port !== undefined && opts.port !== '') {
    merged.servicePort = validatePort(opts.port, '页面服务端口');
  }
  if (typeof opts.mihomo === 'string' && opts.mihomo.trim()) {
    merged.mihomoPath = stripOuterQuotes(opts.mihomo);
  }
  if (typeof opts.subscriptionProxy === 'string' && opts.subscriptionProxy.trim()) {
    merged.subscriptionProxy = validateSubscriptionProxy(opts.subscriptionProxy);
  }
  merged.servicePort = validatePort(merged.servicePort, '页面服务端口');
  merged.controllerPort = validatePort(merged.controllerPort, 'Mihomo 控制端口');
  merged.probeControllerPort = validatePort(merged.probeControllerPort, '探测控制端口');
  merged.portRangeStart = validatePort(merged.portRangeStart, '出口端口起点');
  merged.portRangeEnd = validatePort(merged.portRangeEnd, '出口端口终点');
  if (merged.portRangeEnd <= merged.portRangeStart + 4) {
    throw new GuardError('出口端口范围至少需要 5 个可用端口。');
  }
  merged.probePortStart = validatePort(merged.probePortStart, '探测端口起点');
  merged.probePortCount = Math.max(4, Math.min(48, Math.trunc(Number(merged.probePortCount) || 24)));
  merged.mihomoPath = stripOuterQuotes(merged.mihomoPath ?? '');
  merged.browserPath = stripOuterQuotes(merged.browserPath ?? '');
  merged.subscriptionProxy = validateSubscriptionProxy(merged.subscriptionProxy ?? '');
  merged.checkIntervalMin = Math.max(0, Math.min(720, Math.trunc(Number(merged.checkIntervalMin) || 0)));
  merged.degradeCheckIntervalMin = Math.max(0, Math.min(10080, Math.trunc(Number(merged.degradeCheckIntervalMin) || 0)));
  merged.degradeCheckModel = String(merged.degradeCheckModel ?? 'gpt-6.3-astra').trim() || 'gpt-6.3-astra';
  merged.failThreshold = Math.max(1, Math.min(10, Math.trunc(Number(merged.failThreshold) || 3)));
  merged.allowL2SameCountryFailover = Boolean(merged.allowL2SameCountryFailover);
  merged.autoBindNewAccounts = Boolean(merged.autoBindNewAccounts);
  merged.asnLookupEnabled = merged.asnLookupEnabled !== false;
  merged.blockedCountries = Array.isArray(merged.blockedCountries)
    ? [...new Set(merged.blockedCountries.map((c) => String(c ?? '').trim().toUpperCase()).filter((c) => /^[A-Z]{2}$/.test(c)))]
    : [...DEFAULT_BLOCKED_COUNTRIES];
  merged.managedProviders = Array.isArray(merged.managedProviders)
    ? [...new Set(merged.managedProviders.map((p) => String(p ?? '').trim().toLowerCase()).filter(Boolean))]
    : ['codex', 'chatgpt-api'];
  return merged;
}

export async function loadConfig(dataDir, hostOptions = {}) {
  const saved = await readJson(join(dataDir, 'config.json'), {});
  return normalizeConfig(saved, hostOptions);
}

export async function saveConfig(dataDir, patch, hostOptions = {}) {
  const current = await readJson(join(dataDir, 'config.json'), {});
  const next = normalizeConfig({ ...current, ...(isRecord(patch) ? patch : {}) }, hostOptions);
  await writeJsonAtomic(join(dataDir, 'config.json'), next);
  return next;
}
