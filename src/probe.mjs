import { join } from 'node:path';
import { isRecord, readJson, subnet24Of, writeJsonAtomic } from './files.mjs';
import { proxiedRequest } from './socks-fetch.mjs';

const ASN_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const asnInFlight = new Map();
let asnCacheWriteChain = Promise.resolve();

function parseAsnRecord(parsed) {
  return {
    country: typeof parsed.countryCode === 'string' ? parsed.countryCode.toUpperCase() : '',
    region: typeof parsed.regionName === 'string' ? parsed.regionName : '',
    city: typeof parsed.city === 'string' ? parsed.city : '',
    isp: typeof parsed.isp === 'string' ? parsed.isp : '',
    org: typeof parsed.org === 'string' ? parsed.org : '',
    asn: typeof parsed.as === 'string' ? parsed.as : '',
    hosting: typeof parsed.hosting === 'boolean' ? parsed.hosting : null,
    proxyFlag: typeof parsed.proxy === 'boolean' ? parsed.proxy : null,
    cachedAt: Date.now(),
  };
}

function writeAsnCacheEntries(dataDir, entries) {
  const cachePath = join(dataDir, 'asn-cache.json');
  asnCacheWriteChain = asnCacheWriteChain
    .then(async () => {
      const cache = await readJson(cachePath, {});
      const next = isRecord(cache) ? { ...cache } : {};
      for (const [ip, info] of Object.entries(entries)) {
        next[ip] = info;
      }
      await writeJsonAtomic(cachePath, next);
    })
    .catch(() => {});
  return asnCacheWriteChain;
}

export function parseCloudflareTrace(body) {
  const map = {};
  for (const line of String(body ?? '').split(/\r?\n/)) {
    const idx = line.indexOf('=');
    if (idx <= 0) continue;
    map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return {
    ip: map.ip || '',
    loc: (map.loc || '').toUpperCase(),
    warp: map.warp || '',
    colo: map.colo || '',
  };
}

const HK_NODE_NAME_RE = /(?:香港|🇭🇰|hong[\s_-]*kong|(?:^|[^a-z0-9])hk(?:[^a-z0-9]|$))/i;

export function isBlockedRegionNodeName(nodeName, blockedCountries = []) {
  const blocked = new Set((blockedCountries || []).map((c) => String(c ?? '').trim().toUpperCase()));
  if (!blocked.has('HK')) return false;
  return HK_NODE_NAME_RE.test(String(nodeName ?? ''));
}

export function extractMultiplierWeight(nodeName) {
  const match = /[【\[\(]\s*(\d+(?:\.\d+)?)\s*x\s*[】\]\)]/i.exec(String(nodeName ?? ''));
  if (!match) return 1;
  const val = Number(match[1]);
  return Number.isFinite(val) && val > 0 ? val : 1;
}

export function classifyExitEvidence(probe, sourceMeta, blockedCountries) {
  const blocked = new Set((blockedCountries || []).map((c) => String(c).toUpperCase()));
  const flags = [];
  const exclusive = Boolean(sourceMeta?.exclusive);
  const country = String(probe.country || '').toUpperCase();

  if (!probe.ip) {
    flags.push('UNREACHABLE');
    return { grade: 'BLOCKED', score: 0, flags, label: '不可达' };
  }

  if (country && blocked.has(country)) {
    flags.push('BLOCKED_REGION');
  }
  if (!probe.openaiAuthOk) {
    flags.push('OPENAI_AUTH_FAIL');
  }
  if (probe.openaiBlocked) {
    flags.push('OPENAI_BLOCKED');
  }
  if (probe.cfChallenge) {
    flags.push('CF_CHALLENGE');
  }
  if (probe.hosting === true) {
    flags.push('DATACENTER_ASN');
  }
  if (!exclusive) {
    flags.push('SHARED_EXIT');
  }
  if (probe.warp && probe.warp !== 'off') {
    flags.push('WARP_EXIT');
  }

  if (flags.includes('BLOCKED_REGION') || flags.includes('OPENAI_AUTH_FAIL') || flags.includes('OPENAI_BLOCKED')) {
    const label = flags.includes('BLOCKED_REGION')
      ? `受限地区 (${country})`
      : flags.includes('OPENAI_BLOCKED')
        ? 'OpenAI 拒绝访问'
        : 'OpenAI 认证不可达';
    return { grade: 'BLOCKED', score: 0, flags, label };
  }

  const latencyPenalty = Math.min(25, Math.round((probe.totalMs || 1500) / 250));

  if (flags.includes('CF_CHALLENGE') || (probe.totalMs && probe.totalMs > 6500)) {
    return {
      grade: 'C',
      score: Math.max(10, 40 - latencyPenalty),
      flags,
      label: flags.includes('CF_CHALLENGE') ? '触发 CF 验证' : '延迟过高',
    };
  }

  if (exclusive && probe.hosting === false) {
    return {
      grade: 'S',
      score: Math.max(75, 100 - latencyPenalty),
      flags,
      label: '独享住宅/ISP · 实测纯净',
    };
  }

  if (exclusive && probe.hosting === true) {
    return {
      grade: 'A',
      score: Math.max(60, 82 - latencyPenalty),
      flags,
      label: '独享机房 VPS · 实测可用',
    };
  }

  if (!exclusive && probe.hosting === false) {
    return {
      grade: 'A',
      score: Math.max(62, 85 - latencyPenalty),
      flags,
      label: '共享家宽/ISP · 实测可用',
    };
  }

  return {
    grade: 'B',
    score: Math.max(45, 70 - latencyPenalty),
    flags,
    label: exclusive ? '独享节点 · ASN 未识别' : probe.hosting === true ? '共享机房 · 实测可用' : '共享节点 · 实测可用',
  };
}

export async function lookupIpAsn(ip, dataDir, options = {}) {
  const { enabled = true, fetcher = proxiedRequest, proxy = '' } = options;
  if (!enabled || !ip) return null;
  const cachePath = join(dataDir, 'asn-cache.json');
  const cache = await readJson(cachePath, {});
  const cached = isRecord(cache[ip]) ? cache[ip] : null;
  if (cached && Date.now() - (cached.cachedAt || 0) < ASN_CACHE_TTL_MS) {
    return cached;
  }
  const inflightKey = `${dataDir}::${ip}`;
  if (asnInFlight.has(inflightKey)) {
    return asnInFlight.get(inflightKey);
  }
  const task = (async () => {
    try {
      const res = await fetcher(
        `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,countryCode,regionName,city,isp,org,as,hosting,proxy`,
        { proxy, timeoutMs: 5000, maxBytes: 16384 },
      );
      if (res.status !== 200) return cached;
      const parsed = JSON.parse(res.body);
      if (!isRecord(parsed) || parsed.status !== 'success') return cached;
      const info = parseAsnRecord(parsed);
      await writeAsnCacheEntries(dataDir, { [ip]: info });
      return info;
    } catch {
      return cached;
    } finally {
      asnInFlight.delete(inflightKey);
    }
  })();
  asnInFlight.set(inflightKey, task);
  return task;
}

export async function enrichExitGroupsAsn(folded, dataDir, config, options = {}) {
  const { fetcher = proxiedRequest } = options;
  if (!folded || !Array.isArray(folded.groups) || folded.groups.length === 0) return folded;
  if (!dataDir || config?.asnLookupEnabled === false) return folded;

  const cachePath = join(dataDir, 'asn-cache.json');
  const rawCache = await readJson(cachePath, {});
  const cache = isRecord(rawCache) ? { ...rawCache } : {};
  const now = Date.now();
  const missingIps = [];

  for (const group of folded.groups) {
    const ip = group.exitIp;
    if (!ip) continue;
    const cached = isRecord(cache[ip]) ? cache[ip] : null;
    if (!cached || now - (cached.cachedAt || 0) >= ASN_CACHE_TTL_MS) {
      missingIps.push(ip);
    }
  }

  const freshEntries = {};
  const proxyCandidates = ['', ...(config?.subscriptionProxy ? [config.subscriptionProxy] : [])];

  for (let offset = 0; offset < missingIps.length; offset += 100) {
    const batch = missingIps.slice(offset, offset + 100);
    let batchResolved = false;
    for (const proxyUrl of proxyCandidates) {
      try {
        const res = await fetcher(
          'http://ip-api.com/batch?fields=status,query,countryCode,regionName,city,isp,org,as,hosting,proxy',
          {
            proxy: proxyUrl,
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(batch),
            timeoutMs: 7000,
            maxBytes: 256 * 1024,
          },
        );
        if (res.status !== 200) continue;
        const list = JSON.parse(res.body);
        if (!Array.isArray(list)) continue;
        for (const item of list) {
          if (isRecord(item) && item.status === 'success' && typeof item.query === 'string') {
            const info = parseAsnRecord(item);
            cache[item.query] = info;
            freshEntries[item.query] = info;
          }
        }
        batchResolved = true;
        break;
      } catch {
      }
    }
    if (!batchResolved) {
      for (const ip of batch) {
        const info = await lookupIpAsn(ip, dataDir, {
          enabled: true,
          fetcher,
          proxy: config?.subscriptionProxy || '',
        });
        if (info) cache[ip] = info;
      }
    }
  }

  if (Object.keys(freshEntries).length > 0) {
    await writeAsnCacheEntries(dataDir, freshEntries);
  }

  for (const group of folded.groups) {
    const info = isRecord(cache[group.exitIp]) ? cache[group.exitIp] : null;
    if (!info) continue;
    if (info.hosting !== null) group.hosting = info.hosting;
    if (!group.isp && (info.isp || info.org)) group.isp = info.isp || info.org;
    if (!group.asn && info.asn) group.asn = info.asn;
    if (!group.city && info.city) group.city = info.city;
    if (!group.country && info.country) group.country = info.country;

    const best = group.ingresses?.[0];
    const verdict = classifyExitEvidence(
      {
        ip: group.exitIp,
        country: group.country,
        warp: group.warp,
        totalMs: best?.totalMs ?? group.totalMs,
        openaiAuthOk: group.openaiAuthOk,
        cfChallenge: group.cfChallenge,
        openaiBlocked: group.openaiBlocked,
        hosting: group.hosting,
      },
      { exclusive: group.exclusive },
      config?.blockedCountries,
    );
    group.grade = verdict.grade;
    group.score = verdict.score;
    group.flags = verdict.flags;
    group.verdictLabel = verdict.label;
  }

  folded.groups.sort((a, b) => b.score - a.score || (a.totalMs ?? 99999) - (b.totalMs ?? 99999));
  return folded;
}

export async function probeThroughLocalPort(port, config, options = {}) {
  const { fetcher = proxiedRequest, dataDir = '', skipAsn = false } = options;
  const proxy = `socks5://127.0.0.1:${port}`;
  const blocked = new Set((config.blockedCountries || []).map((c) => c.toUpperCase()));

  let traceRes;
  try {
    traceRes = await fetcher('https://chatgpt.com/cdn-cgi/trace', {
      proxy,
      method: 'GET',
      timeoutMs: 11000,
      maxBytes: 16384,
      truncateOnMaxBytes: true,
    });
  } catch (error) {
    return {
      ok: false,
      ip: '',
      country: '',
      warp: '',
      tlsMs: null,
      totalMs: null,
      openaiAuthOk: false,
      cfChallenge: false,
      openaiBlocked: false,
      hosting: null,
      isp: '',
      asn: '',
      city: '',
      error: error instanceof Error ? error.message : '连接失败',
      checkedAt: Date.now(),
    };
  }

  const trace = parseCloudflareTrace(traceRes.body);
  if (!trace.ip) {
    return {
      ok: false,
      ip: '',
      country: trace.loc,
      warp: trace.warp,
      tlsMs: traceRes.tlsMs,
      totalMs: traceRes.totalMs,
      openaiAuthOk: false,
      cfChallenge: false,
      openaiBlocked: traceRes.status === 403 || traceRes.status === 451,
      hosting: null,
      isp: '',
      asn: '',
      city: '',
      error: `Trace 未返回公网 IP (HTTP ${traceRes.status})`,
      checkedAt: Date.now(),
    };
  }

  if (trace.loc && blocked.has(trace.loc)) {
    return {
      ok: false,
      ip: trace.ip,
      country: trace.loc,
      warp: trace.warp,
      tlsMs: traceRes.tlsMs,
      totalMs: traceRes.totalMs,
      openaiAuthOk: false,
      cfChallenge: false,
      openaiBlocked: true,
      hosting: null,
      isp: '',
      asn: '',
      city: '',
      error: `地区 ${trace.loc} 不在 OpenAI 支持范围内`,
      checkedAt: Date.now(),
    };
  }

  let openaiAuthOk = false;
  try {
    const authRes = await fetcher('https://auth.openai.com/.well-known/openid-configuration', {
      proxy,
      method: 'GET',
      timeoutMs: 9000,
      maxBytes: 32768,
      truncateOnMaxBytes: true,
    });
    openaiAuthOk = authRes.status === 200 && authRes.body.includes('"issuer"');
  } catch {
    openaiAuthOk = false;
  }

  let cfChallenge = false;
  let openaiBlocked = false;
  try {
    const homeRes = await fetcher('https://chatgpt.com/', {
      proxy,
      method: 'GET',
      timeoutMs: 9000,
      maxBytes: 49152,
      truncateOnMaxBytes: true,
    });
    const mitigated = String(homeRes.headers['cf-mitigated'] || '').toLowerCase();
    if (mitigated.includes('challenge') || (homeRes.status === 403 && /just a moment|challenge-platform/i.test(homeRes.body))) {
      cfChallenge = true;
    } else if (homeRes.status === 451 || (homeRes.status === 403 && /unsupported_country|access denied|unable to load site/i.test(homeRes.body))) {
      openaiBlocked = true;
    }
  } catch {
    openaiBlocked = false;
  }

  const asnInfo = !skipAsn && dataDir
    ? await lookupIpAsn(trace.ip, dataDir, { enabled: config.asnLookupEnabled !== false, fetcher })
    : null;

  return {
    ok: openaiAuthOk && !openaiBlocked,
    ip: trace.ip,
    country: trace.loc || asnInfo?.country || '',
    warp: trace.warp,
    tlsMs: traceRes.tlsMs,
    totalMs: traceRes.totalMs,
    openaiAuthOk,
    cfChallenge,
    openaiBlocked,
    hosting: asnInfo ? asnInfo.hosting : null,
    isp: asnInfo?.isp || asnInfo?.org || '',
    asn: asnInfo?.asn || '',
    city: asnInfo?.city || '',
    error: '',
    checkedAt: Date.now(),
  };
}

export function foldExitGroups(probedItems, blockedCountries) {
  const byIp = new Map();
  const unreachable = [];

  for (const item of probedItems) {
    const { nodeName, sourceMeta, probe } = item;
    if (!probe?.ip) {
      unreachable.push({
        nodeName,
        sourceId: sourceMeta?.sourceId || '',
        sourceName: sourceMeta?.sourceName || '',
        exclusive: Boolean(sourceMeta?.exclusive),
        error: probe?.error || '不可达',
        checkedAt: probe?.checkedAt || Date.now(),
      });
      continue;
    }

    if (isBlockedRegionNodeName(nodeName, blockedCountries) && String(probe.country || '').toUpperCase() !== 'HK') {
      unreachable.push({
        nodeName,
        sourceId: sourceMeta?.sourceId || '',
        sourceName: sourceMeta?.sourceName || '',
        exclusive: Boolean(sourceMeta?.exclusive),
        error: '节点名称属受限地区 (HK)，已屏蔽',
        checkedAt: probe?.checkedAt || Date.now(),
      });
      continue;
    }

    const existing = byIp.get(probe.ip);
    const ingress = {
      name: nodeName,
      sourceId: sourceMeta?.sourceId || '',
      sourceName: sourceMeta?.sourceName || '',
      exclusive: Boolean(sourceMeta?.exclusive),
      dialerProxy: sourceMeta?.dialerProxy || '',
      multiplier: extractMultiplierWeight(nodeName),
      tlsMs: probe.tlsMs,
      totalMs: probe.totalMs,
      ok: Boolean(probe.ok),
      checkedAt: probe.checkedAt || Date.now(),
    };

    if (!existing) {
      byIp.set(probe.ip, {
        exitIp: probe.ip,
        subnet24: subnet24Of(probe.ip),
        country: probe.country,
        city: probe.city || '',
        isp: probe.isp || '',
        asn: probe.asn || '',
        hosting: probe.hosting,
        warp: probe.warp || '',
        exclusive: Boolean(sourceMeta?.exclusive),
        openaiAuthOk: Boolean(probe.openaiAuthOk),
        cfChallenge: Boolean(probe.cfChallenge),
        openaiBlocked: Boolean(probe.openaiBlocked),
        tlsMs: probe.tlsMs,
        totalMs: probe.totalMs,
        checkedAt: probe.checkedAt || Date.now(),
        ingresses: [ingress],
      });
    } else {
      existing.ingresses.push(ingress);
      if (sourceMeta?.exclusive) existing.exclusive = true;
      if (probe.openaiAuthOk) existing.openaiAuthOk = true;
      if (!probe.cfChallenge) existing.cfChallenge = false;
      if (!probe.openaiBlocked) existing.openaiBlocked = false;
      if (probe.hosting !== null && existing.hosting === null) existing.hosting = probe.hosting;
      if (!existing.isp && probe.isp) existing.isp = probe.isp;
      if (!existing.asn && probe.asn) existing.asn = probe.asn;
      if (!existing.city && probe.city) existing.city = probe.city;
      if (probe.totalMs !== null && (existing.totalMs === null || probe.totalMs < existing.totalMs)) {
        existing.totalMs = probe.totalMs;
        existing.tlsMs = probe.tlsMs;
      }
      existing.checkedAt = Math.max(existing.checkedAt, probe.checkedAt || 0);
    }
  }

  const groups = [];
  for (const group of byIp.values()) {
    group.ingresses.sort((a, b) => {
      if (a.exclusive !== b.exclusive) return a.exclusive ? -1 : 1;
      if (a.ok !== b.ok) return a.ok ? -1 : 1;
      if (a.multiplier !== b.multiplier) return a.multiplier - b.multiplier;
      return (a.totalMs ?? 99999) - (b.totalMs ?? 99999);
    });
    const best = group.ingresses[0];
    const verdict = classifyExitEvidence(
      {
        ip: group.exitIp,
        country: group.country,
        warp: group.warp,
        totalMs: best?.totalMs ?? group.totalMs,
        openaiAuthOk: group.openaiAuthOk,
        cfChallenge: group.cfChallenge,
        openaiBlocked: group.openaiBlocked,
        hosting: group.hosting,
      },
      { exclusive: group.exclusive },
      blockedCountries,
    );
    groups.push({
      ...group,
      bestNode: best ? best.name : '',
      grade: verdict.grade,
      score: verdict.score,
      flags: verdict.flags,
      verdictLabel: verdict.label,
    });
  }

  groups.sort((a, b) => b.score - a.score || (a.totalMs ?? 99999) - (b.totalMs ?? 99999));
  return { groups, unreachable, updatedAt: Date.now() };
}

export async function loadExits(dataDir) {
  const saved = await readJson(join(dataDir, 'exits.json'), null);
  if (!isRecord(saved) || !Array.isArray(saved.groups)) {
    return { groups: [], unreachable: [], updatedAt: 0 };
  }
  return saved;
}

export async function saveExits(dataDir, exits) {
  await writeJsonAtomic(join(dataDir, 'exits.json'), exits);
}
