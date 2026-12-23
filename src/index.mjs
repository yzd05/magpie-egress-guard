import { defaultMagpieDir, loadConfig, resolveDataDir } from './config.mjs';
import { isRecord } from './files.mjs';
import { startGuardService } from './server.mjs';

const activeServices = new Map();

export async function egressGuard(input = {}, options = {}) {
  const magpieDir = (isRecord(input) && typeof input.directory === 'string' && input.directory.trim())
    ? input.directory.trim()
    : defaultMagpieDir();
  const dataDir = resolveDataDir(magpieDir);
  const cfg = await loadConfig(dataDir, options);
  const desiredPort = cfg.servicePort;

  const previous = activeServices.get(magpieDir);
  const nextPromise = (async () => {
    const active = previous ? await previous.catch(() => null) : null;
    if (active && !active.closed && active.port === desiredPort) {
      await active.configure(options);
      return active;
    }
    if (active && !active.closed) {
      await active.close();
    }
    return startGuardService({ magpieDir, hostOptions: options, portOverride: desiredPort });
  })();

  activeServices.set(magpieDir, nextPromise);
  let service;
  try {
    service = await nextPromise;
  } catch (error) {
    if (activeServices.get(magpieDir) === nextPromise) {
      activeServices.delete(magpieDir);
    }
    throw error;
  }

  const localCall = async (pathname, payload) => {
    const res = await fetch(`http://127.0.0.1:${service.port}${pathname}`, {
      method: payload === undefined ? 'GET' : 'POST',
      headers: {
        'X-Guard-Session': service.sessionToken,
        'Content-Type': 'application/json',
      },
      ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
      signal: AbortSignal.timeout(120000),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  };

  return {
    tool: {
      status: {
        description: '查看出口卫士状态：各供应商账号独立出口端口、真实公网 IP、OpenAI 纯净度评级、IP 碰撞告警及 Mihomo 状态（不含任何账号密钥）。',
        args: { type: 'object', properties: {}, additionalProperties: false },
        execute: async () => {
          const snap = await localCall('/api/snapshot');
          return {
            port: service.port,
            mihomoRunning: snap.mihomo.running,
            collisions: snap.collisions,
            degradeSummary: snap.degradeSummary,
            providers: snap.providers.map((p) => ({
              id: p.id,
              managed: p.managed,
              switchOnly: p.switchOnly,
              accounts: p.accounts.map((a) => ({
                label: a.label,
                plan: a.plan,
                caseMismatch: a.caseMismatch,
                port: a.binding?.port ?? null,
                exitIp: a.binding?.exitIp ?? '',
                country: a.binding?.pinnedCountry ?? '',
                grade: a.binding?.grade ?? '',
                status: a.binding?.status ?? 'unbound',
                colliding: a.colliding,
                degradeStatus: a.degrade?.status ?? '',
                degradeModel: a.degrade?.servedModel || a.degrade?.model || '',
                degradeCheckedAt: a.degrade?.checkedAt ?? 0,
                fingerprintStatus: a.fingerprint?.status ?? '',
                fingerprintPrediction: a.fingerprint?.prediction ?? '',
                fingerprintProbability: a.fingerprint?.probability ?? null,
                fingerprintCheckedAt: a.fingerprint?.checkedAt ?? 0,
              })),
            })),
          };
        },
      },
      check: {
        description: '执行出口健康巡检并按 L1 同 IP 换入口 -> L2 同国换绑 -> L3 Fail-Closed 熔断策略保护账号。',
        args: { type: 'object', properties: {}, additionalProperties: false },
        execute: async () => localCall('/api/check', {}),
      },
      degrade_check: {
        description: '经各 Codex 账号独立出口端口直连检测是否降智（effort=disabled + effort=none 反向校验，不切换当前首选账号，不含任何凭据）。',
        args: {
          type: 'object',
          properties: {
            accountKey: { type: 'string', description: '可选：仅检测指定账号邮箱/标识' },
          },
          additionalProperties: false,
        },
        execute: async (args) => localCall('/api/degrade-check', { accountKey: args?.accountKey || '' }),
      },
      fingerprint_check: {
        description: '手动触发单个 Codex 账号的 Dubias 本地数字指纹复核（经独立端口直连采样 3 轮并在本地离线比对参考库，不参与定时巡检，不含任何凭据）。',
        args: {
          type: 'object',
          properties: {
            accountKey: { type: 'string', description: '必填：待复核的 Codex 账号邮箱/标识' },
            effort: { type: 'string', description: '可选：采样 reasoning effort（low / medium / high，默认 low）' },
            model: { type: 'string', description: '可选：目标模型（默认跟随配置）' },
          },
          required: ['accountKey'],
          additionalProperties: false,
        },
        execute: async (args) => localCall('/api/fingerprint-check', {
          accountKey: args?.accountKey || '',
          effort: args?.effort || 'low',
          model: args?.model || '',
        }),
      },
      auto_assign: {
        description: '为受管供应商中尚未绑定出口的账号自动分配互不重复的已验证纯净出口 IP。',
        args: {
          type: 'object',
          properties: {
            providerId: { type: 'string', description: '可选：仅分配指定供应商，例如 codex' },
          },
          additionalProperties: false,
        },
        execute: async (args) => localCall('/api/auto-assign', { providerId: args?.providerId || '' }),
      },
    },
  };
}

export default egressGuard;
