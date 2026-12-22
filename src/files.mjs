import { createHash, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { copyFile, mkdir, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

let yamlModulePromise;

export class GuardError extends Error {
  constructor(message, code = 'GUARD_ERROR', status = 400) {
    super(message);
    this.name = 'GuardError';
    this.code = code;
    this.status = status;
  }
}

export function isMissing(error) {
  return error instanceof Error && 'code' in error && error.code === 'ENOENT';
}

export function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function stripOuterQuotes(value) {
  const trimmed = String(value ?? '').trim();
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

export function normalizeAccountKey(value) {
  return String(value ?? '').trim().toLowerCase();
}

export function sha256Hex(value, length = 16) {
  return createHash('sha256').update(String(value ?? '')).digest('hex').slice(0, length);
}

export function maskSecretKey(key) {
  const raw = String(key ?? '');
  const match = /^([A-Za-z0-9]+-)(.*)$/.exec(raw);
  const prefix = match ? match[1] : '';
  const body = match ? match[2] : raw;
  if (body.length <= 8) {
    return `${prefix}****${body.slice(-2)}`;
  }
  return `${prefix}${body.slice(0, 4)}...${body.slice(-4)}`;
}

export function subnet24Of(ip) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip ?? '').trim());
  if (!match) return '';
  return `${match[1]}.${match[2]}.${match[3]}.0/24`;
}

export async function readText(filePath, fallback = null) {
  try {
    return await readFile(filePath, 'utf8');
  } catch (error) {
    if (isMissing(error)) return fallback;
    throw error;
  }
}

export async function readJson(filePath, fallback = null) {
  const text = await readText(filePath, null);
  if (text === null) return fallback;
  try {
    const clean = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
    return JSON.parse(clean);
  } catch {
    return fallback;
  }
}

async function renameWithRetry(source, target) {
  const retryable = new Set(['EPERM', 'EBUSY', 'EACCES']);
  for (let attempt = 0; attempt < 6; attempt++) {
    try {
      await rename(source, target);
      return;
    } catch (error) {
      const code = error && typeof error === 'object' && 'code' in error ? error.code : '';
      if (!retryable.has(code) || attempt === 5) throw error;
      await sleep(50 * (attempt + 1));
    }
  }
}

export async function writeFileAtomic(filePath, content, options = {}) {
  const { expectedPrevious, backupOnce = false } = options;
  await mkdir(dirname(filePath), { recursive: true, mode: 0o700 });
  if (backupOnce && existsSync(filePath)) {
    const backupPath = `${filePath}.egress-guard.bak`;
    if (!existsSync(backupPath)) {
      await copyFile(filePath, backupPath);
    }
  }
  const tempPath = `${filePath}.${randomUUID()}.tmp`;
  await writeFile(tempPath, content, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
  try {
    if (expectedPrevious !== undefined) {
      const current = await readText(filePath, '');
      if (current !== expectedPrevious) {
        throw new GuardError('目标配置文件已被其他进程修改，请刷新后重试。', 'CONFLICT', 409);
      }
    }
    await renameWithRetry(tempPath, filePath);
  } finally {
    await unlink(tempPath).catch((error) => {
      if (!isMissing(error)) throw error;
    });
  }
}

export async function writeJsonAtomic(filePath, value, options = {}) {
  return writeFileAtomic(filePath, `${JSON.stringify(value, null, 2)}\n`, options);
}

export async function parseYamlText(text) {
  const raw = String(text ?? '');
  if (globalThis.Bun?.YAML?.parse) {
    return globalThis.Bun.YAML.parse(raw);
  }
  if (!yamlModulePromise) {
    yamlModulePromise = import('yaml');
  }
  const mod = await yamlModulePromise;
  return mod.parse(raw);
}
