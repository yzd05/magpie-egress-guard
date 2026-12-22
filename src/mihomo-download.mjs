import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { chmod, mkdir, rename, unlink, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync, inflateRawSync } from 'node:zlib';
import { GuardError, isMissing } from './files.mjs';
import { proxiedRequest } from './socks-fetch.mjs';

const PKG_VERSION = (() => {
  try {
    const pkgPath = join(dirname(fileURLToPath(import.meta.url)), '..', 'package.json');
    const parsed = JSON.parse(readFileSync(pkgPath, 'utf8'));
    return typeof parsed?.version === 'string' && parsed.version.trim() ? parsed.version.trim() : '0.1.0';
  } catch {
    return '0.1.0';
  }
})();

export const MIHOMO_VERSION = '1.19.34';

const RELEASE_SHA256 = {
  'mihomo-windows-amd64-compatible-v1.19.34.zip': 'cd6738d4648cc1a5f48049a1343b697ab510889d648f045c5c780fc1ab443a79',
  'mihomo-windows-arm64-v1.19.34.zip': '076cb04a21377675bcf009b8d1dd83006ce2464aa537e37bce1faf6d3504f554',
  'mihomo-darwin-amd64-compatible-v1.19.34.gz': '703bceaa494732fa456f47e6ac2f06bf0bc5593d4c927d5f61e10f1a31039c37',
  'mihomo-darwin-arm64-v1.19.34.gz': '1a7a0e20eca63fbbaec90137717465bfde488d0db2a3a79b8fadebf9b2545b6e4c',
  'mihomo-linux-amd64-compatible-v1.19.34.gz': '2763f5b414527f7baf6dc57e3f82f3ab561eedf34bfd7c2f2cde1f7e592efe06',
  'mihomo-linux-arm64-v1.19.34.gz': 'daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f',
};

export function mihomoAssetName(platform = process.platform, arch = process.arch) {
  const osName = { win32: 'windows', linux: 'linux', darwin: 'darwin' }[platform];
  const cpuName = { x64: 'amd64-compatible', arm64: 'arm64' }[arch];
  if (!osName || !cpuName) {
    throw new GuardError(`不支持自动下载平台 ${platform}/${arch}，请手动安装 Mihomo。`);
  }
  return `mihomo-${osName}-${cpuName}-v${MIHOMO_VERSION}.${platform === 'win32' ? 'zip' : 'gz'}`;
}

export function extractExeFromZip(zipBuffer) {
  let eocdOffset = -1;
  const minOffset = Math.max(0, zipBuffer.length - 65557);
  for (let i = zipBuffer.length - 22; i >= minOffset; i--) {
    if (zipBuffer.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) throw new GuardError('ZIP 压缩包格式无效。');
  const cdEntries = zipBuffer.readUInt16LE(eocdOffset + 10);
  let cdOffset = zipBuffer.readUInt32LE(eocdOffset + 16);

  for (let i = 0; i < cdEntries; i++) {
    if (zipBuffer.readUInt32LE(cdOffset) !== 0x02014b50) {
      throw new GuardError('ZIP 目录记录损坏。');
    }
    const method = zipBuffer.readUInt16LE(cdOffset + 10);
    const compSize = zipBuffer.readUInt32LE(cdOffset + 20);
    const uncompSize = zipBuffer.readUInt32LE(cdOffset + 24);
    const nameLen = zipBuffer.readUInt16LE(cdOffset + 28);
    const extraLen = zipBuffer.readUInt16LE(cdOffset + 30);
    const commentLen = zipBuffer.readUInt16LE(cdOffset + 32);
    const localHeaderOffset = zipBuffer.readUInt32LE(cdOffset + 42);
    const fileName = zipBuffer.subarray(cdOffset + 46, cdOffset + 46 + nameLen).toString('utf8');
    cdOffset += 46 + nameLen + extraLen + commentLen;

    if (!/^mihomo[^/\\]*\.exe$/i.test(fileName)) continue;
    if (uncompSize > 128 * 1024 * 1024) throw new GuardError('Mihomo 文件大小异常。');
    if (zipBuffer.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new GuardError('ZIP 本地文件头损坏。');
    }
    const localNameLen = zipBuffer.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = zipBuffer.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const compressed = zipBuffer.subarray(dataStart, dataStart + compSize);
    const output = method === 0 ? Buffer.from(compressed) : method === 8 ? inflateRawSync(compressed) : null;
    if (!output) throw new GuardError(`不支持的 ZIP 压缩方式：${method}`);
    if (output.subarray(0, 2).toString('ascii') !== 'MZ') {
      throw new GuardError('解压结果不是有效的 Windows 可执行文件。');
    }
    return output;
  }

  throw new GuardError('ZIP 压缩包内未找到 mihomo.exe。');
}

export function verifyArchiveDigest(archiveBuffer, assetName) {
  const expected = RELEASE_SHA256[assetName];
  if (!expected) throw new GuardError(`未收录 ${assetName} 的 SHA-256 校验值。`);
  const actual = createHash('sha256').update(archiveBuffer).digest('hex');
  if (actual !== expected) {
    throw new GuardError(`Mihomo SHA-256 校验失败（期望 ${expected.slice(0, 12)}，实际 ${actual.slice(0, 12)}）。`);
  }
}

async function fetchArchiveBuffer(url, options = {}) {
  const { proxy = '', timeoutMs = 180000 } = options;
  const maxBytes = 64 * 1024 * 1024;
  const userAgent = `magpie-egress-guard/${PKG_VERSION}`;

  if (proxy) {
    let currentUrl = url;
    for (let redirects = 0; redirects <= 5; redirects++) {
      const response = await proxiedRequest(currentUrl, {
        proxy,
        method: 'GET',
        headers: { 'User-Agent': userAgent },
        timeoutMs,
        maxBytes,
        responseType: 'buffer',
      });
      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.headers.location;
        if (!location || redirects === 5) {
          throw new GuardError('下载 Mihomo 时重定向次数过多或缺少 Location。');
        }
        const nextUrl = new URL(location, currentUrl);
        if (nextUrl.protocol !== 'https:') {
          throw new GuardError('Mihomo 下载仅允许重定向到 HTTPS 地址。');
        }
        currentUrl = nextUrl.href;
        continue;
      }
      if (response.status < 200 || response.status >= 300) {
        throw new GuardError(`下载 Mihomo 失败：HTTP ${response.status}`);
      }
      return Buffer.isBuffer(response.body) ? response.body : Buffer.from(response.body || '', 'latin1');
    }
    throw new GuardError('下载 Mihomo 重定向次数过多。');
  }

  const res = await fetch(url, {
    redirect: 'follow',
    signal: AbortSignal.timeout(timeoutMs),
    headers: { 'User-Agent': userAgent },
  });
  if (!res.ok) {
    throw new GuardError(`下载 Mihomo 失败：HTTP ${res.status}`);
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of res.body) {
    total += chunk.length;
    if (total > maxBytes) throw new GuardError('下载的 Mihomo 压缩包超过 64 MiB 上限。');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export function validateMirrorPrefix(mirror = '') {
  const trimmed = String(mirror ?? '').trim();
  if (!trimmed) return '';
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new GuardError('镜像加速地址格式无效，必须为有效的 https:// URL。');
  }
  if (parsed.protocol !== 'https:') {
    throw new GuardError('镜像加速地址仅支持 https:// 协议。');
  }
  return parsed.href.replace(/\/+$/, '');
}

export async function installMihomoBinary(dataDir, options = {}) {
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const mirrorPrefix = validateMirrorPrefix(options.mirror || '');
  const proxy = String(options.proxy || '').trim();
  const asset = mihomoAssetName(platform, arch);
  const officialUrl = `https://github.com/MetaCubeX/mihomo/releases/download/v${MIHOMO_VERSION}/${asset}`;
  const url = mirrorPrefix ? `${mirrorPrefix}/${officialUrl}` : officialUrl;

  const archive = await fetchArchiveBuffer(url, { proxy });
  verifyArchiveDigest(archive, asset);

  const binaryBuf = platform === 'win32'
    ? extractExeFromZip(archive)
    : gunzipSync(archive, { maxOutputLength: 128 * 1024 * 1024 });

  if (binaryBuf.length < 5 * 1024 * 1024) {
    throw new GuardError('解压后的 Mihomo 可执行文件不完整。');
  }

  const binDir = join(dataDir, 'bin');
  await mkdir(binDir, { recursive: true, mode: 0o700 });
  const targetPath = join(binDir, platform === 'win32' ? 'mihomo.exe' : 'mihomo');
  const tempPath = `${targetPath}.${Date.now()}.tmp`;
  await writeFile(tempPath, binaryBuf, { mode: 0o755 });
  try {
    if (platform !== 'win32') await chmod(tempPath, 0o755);
    await rename(tempPath, targetPath);
  } finally {
    await unlink(tempPath).catch((error) => {
      if (!isMissing(error)) throw error;
    });
  }

  return { path: targetPath, version: MIHOMO_VERSION, asset, bytes: binaryBuf.length };
}
