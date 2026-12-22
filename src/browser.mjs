import { spawn } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { GuardError, normalizeAccountKey, sha256Hex, stripOuterQuotes } from './files.mjs';

function isFile(filePath) {
  if (!filePath) return false;
  try {
    return existsSync(filePath) && statSync(filePath).isFile();
  } catch {
    return false;
  }
}

export function detectBrowserBinary(configuredPath = '') {
  const custom = stripOuterQuotes(configuredPath);
  if (custom && isFile(custom)) {
    return { path: custom, name: 'Custom' };
  }
  if (process.platform === 'win32') {
    const pf = process.env.ProgramFiles || 'C:\\Program Files';
    const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
    const localApp = process.env.LOCALAPPDATA || '';
    const candidates = [
      [join(pf, 'Google', 'Chrome', 'Application', 'chrome.exe'), 'Chrome'],
      [join(pf86, 'Google', 'Chrome', 'Application', 'chrome.exe'), 'Chrome'],
      [localApp ? join(localApp, 'Google', 'Chrome', 'Application', 'chrome.exe') : '', 'Chrome'],
      [join(pf86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'), 'Edge'],
      [join(pf, 'Microsoft', 'Edge', 'Application', 'msedge.exe'), 'Edge'],
      [join(pf, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'), 'Brave'],
    ];
    for (const [candidate, name] of candidates) {
      if (isFile(candidate)) return { path: candidate, name };
    }
  } else if (process.platform === 'darwin') {
    const candidates = [
      ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', 'Chrome'],
      ['/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge', 'Edge'],
      ['/Applications/Brave Browser.app/Contents/MacOS/Brave Browser', 'Brave'],
    ];
    for (const [candidate, name] of candidates) {
      if (isFile(candidate)) return { path: candidate, name };
    }
  } else {
    const candidates = [
      ['/usr/bin/google-chrome', 'Chrome'],
      ['/usr/bin/chromium', 'Chromium'],
      ['/usr/bin/chromium-browser', 'Chromium'],
      ['/usr/bin/microsoft-edge', 'Edge'],
    ];
    for (const [candidate, name] of candidates) {
      if (isFile(candidate)) return { path: candidate, name };
    }
  }
  return null;
}

export function defaultLoginUrlForProvider(providerId) {
  const pid = String(providerId ?? '').trim().toLowerCase();
  if (pid === 'codex' || pid === 'chatgpt-api' || pid === 'openai') {
    return 'https://chatgpt.com/';
  }
  if (pid === 'claude') {
    return 'https://claude.ai/';
  }
  return 'https://chatgpt.com/cdn-cgi/trace';
}

export async function launchIsolatedBrowser({ dataDir, config, providerId, accountKey, port, targetUrl = '' }) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new GuardError('该账号尚未绑定有效本地端口。');
  }
  const browser = detectBrowserBinary(config.browserPath);
  if (!browser) {
    throw new GuardError('未找到本机 Chrome 或 Edge，请在设置中指定浏览器路径。', 'NO_BROWSER', 400);
  }
  const pid = String(providerId ?? '').trim().toLowerCase();
  const key = normalizeAccountKey(accountKey);
  const profileId = sha256Hex(`${pid}:${key}`, 12);
  const profileDir = join(dataDir, 'browser-profiles', profileId);
  await mkdir(profileDir, { recursive: true, mode: 0o700 });

  const openUrl = targetUrl && /^https?:\/\//i.test(targetUrl) ? targetUrl : defaultLoginUrlForProvider(pid);
  const args = [
    `--user-data-dir=${profileDir}`,
    `--proxy-server=socks5://127.0.0.1:${port}`,
    '--proxy-bypass-list=<-loopback>',
    '--no-first-run',
    '--no-default-browser-check',
    openUrl,
  ];

  const child = spawn(browser.path, args, {
    detached: true,
    stdio: 'ignore',
    windowsHide: false,
  });
  child.unref();

  return {
    browser: browser.name,
    profileDir,
    proxy: `socks5://127.0.0.1:${port}`,
    url: openUrl,
  };
}
