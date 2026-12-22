import { existsSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { delimiter, join } from 'node:path';
import { stripOuterQuotes } from './files.mjs';

function isRegularFile(filePath) {
  if (!filePath) return false;
  try {
    return existsSync(filePath) && statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function searchPathEnv(names) {
  const pathEnv = process.env.PATH || process.env.Path || '';
  const dirs = pathEnv.split(delimiter).filter(Boolean);
  const found = [];
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = join(dir, name);
      if (isRegularFile(candidate)) {
        found.push({ path: candidate, source: 'PATH' });
      }
    }
  }
  return found;
}

export function detectMihomoCandidates(configuredPath = '', dataDir = '') {
  const seen = new Set();
  const candidates = [];
  const push = (filePath, source) => {
    const clean = stripOuterQuotes(filePath);
    if (!clean) return;
    const key = process.platform === 'win32' ? clean.toLowerCase() : clean;
    if (seen.has(key)) return;
    if (isRegularFile(clean)) {
      seen.add(key);
      candidates.push({ path: clean, source });
    }
  };

  if (configuredPath) {
    push(configuredPath, 'configured');
  }

  if (dataDir) {
    push(join(dataDir, 'bin', process.platform === 'win32' ? 'mihomo.exe' : 'mihomo'), 'EgressGuard');
  }

  if (process.env.MAGPIE_EGRESS_MIHOMO) {
    push(process.env.MAGPIE_EGRESS_MIHOMO, 'env');
  }

  const exeNames = process.platform === 'win32'
    ? ['mihomo.exe', 'clash-meta.exe', 'verge-mihomo.exe']
    : ['mihomo', 'clash-meta'];

  for (const item of searchPathEnv(exeNames)) {
    push(item.path, item.source);
  }

  const home = homedir();
  if (process.platform === 'win32') {
    const localApp = process.env.LOCALAPPDATA || join(home, 'AppData', 'Local');
    const appData = process.env.APPDATA || join(home, 'AppData', 'Roaming');
    const programFiles = process.env.ProgramFiles || 'C:\\Program Files';
    const winLocations = [
      [join(localApp, 'magpie-zcode-egress', 'bin', 'mihomo.exe'), 'MagpieProxy'],
      [join(appData, 'magpie-zcode-egress', 'bin', 'mihomo.exe'), 'MagpieProxy'],
      [join(home, '.local', 'share', 'magpie-zcode-egress', 'bin', 'mihomo.exe'), 'MagpieProxy'],
      [join(home, '.config', 'magpie', 'zcode-egress', 'bin', 'mihomo.exe'), 'MagpieProxy'],
      [join(home, '.config', 'magpie', 'egress-guard', 'bin', 'mihomo.exe'), 'EgressGuard'],
      [join(programFiles, 'Clash Verge', 'verge-mihomo.exe'), 'ClashVerge'],
      [join(localApp, 'Clash Verge', 'verge-mihomo.exe'), 'ClashVerge'],
      [join(programFiles, 'Mihomo Party', 'resources', 'sidecar', 'mihomo.exe'), 'MihomoParty'],
      [join(localApp, 'Programs', 'Mihomo Party', 'resources', 'sidecar', 'mihomo.exe'), 'MihomoParty'],
      [join(home, 'scoop', 'shims', 'mihomo.exe'), 'Scoop'],
      ...(process.env.SCOOP ? [[join(process.env.SCOOP, 'shims', 'mihomo.exe'), 'Scoop']] : []),
    ];
    for (const [candidate, source] of winLocations) {
      push(candidate, source);
    }
  } else {
    const unixLocations = [
      [join(home, '.local', 'share', 'magpie-zcode-egress', 'bin', 'mihomo'), 'MagpieProxy'],
      [join(home, '.config', 'magpie', 'egress-guard', 'bin', 'mihomo'), 'EgressGuard'],
      ['/usr/local/bin/mihomo', 'system'],
      ['/opt/homebrew/bin/mihomo', 'homebrew'],
    ];
    for (const [candidate, source] of unixLocations) {
      push(candidate, source);
    }
  }

  return candidates;
}

export function resolveMihomoBinary(configuredPath = '', dataDir = '') {
  const candidates = detectMihomoCandidates(configuredPath, dataDir);
  const picked = candidates[0] || null;
  return {
    binary: picked ? picked.path : '',
    source: picked ? picked.source : '',
    candidates,
  };
}
