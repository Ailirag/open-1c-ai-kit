// State, workspace, diagnostics, GitHub rg.exe, team-preset, CR profiles, and AutoSyncScheduler for @open-1c-ai/dsh-kit-manager.
import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { copyFile, mkdir, readdir, readFile, rename, rm, stat, statfs, unlink, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { basename, delimiter, dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { normalizeCrBindingEntry, parseCrRepoAddress } from './cr-sandbox-sync.js';
import { normalizeGitBuildConfig } from './git-build-manager.js';
import { normalizeGuardsConfig } from './onec-guards.js';
import { sortPlatformsByPriority } from './platform-tools.js';
import { normalizeVanessaConfig } from './vanessa-defaults.js';

const execFileAsync = promisify(execFile);
const ENV_VAR_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const FORBIDDEN_WS_NAMES = new Set(['__proto__', 'constructor', 'prototype', '.', '..']);
const SENSITIVE_QUERY_KEYS = new Set(['token', 'access_token', 'auth', 'apikey', 'api_key', 'secret', 'password', 'pwd']);
const VALID_ONEC_CONTEXT_MODES = new Set(['always', 'auto', 'preset_only', 'off']);

export const DEFAULT_SCOPE_CONFIG = Object.freeze({
  onecContextMode: 'auto',
  onecToolsEnabled: true,
  cc1cSkillsEnabled: true,
});

export function normalizeScopeConfig(raw = {}) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const modeRaw = String(src.onecContextMode || '').trim().toLowerCase();
  return {
    onecContextMode: VALID_ONEC_CONTEXT_MODES.has(modeRaw) ? modeRaw : 'auto',
    onecToolsEnabled: src.onecToolsEnabled !== false,
    cc1cSkillsEnabled: src.cc1cSkillsEnabled !== false,
  };
}

export function validateEnvVarName(name) {
  const cleaned = String(name || '').trim();
  if (cleaned && !ENV_VAR_RE.test(cleaned)) {
    throw new Error('Укажите только имя переменной окружения (например, ONEC_LITE_TOKEN), не сам токен');
  }
  return cleaned;
}

export function sanitizeWorkspaceName(name) {
  const clean = String(name || '').trim().replace(/[^\w.\-]/g, '_').slice(0, 64);
  if (!clean || FORBIDDEN_WS_NAMES.has(clean)) {
    throw new Error(`Invalid workspace name: ${name}`);
  }
  return clean;
}

export function validateCleanHttpUrl(rawUrl, label = 'URL') {
  const cleaned = String(rawUrl || '').trim();
  if (!cleaned) return '';
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error(`${label} должен быть корректным URL`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`${label} должен начинаться с http:// или https://`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} не должен содержать встроенные логин/пароль`);
  }
  for (const key of parsed.searchParams.keys()) {
    if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) {
      throw new Error(`${label} не должен содержать секретный query-параметр "${key}"`);
    }
  }
  return parsed.toString().replace(/\/+$/, '');
}

export function normalizeBaseStandUrl(rawUrl) {
  return String(rawUrl || '')
    .trim()
    .replace(/\/+$/, '')
    .replace(/\/hs\/stand[-_]exec(?:\/ping|\/run)?$/i, '');
}

export function detectWorkspaceFormat(wsRoot) {
  const clean = String(wsRoot || '').trim();
  if (!clean) return 'unknown';
  try {
    const abs = resolve(clean);
    if (existsSync(join(abs, 'Configuration.xml'))) return 'xml';
    if (existsSync(join(abs, 'src', 'Configuration', 'Configuration.mdo')) || existsSync(join(abs, 'Configuration.mdo'))) {
      return 'edt';
    }
  } catch {
    // ignore invalid path
  }
  return 'unknown';
}

export function detectSafeProjectRoot(wsRoot) {
  const clean = String(wsRoot || '').trim();
  if (!clean) return '';
  let cur = resolve(clean);
  for (let i = 0; i <= 2; i += 1) {
    if (existsSync(join(cur, '.git'))) return cur;
    const parent = dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return resolve(clean);
}

export function defaultOnecLiteStatePath() {
  return join(homedir(), '.onec-lite', 'config.json');
}

export function defaultKitUiStatePath() {
  return join(homedir(), '.onec-ai', 'kit-ui-state.json');
}

const writeChains = new Map();

function writeChainKey(filePath) {
  const abs = resolve(filePath);
  return process.platform === 'win32' ? abs.toLowerCase() : abs;
}

export async function atomicWriteJson(filePath, data, indent = 2) {
  const target = resolve(filePath);
  await mkdir(dirname(target), { recursive: true });
  const suffix = randomBytes(4).toString('hex');
  const tmp = `${target}.tmp-${process.pid}-${Date.now()}-${suffix}`;
  try {
    await writeFile(tmp, JSON.stringify(data, null, indent) + '\n', 'utf8');
    const maxAttempts = process.platform === 'win32' ? 6 : 1;
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      try {
        await rename(tmp, target);
        return;
      } catch (err) {
        const code = err?.code;
        if (attempt < maxAttempts && (code === 'EPERM' || code === 'EBUSY' || code === 'EACCES')) {
          await new Promise((r) => setTimeout(r, 15 * attempt));
          continue;
        }
        throw err;
      }
    }
  } catch (err) {
    await unlink(tmp).catch(() => {});
    throw err;
  }
}

export async function readJsonSafe(filePath, fallback = {}, { onWarn = null } = {}) {
  const target = resolve(filePath);
  let raw;
  try {
    raw = await readFile(target, 'utf8');
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      const warnFn = typeof onWarn === 'function' ? onWarn : console.warn;
      try { warnFn(`[open-1c-ai-kit] Failed to read JSON ${target}: ${err?.message || err}`); } catch { /* ignore */ }
    }
    return structuredClone(fallback);
  }
  try {
    const parsed = JSON.parse(raw.replace(/^\uFEFF/, ''));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed;
    }
    return structuredClone(fallback);
  } catch (err) {
    if (err instanceof SyntaxError) {
      const backupPath = `${target}.corrupt-${Date.now()}`;
      try {
        await copyFile(target, backupPath);
      } catch {
        // ignore backup failure
      }
      const warnFn = typeof onWarn === 'function' ? onWarn : console.warn;
      try {
        warnFn(`[open-1c-ai-kit] Corrupted JSON at ${target}; backed up to ${backupPath}: ${err.message}`);
      } catch {
        // ignore warn failure
      }
    }
    return structuredClone(fallback);
  }
}

export async function serializedJsonUpdate(filePath, mutator, { indent = 2, fallback = {}, onWarn = null } = {}) {
  const key = writeChainKey(filePath);
  const prev = writeChains.get(key) || Promise.resolve();
  let result;
  const next = prev.catch(() => {}).then(async () => {
    const current = await readJsonSafe(filePath, fallback, { onWarn });
    const updated = await mutator(current);
    if (updated !== undefined) {
      await atomicWriteJson(filePath, updated, indent);
      result = updated;
    } else {
      result = current;
    }
  });
  writeChains.set(key, next);
  try {
    await next;
    return result;
  } finally {
    if (writeChains.get(key) === next) {
      writeChains.delete(key);
    }
  }
}

function mergeKeyMap(prevMap = {}, patchMap = {}) {
  const out = { ...(prevMap && typeof prevMap === 'object' ? prevMap : {}) };
  for (const [k, v] of Object.entries(patchMap || {})) {
    if (v === null) {
      delete out[k];
    } else if (v && typeof v === 'object' && !Array.isArray(v) && out[k] && typeof out[k] === 'object' && !Array.isArray(out[k])) {
      out[k] = { ...out[k], ...v };
    } else {
      out[k] = v;
    }
  }
  return out;
}

export function normalizeCrProfile(raw = {}, idx = 0) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const parsedAddr = parseCrRepoAddress(src.repoUrl || src.repoAddress || src.repoName || src.repoHost || '');
  const rawHost = String(src.repoHost || parsedAddr.repoHost || '').trim();
  const parsedHost = rawHost.startsWith('tcp://') ? parseCrRepoAddress(rawHost) : null;
  const repoHost = parsedHost?.repoHost || rawHost;
  const repoPort = Number(src.repoPort || parsedHost?.repoPort || parsedAddr.repoPort || 1542) || 1542;
  const repoName = String(
    (src.repoName && !String(src.repoName).startsWith('tcp://') ? src.repoName : '')
    || parsedHost?.repoName
    || parsedAddr.repoName
    || '',
  ).trim();
  const rawId = String(src.id || '').trim();
  const slugBase = rawId || String(src.name || repoName || `cr_${idx + 1}`).trim();
  const id = sanitizeWorkspaceName(slugBase.replace(/\s+/g, '_').toLowerCase() || `cr_${idx + 1}`);
  const name = String(src.name || repoName || id).trim() || id;

  const normAuth = (v, fb = 'auto') => {
    const s = String(v || '').trim().toLowerCase();
    if (s === 'windows') return 'os';
    if (s === 'user') return '1c';
    return ['auto', 'os', '1c', 'none'].includes(s) ? s : fb;
  };
  const normLockPolicy = (v) => {
    const s = String(v || '').trim().toLowerCase();
    return ['early', 'late', 'check_then_lock'].includes(s) ? s : 'early';
  };
  const normApplyEngine = (v) => {
    const s = String(v || '').trim().toLowerCase();
    return ['auto', 'ibcmd', 'designer'].includes(s) ? s : 'auto';
  };
  const normDbms = (v) => {
    const s = String(v || '').trim();
    return ['MSSQLServer', 'PostgreSQL', 'IBMDB2', 'OracleDatabase'].find((k) => k.toLowerCase() === s.toLowerCase()) || 'MSSQLServer';
  };

  const rawBindings = Array.isArray(src.bindings) ? src.bindings : [];
  const hasCfe = rawBindings.some((b) => String(b?.kind || '').toLowerCase() === 'cfe' || Boolean(b?.extensionName));
  const workspaceLayout = src.workspaceLayout === 'multi_root' || src.workspaceLayout === 'flat'
    ? src.workspaceLayout
    : (hasCfe ? 'multi_root' : 'flat');
  const cfDefaults = {
    repoHost,
    repoPort,
    repoName,
    repoUser: String(src.repoUser || '').trim(),
  };
  const bindings = rawBindings
    .filter((b) => b && typeof b === 'object')
    .map((b, i) => normalizeCrBindingEntry(b, i, cfDefaults, workspaceLayout));

  const slots = (Array.isArray(src.slots) ? src.slots : [])
    .filter((s) => s && typeof s === 'object')
    .map((s, i) => ({
      id: sanitizeWorkspaceName(String(s.id || s.name || `slot_${i + 1}`).replace(/\s+/g, '_').toLowerCase()),
      name: String(s.name || s.id || `Slot ${i + 1}`).trim(),
      branch: String(s.branch || '').trim(),
      worktreeDir: String(s.worktreeDir || '').trim(),
      devBaseStandId: String(s.devBaseStandId || '').trim(),
      devBaseKind: s.devBaseKind === 'server' ? 'server' : (s.devBaseKind === 'file' ? 'file' : ''),
      devBaseApplyEngine: normApplyEngine(s.devBaseApplyEngine),
      devBasePath: String(s.devBasePath || '').trim(),
      devBaseServer: String(s.devBaseServer || '').trim(),
      devBaseRef: String(s.devBaseRef || '').trim(),
      devBaseDbms: normDbms(s.devBaseDbms),
      devBaseDbServer: String(s.devBaseDbServer || '').trim(),
      devBaseDbName: String(s.devBaseDbName || '').trim(),
      devBaseDbAuthMode: String(s.devBaseDbAuthMode || 'os').trim().toLowerCase() === 'sql' ? 'sql' : 'os',
      devBaseDbUser: String(s.devBaseDbUser || '').trim(),
      devBaseDbPasswordEnv: validateEnvVarName(s.devBaseDbPasswordEnv || ''),
      devBaseAuthMode: normAuth(s.devBaseAuthMode, 'auto'),
      devBaseUser: String(s.devBaseUser || '').trim(),
      devBasePasswordEnv: validateEnvVarName(s.devBasePasswordEnv || ''),
    }));

  const activeSlotId = String(src.activeSlotId || '').trim();
  const validActiveSlotId = slots.some((s) => s.id === activeSlotId) ? activeSlotId : '';

  return {
    id,
    name,
    repoHost,
    repoPort,
    repoName,
    repoUser: String(src.repoUser || '').trim(),
    repoPasswordEnv: validateEnvVarName(src.repoPasswordEnv || ''),
    standId: String(src.standId || '').trim(),
    ibServer: String(src.ibServer || '').trim(),
    ibRef: String(src.ibRef || '').trim(),
    ibFilePath: String(src.ibFilePath || '').trim(),
    ibAuthMode: normAuth(src.ibAuthMode, 'auto'),
    ibUser: String(src.ibUser || '').trim(),
    ibPasswordEnv: validateEnvVarName(src.ibPasswordEnv || ''),
    ibExportEngine: String(src.ibExportEngine || 'designer').trim().toLowerCase() === 'ibcmd' ? 'ibcmd' : 'designer',
    ibDbServer: String(src.ibDbServer || '').trim(),
    ibDbName: String(src.ibDbName || '').trim(),
    ibDbAuthMode: ['os', 'sql', 'inherit'].includes(String(src.ibDbAuthMode || 'inherit').trim().toLowerCase())
      ? String(src.ibDbAuthMode || 'inherit').trim().toLowerCase()
      : 'inherit',
    ibDbUser: String(src.ibDbUser || '').trim(),
    ibDbPasswordEnv: validateEnvVarName(src.ibDbPasswordEnv || ''),
    workspaceDir: String(src.workspaceDir || '').trim(),
    workspaceLayout,
    baseBranch: String(src.baseBranch || 'main').trim() || 'main',
    lockPolicy: normLockPolicy(src.lockPolicy),
    ibcmdPath: String(src.ibcmdPath || '').trim(),
    devBaseStandId: String(src.devBaseStandId || '').trim(),
    devBaseKind: src.devBaseKind === 'server' ? 'server' : 'file',
    devBaseApplyEngine: normApplyEngine(src.devBaseApplyEngine),
    devBasePath: String(src.devBasePath || '').trim(),
    devBaseServer: String(src.devBaseServer || '').trim(),
    devBaseRef: String(src.devBaseRef || '').trim(),
    devBaseDbms: normDbms(src.devBaseDbms),
    devBaseDbServer: String(src.devBaseDbServer || '').trim(),
    devBaseDbName: String(src.devBaseDbName || '').trim(),
    devBaseDbAuthMode: String(src.devBaseDbAuthMode || 'os').trim().toLowerCase() === 'sql' ? 'sql' : 'os',
    devBaseDbUser: String(src.devBaseDbUser || '').trim(),
    devBaseDbPasswordEnv: validateEnvVarName(src.devBaseDbPasswordEnv || ''),
    devBaseAuthMode: normAuth(src.devBaseAuthMode, 'auto'),
    devBaseUser: String(src.devBaseUser || '').trim(),
    devBasePasswordEnv: validateEnvVarName(src.devBasePasswordEnv || ''),
    allowAgentCommit: Boolean(src.allowAgentCommit),
    allowLoadToBaseA: Boolean(src.allowLoadToBaseA),
    bindings,
    slots,
    activeSlotId: validActiveSlotId,
  };
}

export function normalizeCrState(raw = {}) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const rawProfiles = Array.isArray(src.profiles) ? src.profiles : [];
  const seenIds = new Set();
  const profiles = [];
  for (let i = 0; i < rawProfiles.length; i += 1) {
    try {
      const p = normalizeCrProfile(rawProfiles[i], i);
      if (!seenIds.has(p.id)) {
        seenIds.add(p.id);
        profiles.push(p);
      }
    } catch {
      // skip malformed profile entry
    }
  }
  const reqActive = String(src.activeProfileId || '').trim();
  const activeProfileId = profiles.some((p) => p.id === reqActive)
    ? reqActive
    : (profiles[0]?.id || '');

  const lastRuns = {};
  if (src.lastRuns && typeof src.lastRuns === 'object' && !Array.isArray(src.lastRuns)) {
    for (const [pid, ops] of Object.entries(src.lastRuns)) {
      if (!ops || typeof ops !== 'object' || Array.isArray(ops)) continue;
      const cleanOps = {};
      for (const [opName, entry] of Object.entries(ops)) {
        if (!entry || typeof entry !== 'object') continue;
        cleanOps[opName] = {
          at: String(entry.at || ''),
          ok: Boolean(entry.ok),
          durationMs: Number(entry.durationMs || 0),
          summary: String(entry.summary || '').slice(0, 300),
          error: String(entry.error || '').slice(0, 300),
        };
      }
      lastRuns[pid] = cleanOps;
    }
  }
  return { profiles, activeProfileId, lastRuns };
}

export function buildCrRuntimeState(uiState = {}, standsRegistry = { stands: {} }) {
  const ui = uiState && typeof uiState === 'object' ? uiState : {};
  const guards = normalizeGuardsConfig(ui.guards || {});
  const cr = normalizeCrState(ui.cr || {});
  const standsList = Object.entries(standsRegistry?.stands || {}).map(([id, s]) => ({
    id,
    name: String(s.name || id),
    kind: s.kind || (s.file_path ? 'file' : s.server ? 'server' : 'http'),
    filePath: String(s.file_path || ''),
    file_path: String(s.file_path || ''),
    server: String(s.server || ''),
    ref: String(s.ref || ''),
    url: String(s.url || ''),
    platform: String(s.platform || ''),
    role: s.role || 'dev',
    authMode: s.auth_mode === 'windows' ? 'os' : (s.auth_mode === 'user' ? '1c' : (s.auth_mode || 'auto')),
    auth_mode: s.auth_mode || 'user',
    user: String(s.user || ''),
    password_env: String(s.password_env || ''),
    allow_write: Boolean(s.allow_write),
    allowAgentPartialLoad: s.allowAgentPartialLoad === true,
    disableUnsafeActionProtection: Boolean(s.disableUnsafeActionProtection),
  }));
  const deliveryMode = ui.deliveryMode === 'cr_two_base'
    ? 'cr_two_base'
    : (ui.deliveryMode === 'git_build' ? 'git_build' : '');
  return {
    devKit: {
      deliveryMode,
      gitBuild: normalizeGitBuildConfig(ui.gitBuild || {}),
      vanessa: normalizeVanessaConfig(ui.vanessa || {}),
      crRepo: { enabled: Boolean(guards.crRepoEnabled) },
      crSandbox: {},
      crProfiles: cr.profiles,
      activeCrProfileId: cr.activeProfileId,
      stands: standsList,
      unsafeActionProtection: ui.unsafeActionProtection || { enabled: false, regex: '' },
    },
    buildInfobase: {
      platformExe: String(ui.platformExe || ''),
      preferredVersion: String(ui.preferredPlatformVersion || ''),
    },
  };
}

export async function readUiState(uiStatePath = defaultKitUiStatePath(), opts = {}) {
  const raw = await readJsonSafe(uiStatePath, {}, opts);
  return {
    ...raw,
    guards: normalizeGuardsConfig(raw.guards || {}),
    scope: normalizeScopeConfig(raw.scope || {}),
    cr: normalizeCrState(raw.cr || {}),
    deliveryMode: raw.deliveryMode === 'cr_two_base' ? 'cr_two_base' : (raw.deliveryMode === 'git_build' ? 'git_build' : ''),
    gitBuild: normalizeGitBuildConfig(raw.gitBuild || {}),
    vanessa: normalizeVanessaConfig(raw.vanessa || {}),
  };
}

export async function updateUiState(uiStatePath = defaultKitUiStatePath(), patch = {}, opts = {}) {
  return serializedJsonUpdate(uiStatePath, (cur) => {
    const p = patch && typeof patch === 'object' ? patch : {};
    const next = { ...cur, ...p };
    if (p.guards !== undefined || cur.guards !== undefined) {
      next.guards = normalizeGuardsConfig({ ...(cur.guards || {}), ...(p.guards || {}) });
    }
    if (p.scope !== undefined || cur.scope !== undefined) {
      next.scope = normalizeScopeConfig({ ...(cur.scope || {}), ...(p.scope || {}) });
    }
    if (p.cr !== undefined || cur.cr !== undefined) {
      const curCr = normalizeCrState(cur.cr || {});
      const pCr = p.cr && typeof p.cr === 'object' ? p.cr : {};
      const mergedLastRuns = { ...curCr.lastRuns };
      if (pCr.lastRuns && typeof pCr.lastRuns === 'object') {
        for (const [pid, ops] of Object.entries(pCr.lastRuns)) {
          if (ops === null) {
            delete mergedLastRuns[pid];
          } else if (ops && typeof ops === 'object') {
            mergedLastRuns[pid] = { ...(mergedLastRuns[pid] || {}), ...ops };
          }
        }
      }
      next.cr = normalizeCrState({
        profiles: pCr.profiles !== undefined ? pCr.profiles : curCr.profiles,
        activeProfileId: pCr.activeProfileId !== undefined ? pCr.activeProfileId : curCr.activeProfileId,
        lastRuns: mergedLastRuns,
      });
    }
    if (p.projectRulesByWorkspace !== undefined) {
      next.projectRulesByWorkspace = mergeKeyMap(cur.projectRulesByWorkspace, p.projectRulesByWorkspace);
    }
    if (p.projectRootsByWorkspace !== undefined) {
      next.projectRootsByWorkspace = mergeKeyMap(cur.projectRootsByWorkspace, p.projectRootsByWorkspace);
    }
    if (p.globalRules !== undefined) {
      next.globalRules = { ...(cur.globalRules || {}), ...(p.globalRules || {}) };
    }
    if (p.projectRules !== undefined) {
      next.projectRules = { ...(cur.projectRules || {}), ...(p.projectRules || {}) };
    }
    if (p.unsafeActionProtection !== undefined) {
      next.unsafeActionProtection = { ...(cur.unsafeActionProtection || {}), ...(p.unsafeActionProtection || {}) };
    }
    if (p.schedule !== undefined) {
      next.schedule = { ...(cur.schedule || {}), ...(p.schedule || {}) };
    }
    if (p.deliveryMode !== undefined) {
      next.deliveryMode = p.deliveryMode === 'cr_two_base'
        ? 'cr_two_base'
        : (p.deliveryMode === 'git_build' ? 'git_build' : '');
    }
    if (p.gitBuild !== undefined || cur.gitBuild !== undefined) {
      next.gitBuild = normalizeGitBuildConfig({ ...(cur.gitBuild || {}), ...(p.gitBuild || {}) });
    }
    if (p.vanessa !== undefined || cur.vanessa !== undefined) {
      next.vanessa = normalizeVanessaConfig({ ...(cur.vanessa || {}), ...(p.vanessa || {}) });
    }
    return next;
  }, { indent: 2, fallback: {}, onWarn: opts.onWarn });
}

export async function upsertCrProfile(uiStatePath, profileInput, { setActive = true } = {}) {
  let savedProfile = null;
  const updated = await updateUiState(uiStatePath, {});
  const curCr = normalizeCrState(updated.cr || {});
  const nextProfiles = [...curCr.profiles];
  const prevId = String(profileInput?.previousId || '').trim();
  const normalized = normalizeCrProfile(profileInput, nextProfiles.length);
  savedProfile = normalized;
  const existIdx = nextProfiles.findIndex((p) => p.id === normalized.id || (prevId && p.id === prevId));
  if (existIdx >= 0) {
    nextProfiles[existIdx] = normalized;
  } else {
    nextProfiles.push(normalized);
  }
  const activeProfileId = setActive || !curCr.activeProfileId || (prevId && curCr.activeProfileId === prevId)
    ? normalized.id
    : curCr.activeProfileId;
  const finalUi = await updateUiState(uiStatePath, {
    cr: { profiles: nextProfiles, activeProfileId },
  });
  return { profile: savedProfile, cr: finalUi.cr };
}

export async function switchCrProfile(uiStatePath, profileKey) {
  const key = String(profileKey || '').trim();
  const ui = await readUiState(uiStatePath);
  const cr = normalizeCrState(ui.cr || {});
  const low = key.toLowerCase();
  const hit = cr.profiles.find((p) => p.id === key || p.id.toLowerCase() === low || p.name.toLowerCase() === low || p.repoName.toLowerCase() === low);
  if (!hit) {
    throw new Error(`Профиль ХР «${key}» не найден.`);
  }
  const finalUi = await updateUiState(uiStatePath, { cr: { activeProfileId: hit.id } });
  return { profile: hit, cr: finalUi.cr };
}

export async function removeCrProfile(uiStatePath, profileId) {
  const key = String(profileId || '').trim();
  const ui = await readUiState(uiStatePath);
  const cr = normalizeCrState(ui.cr || {});
  const nextProfiles = cr.profiles.filter((p) => p.id !== key);
  const removed = nextProfiles.length !== cr.profiles.length;
  const activeProfileId = cr.activeProfileId === key ? (nextProfiles[0]?.id || '') : cr.activeProfileId;
  const finalUi = await updateUiState(uiStatePath, {
    cr: {
      profiles: nextProfiles,
      activeProfileId,
      lastRuns: { [key]: null },
    },
  });
  return { removed, cr: finalUi.cr };
}

export async function recordCrLastRun(uiStatePath, profileId, operation, runInfo = {}) {
  const pid = String(profileId || 'default').trim() || 'default';
  const op = String(operation || '').trim();
  if (!op) return null;
  const entry = {
    at: runInfo.at || new Date().toISOString(),
    ok: Boolean(runInfo.ok),
    durationMs: Number(runInfo.durationMs || 0),
    summary: String(runInfo.summary || '').slice(0, 300),
    error: String(runInfo.error || '').slice(0, 300),
  };
  const finalUi = await updateUiState(uiStatePath, {
    cr: { lastRuns: { [pid]: { [op]: entry } } },
  });
  return finalUi.cr.lastRuns;
}

function normalizeOnecLiteStateObject(saved = {}) {
  const workspaces = {};
  if (saved.workspaces && typeof saved.workspaces === 'object') {
    for (const [k, v] of Object.entries(saved.workspaces)) {
      if (v && typeof v === 'object') workspaces[k] = { ...v };
    }
  } else if (typeof saved.root === 'string' && saved.root.trim()) {
    workspaces.default = {
      root: saved.root.trim(),
      ext_roots: Array.isArray(saved.ext_roots) ? [...saved.ext_roots] : [],
    };
  }

  const knownTop = new Set(['version', 'workspaces', 'active', 'platform_help', 'platform_help_manual', 'rg_path', 'fts_dir']);
  const extras = {};
  for (const [k, v] of Object.entries(saved)) {
    if (!knownTop.has(k)) extras[k] = v;
  }

  return {
    ...extras,
    version: 2,
    workspaces,
    active: typeof saved.active === 'string' ? saved.active : Object.keys(workspaces)[0] || '',
    platform_help: Array.isArray(saved.platform_help) ? saved.platform_help : [],
    platform_help_manual: Boolean(saved.platform_help_manual),
    rg_path: typeof saved.rg_path === 'string' ? saved.rg_path : '',
    fts_dir: typeof saved.fts_dir === 'string' ? saved.fts_dir : '',
  };
}

export async function readOnecLiteState(statePath = defaultOnecLiteStatePath(), opts = {}) {
  const saved = await readJsonSafe(statePath, {}, opts);
  return normalizeOnecLiteStateObject(saved);
}

export async function writeOnecLiteState(statePath, state) {
  await serializedJsonUpdate(statePath, () => state, { indent: 1 });
  return state;
}

export async function upsertWorkspace(statePath, wsName, wsConfig, { setActive = true, previousName = '' } = {}) {
  const cleanName = sanitizeWorkspaceName(wsName);
  const prevKey = String(previousName || '').trim();
  const root = String(wsConfig?.root || '').trim();
  const repo = typeof wsConfig?.repo === 'string' ? wsConfig.repo.trim() : '';
  if (!root && !repo) throw new Error('Укажите папку выгрузки (root) или URL/путь Git-репозитория (repo)');

  const finalState = await serializedJsonUpdate(statePath, (raw) => {
    const state = normalizeOnecLiteStateObject(raw);
    const prev = (prevKey && Object.hasOwn(state.workspaces, prevKey))
      ? state.workspaces[prevKey]
      : (state.workspaces[cleanName] || {});
    const helpList = Array.isArray(wsConfig.platform_help) && wsConfig.platform_help.length
      ? wsConfig.platform_help
      : (Array.isArray(prev.platform_help) && prev.platform_help.length ? prev.platform_help : (state.platform_help || []));
    const nextWs = {
      root,
      ext_roots: Array.isArray(wsConfig.ext_roots) ? wsConfig.ext_roots : (prev.ext_roots || []),
      bsp_roots: Array.isArray(wsConfig.bsp_roots) ? wsConfig.bsp_roots : (prev.bsp_roots || []),
      platform_help: helpList,
      repo: repo || (typeof wsConfig.repo === 'string' ? '' : (prev.repo || '')),
      branch: typeof wsConfig.branch === 'string' ? wsConfig.branch : (prev.branch || ''),
      update_on_start: typeof wsConfig.update_on_start === 'string'
        ? wsConfig.update_on_start
        : (prev.update_on_start || 'off'),
    };

    let wasActive = false;
    if (prevKey && prevKey !== cleanName && Object.hasOwn(state.workspaces, prevKey)) {
      wasActive = state.active === prevKey;
      delete state.workspaces[prevKey];
    }
    state.workspaces[cleanName] = nextWs;
    if (setActive || wasActive || !state.active) state.active = cleanName;
    return state;
  }, { indent: 1 });
  return { workspace: cleanName, state: finalState };
}

export async function removeWorkspace(statePath, wsName) {
  let removed = false;
  const finalState = await serializedJsonUpdate(statePath, (raw) => {
    const state = normalizeOnecLiteStateObject(raw);
    if (!(wsName in state.workspaces)) return undefined;
    removed = true;
    delete state.workspaces[wsName];
    if (state.active === wsName) {
      state.active = Object.keys(state.workspaces)[0] || '';
    }
    return state;
  }, { indent: 1 });
  return { removed, state: normalizeOnecLiteStateObject(finalState) };
}

export async function setActiveWorkspace(statePath, wsName) {
  return serializedJsonUpdate(statePath, (raw) => {
    const state = normalizeOnecLiteStateObject(raw);
    if (!(wsName in state.workspaces)) throw new Error(`Workspace not found: ${wsName}`);
    state.active = wsName;
    return state;
  }, { indent: 1 });
}

export async function setGlobalOnecLiteSettings(statePath, settings = {}) {
  return serializedJsonUpdate(statePath, (raw) => {
    const state = normalizeOnecLiteStateObject(raw);
    if (typeof settings.rg_path === 'string') state.rg_path = settings.rg_path.trim();
    if (typeof settings.fts_dir === 'string') state.fts_dir = settings.fts_dir.trim();
    if (typeof settings.platform_help_manual === 'boolean') {
      state.platform_help_manual = settings.platform_help_manual;
    }
    if (Array.isArray(settings.platform_help)) {
      state.platform_help = settings.platform_help;
      for (const ws of Object.values(state.workspaces || {})) {
        if (ws && typeof ws === 'object') ws.platform_help = [...settings.platform_help];
      }
    }
    return state;
  }, { indent: 1 });
}

export async function autoConnectPlatformHelp(statePath, platforms = []) {
  const withHbk = (platforms || []).filter((p) => Number(p?.hbkCount || 0) > 0 && p?.path);
  if (withHbk.length === 0) return readOnecLiteState(statePath);

  const finalState = await serializedJsonUpdate(statePath, (raw) => {
    const state = normalizeOnecLiteStateObject(raw);
    if (state.platform_help_manual) return undefined;
    let changed = false;
    if (!Array.isArray(state.platform_help) || state.platform_help.length === 0) {
      state.platform_help = withHbk.map((p) => ({ version: String(p.version || ''), path: String(p.path) }));
      changed = true;
    }
    for (const ws of Object.values(state.workspaces || {})) {
      if (ws && typeof ws === 'object' && (!Array.isArray(ws.platform_help) || ws.platform_help.length === 0)) {
        ws.platform_help = [...state.platform_help];
        changed = true;
      }
    }
    return changed ? state : undefined;
  }, { indent: 1 });
  return normalizeOnecLiteStateObject(finalState);
}

export async function discoverExtensions(configRoot) {
  if (!configRoot) return [];
  const root = resolve(configRoot);
  const candidates = [
    join(dirname(root), 'extensions'),
    join(dirname(root), 'cfe'),
    join(root, 'extensions'),
  ];
  const found = [];
  for (const dir of candidates) {
    try {
      const entries = await readdir(dir, { withFileTypes: true });
      for (const ent of entries) {
        if (!ent.isDirectory()) continue;
        const sub = join(dir, ent.name);
        if (existsSync(join(sub, 'Configuration.xml')) || existsSync(join(sub, 'src'))) {
          found.push(sub);
        }
      }
    } catch {
      // ignore missing dirs
    }
  }
  return found.sort();
}

export async function detectInstalledPlatforms(programRoots = null) {
  const roots = programRoots || [
    process.env.ProgramFiles || '',
    process.env['ProgramFiles(x86)'] || '',
  ].filter(Boolean);
  const results = [];
  const seen = new Set();

  for (const base of roots) {
    const v8Dir = join(base, '1cv8');
    try {
      const vers = await readdir(v8Dir, { withFileTypes: true });
      for (const ver of vers.sort((a, b) => b.name.localeCompare(a.name))) {
        if (!ver.isDirectory()) continue;
        const binDir = join(v8Dir, ver.name, 'bin');
        if (seen.has(binDir)) continue;
        try {
          const files = await readdir(binDir);
          const hbkCount = files.filter((f) => f.toLowerCase().endsWith('.hbk')).length;
          if (hbkCount > 0 || files.includes('1cv8.exe') || files.includes('1cv8c.exe')) {
            seen.add(binDir);
            results.push({
              version: ver.name,
              path: binDir,
              hbkCount,
              hasThickClient: files.includes('1cv8.exe'),
              hasIbcmd: files.includes('ibcmd.exe'),
              hasIbsrv: files.includes('ibsrv.exe'),
            });
          }
        } catch {
          // ignore unreadable bin dir
        }
      }
    } catch {
      // ignore missing 1cv8 dir
    }
  }
  return sortPlatformsByPriority(results);
}

export async function inspectFtsStatuses(state, statePath = defaultOnecLiteStatePath()) {
  const ftsDir = (state?.fts_dir && state.fts_dir.trim())
    ? resolve(state.fts_dir.trim())
    : join(dirname(resolve(statePath)), 'fts');
  const statuses = {};
  const knownDbPaths = new Set();
  for (const [wsName, wsEntry] of Object.entries(state?.workspaces || {})) {
    const candidates = [];
    const rootForHash = wsEntry?.root
      ? String(wsEntry.root)
      : (wsEntry?.repo ? join(dirname(resolve(statePath)), 'mirrors', wsName) : '');
    if (rootForHash) {
      const normRoot = resolve(rootForHash).toLowerCase();
      const digest = createHash('sha1').update(normRoot, 'utf8').digest('hex').slice(0, 16);
      candidates.push(join(ftsDir, `${digest}.db`));
    }
    candidates.push(
      join(ftsDir, `${wsName}.db`),
      join(ftsDir, `${wsName}.sqlite`),
      join(ftsDir, `${wsName}.fts5.db`),
    );
    let matched = null;
    for (const cand of candidates) {
      try {
        const st = await stat(cand);
        if (st.isFile()) {
          knownDbPaths.add(resolve(cand).toLowerCase());
          matched = {
            exists: true,
            building: existsSync(`${cand}.building`),
            path: cand,
            sizeBytes: st.size,
            sizeMb: Number((st.size / (1024 * 1024)).toFixed(2)),
            updatedAt: st.mtime.toISOString(),
          };
          break;
        }
      } catch {
        // try next
      }
    }
    if (!matched) {
      const defCand = candidates[0];
      matched = {
        exists: false,
        building: existsSync(`${defCand}.building`),
        path: defCand,
        sizeBytes: 0,
        sizeMb: 0,
        updatedAt: null,
      };
    }
    statuses[wsName] = matched;
  }

  const orphanFiles = [];
  let orphanBytes = 0;
  try {
    const entries = await readdir(ftsDir, { withFileTypes: true });
    for (const ent of entries) {
      if (!ent.isFile()) continue;
      if (!/\.(db|sqlite)$/i.test(ent.name)) continue;
      const full = resolve(join(ftsDir, ent.name));
      if (!knownDbPaths.has(full.toLowerCase())) {
        try {
          const st = await stat(full);
          orphanBytes += st.size;
          orphanFiles.push({
            name: ent.name,
            path: full,
            sizeBytes: st.size,
            sizeMb: Number((st.size / (1024 * 1024)).toFixed(2)),
          });
        } catch {
          // ignore unreadable
        }
      }
    }
  } catch {
    // ignore missing ftsDir
  }

  const orphans = {
    count: orphanFiles.length,
    totalBytes: orphanBytes,
    sizeMb: Number((orphanBytes / (1024 * 1024)).toFixed(2)),
    files: orphanFiles,
  };
  return { ftsDir, workspaces: statuses, orphans };
}

export async function pruneOrphanFtsIndexes(state, statePath = defaultOnecLiteStatePath()) {
  const { orphans } = await inspectFtsStatuses(state, statePath);
  let removedCount = 0;
  let freedBytes = 0;
  for (const item of orphans.files) {
    try {
      await rm(item.path, { force: true });
      await rm(`${item.path}-wal`, { force: true }).catch(() => {});
      await rm(`${item.path}-shm`, { force: true }).catch(() => {});
      removedCount += 1;
      freedBytes += item.sizeBytes;
    } catch {
      // ignore locked file
    }
  }
  return {
    ok: true,
    removedCount,
    freedMb: Number((freedBytes / (1024 * 1024)).toFixed(2)),
  };
}

export async function inspectDiskSpace(targetDir) {
  let probe = resolve(targetDir || homedir());
  while (!existsSync(probe)) {
    const parent = dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }
  const fsStats = await statfs(probe);
  const totalBytes = Number(fsStats.blocks) * Number(fsStats.bsize);
  const freeBytes = Number(fsStats.bavail) * Number(fsStats.bsize);
  const gb = (b) => Number((b / (1024 ** 3)).toFixed(2));
  return { path: probe, freeBytes, totalBytes, freeGb: gb(freeBytes), totalGb: gb(totalBytes) };
}

export async function openPathPickerDialog(title = 'Выберите папку', initialPath = '') {
  if (process.platform !== 'win32') {
    return { ok: false, cancelled: true, path: '', error: 'Native picker is only supported on Windows' };
  }
  const safeTitle = String(title || 'Выберите папку').replace(/'/g, "''");
  const safeInit = initialPath && existsSync(initialPath) ? String(initialPath).replace(/'/g, "''") : '';
  const psScript = [
    'Add-Type -AssemblyName System.Windows.Forms',
    '$dlg = New-Object System.Windows.Forms.FolderBrowserDialog',
    `$dlg.Description = '${safeTitle}'`,
    '$dlg.ShowNewFolderButton = $true',
    safeInit ? `$dlg.SelectedPath = '${safeInit}'` : '',
    '$res = $dlg.ShowDialog()',
    'if ($res -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $dlg.SelectedPath }',
  ].filter(Boolean).join('\n');
  const encoded = Buffer.from(psScript, 'utf16le').toString('base64');
  const { stdout } = await execFileAsync(
    'powershell',
    ['-NoProfile', '-STA', '-EncodedCommand', encoded],
    { timeout: 120000, windowsHide: false, encoding: 'utf8' },
  );
  const picked = (stdout || '').trim();
  if (!picked) return { ok: true, cancelled: true, path: '' };
  return { ok: true, cancelled: false, path: picked };
}

export async function probeRemoteOnecLite(url, tokenEnv = '', fetchFn = fetch) {
  let cleanUrl;
  let cleanTokenEnv;
  try {
    cleanUrl = validateCleanHttpUrl(url, 'URL');
    if (!cleanUrl) return { ok: false, status: 0, error: 'URL должен начинаться с http:// или https://' };
    cleanTokenEnv = validateEnvVarName(tokenEnv);
  } catch (err) {
    return { ok: false, status: 0, error: String(err?.message ?? err) };
  }
  const adminUrl = cleanUrl.replace(/\/mcp\/?$/i, '').replace(/\/+$/, '') + '/admin.json';
  const headers = {};
  if (cleanTokenEnv && process.env[cleanTokenEnv]) {
    headers.Authorization = `Bearer ${process.env[cleanTokenEnv]}`;
  }
  try {
    const resp = await fetchFn(adminUrl, { headers, signal: AbortSignal.timeout(8000) });
    if (!resp.ok) {
      return { ok: false, status: resp.status, adminUrl, error: `HTTP ${resp.status}` };
    }
    const data = await resp.json();
    const workspaces = Object.keys(data?.workspaces || {});
    return {
      ok: true,
      status: resp.status,
      adminUrl,
      active: data?.active || '',
      workspaces,
    };
  } catch (err) {
    return { ok: false, status: 0, adminUrl, error: String(err?.message ?? err) };
  }
}

export async function downloadRipgrepFromGitHub(destDir, { fetchFn = fetch, execRunner = execFileAsync } = {}) {
  const targetDir = resolve(destDir || join(homedir(), '.onec-ai', 'bin'));
  await mkdir(targetDir, { recursive: true });
  const apiResp = await fetchFn('https://api.github.com/repos/BurntSushi/ripgrep/releases/latest', {
    headers: { 'User-Agent': 'open-1c-ai-kit', Accept: 'application/vnd.github+json' },
    signal: AbortSignal.timeout(15000),
  });
  if (!apiResp.ok) throw new Error(`GitHub API error: HTTP ${apiResp.status}`);
  const rel = await apiResp.json();
  const asset = (rel.assets || []).find((a) => /x86_64-pc-windows-msvc\.zip$/i.test(a.name || ''));
  if (!asset?.browser_download_url) {
    throw new Error('Windows x86_64 ripgrep asset not found in latest release');
  }
  const zipPath = join(targetDir, basename(asset.name));
  const extractDir = join(targetDir, `_rg_extract_${process.pid}`);
  try {
    const zipResp = await fetchFn(asset.browser_download_url, {
      headers: { 'User-Agent': 'open-1c-ai-kit' },
      signal: AbortSignal.timeout(60000),
    });
    if (!zipResp.ok) throw new Error(`Failed to download ripgrep: HTTP ${zipResp.status}`);
    const buf = Buffer.from(await zipResp.arrayBuffer());
    await writeFile(zipPath, buf);

    await mkdir(extractDir, { recursive: true });
    await execRunner('tar', ['-xf', zipPath, '-C', extractDir], { timeout: 60000, windowsHide: true });
    const entries = await readdir(extractDir, { withFileTypes: true });
    let rgExe = '';
    for (const ent of entries) {
      if (ent.isDirectory()) {
        const cand = join(extractDir, ent.name, 'rg.exe');
        if (existsSync(cand)) {
          const finalExe = join(targetDir, 'rg.exe');
          try {
            await rename(cand, finalExe);
          } catch (err) {
            throw new Error(`Не удалось заменить ${finalExe} (возможно файл занят процессом): ${err?.message ?? err}`);
          }
          rgExe = finalExe;
          break;
        }
      }
    }
    if (!rgExe) throw new Error('rg.exe not found inside extracted ripgrep archive');
    return { ok: true, version: rel.tag_name || '', rgPath: rgExe };
  } finally {
    await rm(zipPath, { force: true }).catch(() => {});
    await rm(extractDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 }).catch(() => {});
  }
}

export function exportTeamPreset(liteState, uiState = {}, standsRegistry = null) {
  const workspaces = {};
  for (const [name, ws] of Object.entries(liteState?.workspaces || {})) {
    const cleanName = sanitizeWorkspaceName(name);
    workspaces[cleanName] = {
      repo: ws.repo || '',
      branch: ws.branch || '',
      update_on_start: ws.update_on_start || 'off',
      ext_exclude_patterns: Array.isArray(ws.ext_exclude_patterns) ? ws.ext_exclude_patterns : [],
    };
  }
  const tokenEnv = validateEnvVarName(uiState.oneCLiteTokenEnv || '');
  const cleanLiteUrl = validateCleanHttpUrl(uiState.oneCLiteUrl || '', 'onec_lite.url');
  const cleanStandUrl = validateCleanHttpUrl(uiState.standUrl || '', 'stand.url');
  const standsOut = {};
  for (const [sid, s] of Object.entries(standsRegistry?.stands || {})) {
    const kind = ['file', 'server', 'http'].includes(s.kind)
      ? s.kind
      : (s.file_path ? 'file' : s.server ? 'server' : 'http');
    standsOut[sanitizeWorkspaceName(sid)] = {
      kind,
      url: validateCleanHttpUrl(normalizeBaseStandUrl(s.url || ''), `stands.${sid}.url`),
      file_path: '', // Never leak machine-specific local file paths in shared team preset
      server: String(s.server || '').trim(),
      ref: String(s.ref || '').trim(),
      platform: String(s.platform || '').trim(),
      role: ['dev', 'test'].includes(s.role) ? s.role : 'dev',
      workspace: s.workspace ? sanitizeWorkspaceName(s.workspace) : '',
      user: s.user || '',
      password_env: validateEnvVarName(s.password_env || ''),
      allow_write: false,
    };
  }
  const pr = uiState.projectRules || {};
  const gr = uiState.globalRules || {};
  const byWsOut = {};
  for (const [wsName, r] of Object.entries(uiState.projectRulesByWorkspace || {})) {
    if (!r || typeof r !== 'object') continue;
    byWsOut[sanitizeWorkspaceName(wsName)] = {
      dev_prefix: String(r.devPrefix || '').trim(),
      cfe_only: Boolean(r.cfeOnly),
      config_version: String(r.configVersion || '').trim(),
      bsp_version: String(r.bspVersion || '').trim(),
      repo_url: String(r.repoUrl || '').trim(),
      branch: String(r.branch || 'main').trim() || 'main',
      notes: String(r.notes || '').trim(),
    };
  }
  return {
    version: 2,
    kit: 'open-1c-ai-kit',
    roles: Array.isArray(uiState.roles) ? uiState.roles : ['developer'],
    onec_lite: {
      mode: uiState.oneCLiteMode === 'shared_http' ? 'shared_http' : 'local_stdio',
      url: cleanLiteUrl,
      token_env: tokenEnv,
      workspaces,
    },
    bsl: {
      engine: uiState.bslEngine || 'auto',
      heap_mb: Number(uiState.bslHeapMb || 0),
    },
    stand: {
      url: cleanStandUrl,
      role: uiState.standRole || 'dev',
    },
    stands: {
      default: standsRegistry?.default || '',
      items: standsOut,
    },
    team_rules: {
      standards: String(gr.standards || '').trim(),
      repo_url: String(gr.repoUrl || '').trim(),
      branch: String(gr.branch || 'main').trim() || 'main',
    },
    project_rules_by_workspace: byWsOut,
    project_rules: {
      dev_prefix: String(pr.devPrefix || '').trim(),
      cfe_only: Boolean(pr.cfeOnly),
      config_version: String(pr.configVersion || '').trim(),
      bsp_version: String(pr.bspVersion || '').trim(),
      repo_url: String(pr.repoUrl || '').trim(),
      branch: String(pr.branch || 'main').trim() || 'main',
      notes: String(pr.notes || '').trim(),
    },
    guards: normalizeGuardsConfig(uiState.guards || {}),
  };
}

export async function importTeamPreset(preset, statePath, uiStatePath, standsPath = '') {
  if (!preset || typeof preset !== 'object' || preset.kit !== 'open-1c-ai-kit') {
    throw new Error('Invalid team-preset.json: expected kit="open-1c-ai-kit"');
  }
  const tokenEnv = validateEnvVarName(preset.onec_lite?.token_env || '');
  const cleanLiteUrl = validateCleanHttpUrl(preset.onec_lite?.url || '', 'onec_lite.url');
  const cleanStandUrl = validateCleanHttpUrl(preset.stand?.url || '', 'stand.url');

  const liteState = await readOnecLiteState(statePath);
  if (typeof preset.onec_lite?.fts_dir === 'string' && preset.onec_lite.fts_dir.trim()) {
    liteState.fts_dir = preset.onec_lite.fts_dir.trim();
  }
  for (const [rawName, wsPreset] of Object.entries(preset.onec_lite?.workspaces || {})) {
    const cleanName = sanitizeWorkspaceName(rawName);
    const prev = Object.hasOwn(liteState.workspaces, cleanName) ? liteState.workspaces[cleanName] : {};
    liteState.workspaces[cleanName] = {
      root: prev.root || '',
      ext_roots: prev.ext_roots || [],
      bsp_roots: prev.bsp_roots || [],
      platform_help: prev.platform_help || [],
      repo: wsPreset?.repo || prev.repo || '',
      branch: wsPreset?.branch || prev.branch || '',
      update_on_start: wsPreset?.update_on_start || prev.update_on_start || 'off',
      ext_exclude_patterns: Array.isArray(wsPreset?.ext_exclude_patterns)
        ? wsPreset.ext_exclude_patterns
        : (prev.ext_exclude_patterns || []),
    };
  }
  await writeOnecLiteState(statePath, liteState);

  const prevUi = await readJsonSafe(uiStatePath, {});

  const prPreset = preset.project_rules && typeof preset.project_rules === 'object' ? preset.project_rules : null;
  const trPreset = preset.team_rules && typeof preset.team_rules === 'object' ? preset.team_rules : null;
  const byWsPreset = preset.project_rules_by_workspace && typeof preset.project_rules_by_workspace === 'object'
    ? preset.project_rules_by_workspace
    : null;

  const nextByWs = {};
  if (byWsPreset) {
    for (const [rawWs, r] of Object.entries(byWsPreset)) {
      if (!r || typeof r !== 'object') continue;
      const cleanWs = sanitizeWorkspaceName(rawWs);
      nextByWs[cleanWs] = {
        devPrefix: String(r.dev_prefix || ''),
        cfeOnly: Boolean(r.cfe_only),
        configVersion: String(r.config_version || ''),
        bspVersion: String(r.bsp_version || ''),
        repoUrl: String(r.repo_url || ''),
        branch: String(r.branch || 'main') || 'main',
        notes: String(r.notes || ''),
      };
    }
  }

  const uiNext = await updateUiState(uiStatePath, {
    roles: Array.isArray(preset.roles) ? preset.roles : ['developer'],
    oneCLiteMode: preset.onec_lite?.mode === 'shared_http' ? 'shared_http' : 'local_stdio',
    oneCLiteUrl: cleanLiteUrl,
    oneCLiteTokenEnv: tokenEnv,
    bslEngine: preset.bsl?.engine || prevUi.bslEngine || 'auto',
    bslHeapMb: Number(preset.bsl?.heap_mb || 0),
    standUrl: cleanStandUrl,
    standRole: preset.stand?.role || 'dev',
    ...(trPreset ? {
      globalRules: {
        standards: String(trPreset.standards || ''),
        repoUrl: String(trPreset.repo_url || ''),
        branch: String(trPreset.branch || 'main') || 'main',
      },
    } : {}),
    ...(byWsPreset ? { projectRulesByWorkspace: nextByWs } : {}),
    ...(prPreset ? {
      projectRules: {
        devPrefix: String(prPreset.dev_prefix || ''),
        cfeOnly: Boolean(prPreset.cfe_only),
        configVersion: String(prPreset.config_version || ''),
        bspVersion: String(prPreset.bsp_version || ''),
        repoUrl: String(prPreset.repo_url || ''),
        branch: String(prPreset.branch || 'main') || 'main',
        notes: String(prPreset.notes || ''),
      },
    } : {}),
    ...(preset.guards && typeof preset.guards === 'object' ? {
      guards: {
        ...normalizeGuardsConfig(preset.guards),
        piiFilterEnabled: false,
        crRepoEnabled: false,
      },
    } : {}),
  });
  const importedStandIds = [];
  if (standsPath && preset.stands?.items && typeof preset.stands.items === 'object') {
    for (const [sid, s] of Object.entries(preset.stands.items)) {
      const safeStand = {
        ...s,
        allow_write: false, // Force read-only rollback on imported stands for safety
      };
      if (safeStand.kind === 'file' && !safeStand.file_path) continue;
      await upsertStand(standsPath, sid, safeStand, { setDefault: sid === preset.stands.default });
      importedStandIds.push(sid);
    }
  }
  return { ok: true, liteState, uiState: uiNext, importedStandIds };
}

export class AutoSyncScheduler {
  constructor(initialConfig = {}, onRun = null) {
    this.config = {
      intervalMinutes: Number(initialConfig.intervalMinutes || 0),
      autoPullProjects: Boolean(initialConfig.autoPullProjects),
      autoPullRepos: Boolean(initialConfig.autoPullRepos),
      autoPullProjectRules: Boolean(initialConfig.autoPullProjectRules),
      autoReindexOnecLite: Boolean(initialConfig.autoReindexOnecLite),
    };
    this.onRun = onRun;
    this.timer = null;
    this.running = false;
    this.lastRunAt = null;
    this.nextRunAt = null;
    this.lastResult = null;
  }

  configure(nextConfig = {}) {
    if (nextConfig.intervalMinutes !== undefined) {
      this.config.intervalMinutes = Math.max(0, Number(nextConfig.intervalMinutes) || 0);
    }
    if (nextConfig.autoPullProjects !== undefined) {
      this.config.autoPullProjects = Boolean(nextConfig.autoPullProjects);
    }
    if (nextConfig.autoPullRepos !== undefined) {
      this.config.autoPullRepos = Boolean(nextConfig.autoPullRepos);
    }
    if (nextConfig.autoPullProjectRules !== undefined) {
      this.config.autoPullProjectRules = Boolean(nextConfig.autoPullProjectRules);
    }
    if (nextConfig.autoReindexOnecLite !== undefined) {
      this.config.autoReindexOnecLite = Boolean(nextConfig.autoReindexOnecLite);
    }
    this.start();
    return this.status();
  }

  start() {
    this.stop();
    const mins = this.config.intervalMinutes;
    if (!mins || mins <= 0) {
      this.nextRunAt = null;
      return;
    }
    const ms = mins * 60 * 1000;
    this.nextRunAt = new Date(Date.now() + ms).toISOString();
    this.timer = setInterval(() => {
      this.nextRunAt = new Date(Date.now() + ms).toISOString();
      void this.runNow();
    }, ms);
    if (typeof this.timer.unref === 'function') this.timer.unref();
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async runNow() {
    if (this.running) return { ok: false, skipped: true, reason: 'already_running' };
    this.running = true;
    try {
      const result = this.onRun ? await this.onRun({ ...this.config }) : { ok: true };
      this.lastRunAt = new Date().toISOString();
      this.lastResult = result;
      return result;
    } catch (err) {
      this.lastRunAt = new Date().toISOString();
      this.lastResult = { ok: false, error: String(err?.message ?? err) };
      return this.lastResult;
    } finally {
      this.running = false;
    }
  }

  status() {
    return {
      ...this.config,
      active: Boolean(this.timer),
      running: this.running,
      lastRunAt: this.lastRunAt,
      nextRunAt: this.nextRunAt,
      lastResult: this.lastResult,
    };
  }
}

export function getAugmentedPath(extraDirs = []) {
  const localBin = join(homedir(), '.local', 'bin');
  const kitBin = join(homedir(), '.onec-ai', 'bin');
  const current = (process.env.PATH || '').split(delimiter).filter(Boolean);
  const seen = new Set();
  const out = [];
  for (const dir of [localBin, kitBin, ...extraDirs, ...current]) {
    if (!dir) continue;
    const key = process.platform === 'win32' ? dir.toLowerCase() : dir;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(dir);
    }
  }
  return out.join(delimiter);
}

export function resolveToolExecutable(cmd, extraDirs = []) {
  const raw = String(cmd || '').trim();
  if (!raw) return { found: false, path: '' };
  if (isAbsolute(raw)) {
    return existsSync(raw) ? { found: true, path: raw } : { found: false, path: raw };
  }
  const exts = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  const searchDirs = getAugmentedPath(extraDirs).split(delimiter).filter(Boolean);
  for (const dir of searchDirs) {
    for (const ext of exts) {
      const cand = join(dir, raw.endsWith(ext) ? raw : `${raw}${ext}`);
      try {
        if (existsSync(cand)) return { found: true, path: cand };
      } catch {
        // ignore unreadable dir
      }
    }
  }
  return { found: false, path: '' };
}

function attachBslAnalyzerMeta(hit) {
  if (!hit || !hit.path) return hit;
  const metaPath = join(dirname(resolve(hit.path)), 'bsl-analyzer-meta.json');
  if (!existsSync(metaPath)) return hit;
  try {
    const raw = readFileSync(metaPath, 'utf8').replace(/^\uFEFF/, '');
    const meta = JSON.parse(raw);
    if (meta && typeof meta === 'object') {
      return {
        ...hit,
        version: String(meta.version || ''),
        sha256: String(meta.sha256 || ''),
        source: String(meta.source || ''),
        installedAt: String(meta.installedAt || ''),
        metaPath,
      };
    }
  } catch {
    // ignore malformed meta file
  }
  return hit;
}

export async function inspectBslServer(explicitPath = '', installBaseDir = '', preferredEngine = 'auto') {
  const pref = String(preferredEngine || process.env.ONEC_BSL_ENGINE || 'auto').trim().toLowerCase();
  const baseDirs = [installBaseDir, process.env.ONEC_AI_HOME || '', join(homedir(), '.onec-ai')].filter(Boolean);
  const analyzerAsset = process.platform === 'win32'
    ? 'bsl-analyzer-app-windows-amd64.exe'
    : process.platform === 'darwin'
      ? (process.arch === 'arm64' ? 'bsl-analyzer-app-darwin-arm64' : 'bsl-analyzer-app-darwin-amd64')
      : 'bsl-analyzer-app-linux-amd64';

  const checkAnalyzer = () => {
    const expCandidates = [explicitPath, process.env.ONEC_BSL_ANALYZER_EXE || '', process.env.ONEC_BSL_EXE || ''].filter(
      (p) => Boolean(p) && /bsl-analyzer/i.test(basename(p)),
    );
    for (const cand of expCandidates) {
      if (existsSync(cand)) {
        return attachBslAnalyzerMeta({ installed: true, engine: 'bsl-analyzer', kind: 'native', requiresJava: false, path: cand });
      }
    }
    for (const baseDir of baseDirs) {
      const anDir = join(resolve(baseDir), 'tools', 'bsl-analyzer');
      for (const cand of [
        join(anDir, analyzerAsset),
        join(anDir, 'bsl-analyzer.exe'),
        join(anDir, 'bsl-analyzer'),
      ]) {
        if (existsSync(cand)) {
          return attachBslAnalyzerMeta({ installed: true, engine: 'bsl-analyzer', kind: 'native', requiresJava: false, path: cand });
        }
      }
    }
    for (const cmd of ['bsl-analyzer-app', 'bsl-analyzer']) {
      const fromPath = resolveToolExecutable(cmd);
      if (fromPath.found) {
        return attachBslAnalyzerMeta({ installed: true, engine: 'bsl-analyzer', kind: 'native', requiresJava: false, path: fromPath.path });
      }
    }
    return null;
  };

  if (pref !== 'bsl-ls') {
    const nativeHit = checkAnalyzer();
    if (nativeHit) return nativeHit;
  }

  const candidates = [explicitPath, process.env.ONEC_BSL_EXE || ''].filter(
    (p) => Boolean(p) && !/bsl-analyzer/i.test(basename(p)),
  );
  for (const cand of candidates) {
    if (existsSync(cand)) {
      const isJar = cand.toLowerCase().endsWith('.jar');
      return { installed: true, engine: 'bsl-ls', kind: isJar ? 'jar' : 'exe', requiresJava: isJar, path: cand };
    }
  }
  const exeName = process.platform === 'win32' ? 'bsl-language-server.exe' : 'bsl-language-server';
  for (const baseDir of baseDirs) {
    const toolsDir = join(resolve(baseDir), 'tools', 'bsl-ls');
    for (const cand of [join(toolsDir, exeName), join(toolsDir, 'bsl-language-server', exeName)]) {
      if (existsSync(cand)) {
        return { installed: true, engine: 'bsl-ls', kind: 'exe', requiresJava: false, path: cand };
      }
    }
    try {
      const entries = await readdir(toolsDir);
      const jars = entries.filter((f) => /^bsl-language-server.*\.jar$/i.test(f)).sort().reverse();
      if (jars.length > 0) {
        return { installed: true, engine: 'bsl-ls', kind: 'jar', requiresJava: true, path: join(toolsDir, jars[0]) };
      }
    } catch {
      // ignore missing tools dir
    }
  }
  const fromPath = resolveToolExecutable('bsl-language-server');
  if (fromPath.found) {
    return { installed: true, engine: 'bsl-ls', kind: 'exe', requiresJava: false, path: fromPath.path };
  }
  return { installed: false, engine: 'none', kind: 'none', requiresJava: false, path: '' };
}

function wrapCmdRuntimeIfNeeded(filePath, extraArgs = [], source = 'path') {
  const isWinBatch = process.platform === 'win32' && /\.(cmd|bat)$/i.test(filePath);
  if (isWinBatch) {
    return {
      found: true,
      source,
      command: process.env.ComSpec || 'cmd.exe',
      args: ['/d', '/s', '/c', filePath, ...extraArgs],
      rawPath: filePath,
      wrappedCmd: true,
    };
  }
  return {
    found: true,
    source,
    command: filePath,
    args: [...extraArgs],
    rawPath: filePath,
    wrappedCmd: false,
  };
}

/**
 * Safe runtime resolver for `onec-lite` MCP server.
 * Priority: explicit -> managed `.venv/Scripts/onec-lite.exe` -> `python -m onec_vecgraph.lite.launcher stdio` -> `.cmd` via `cmd.exe /d /s /c` -> PATH.
 */
export function resolveOnecLiteRuntime({ explicitPath = '', installBaseDir = '', reposDir = '', subcommand = 'stdio' } = {}) {
  const modeArgs = subcommand ? [subcommand] : [];
  const expRaw = String(explicitPath || process.env.ONEC_LITE_CMD || process.env.ONEC_LITE_EXE || '').trim();
  if (expRaw) {
    const absExp = isAbsolute(expRaw) ? expRaw : resolve(expRaw);
    if (existsSync(absExp)) {
      let isDir = false;
      try { isDir = statSync(absExp).isDirectory(); } catch { isDir = false; }
      if (isDir) {
        const venvBin = process.platform === 'win32'
          ? join(absExp, '.venv', 'Scripts', 'onec-lite.exe')
          : join(absExp, '.venv', 'bin', 'onec-lite');
        if (existsSync(venvBin)) {
          return wrapCmdRuntimeIfNeeded(venvBin, modeArgs, 'explicit_venv');
        }
        const venvPy = process.platform === 'win32'
          ? join(absExp, '.venv', 'Scripts', 'python.exe')
          : join(absExp, '.venv', 'bin', 'python');
        const srcDir = join(absExp, 'src');
        if (existsSync(venvPy)) {
          return {
            found: true,
            source: 'explicit_venv_python',
            command: venvPy,
            args: ['-m', 'onec_vecgraph.lite.launcher', ...modeArgs],
            rawPath: venvPy,
            wrappedCmd: false,
            ...(existsSync(join(srcDir, 'onec_vecgraph')) ? { env: { PYTHONPATH: srcDir } } : {}),
          };
        }
      } else {
        return wrapCmdRuntimeIfNeeded(absExp, modeArgs, 'explicit');
      }
    }
  }

  const candidateBases = [
    installBaseDir ? resolve(installBaseDir) : '',
    reposDir ? resolve(reposDir) : '',
    process.env.ONEC_AI_HOME ? resolve(process.env.ONEC_AI_HOME) : '',
    join(homedir(), '.onec-ai'),
  ].filter(Boolean);

  const venvBinCandidates = [];
  const venvPyCandidates = [];
  for (const base of candidateBases) {
    const roots = [base, join(base, 'repos', 'onec-vecgraph'), join(base, 'onec-vecgraph')];
    for (const r of roots) {
      if (process.platform === 'win32') {
        venvBinCandidates.push(join(r, '.venv', 'Scripts', 'onec-lite.exe'));
        venvPyCandidates.push({ py: join(r, '.venv', 'Scripts', 'python.exe'), src: join(r, 'src') });
      } else {
        venvBinCandidates.push(join(r, '.venv', 'bin', 'onec-lite'));
        venvPyCandidates.push({ py: join(r, '.venv', 'bin', 'python'), src: join(r, 'src') });
      }
    }
  }
  if (process.platform === 'win32' && process.env.APPDATA) {
    venvBinCandidates.push(
      join(process.env.APPDATA, 'uv', 'tools', 'onec-lite', 'Scripts', 'onec-lite.exe'),
      join(process.env.APPDATA, 'uv', 'tools', 'onec-vecgraph', 'Scripts', 'onec-lite.exe'),
    );
    venvPyCandidates.push(
      { py: join(process.env.APPDATA, 'uv', 'tools', 'onec-lite', 'Scripts', 'python.exe'), src: '' },
      { py: join(process.env.APPDATA, 'uv', 'tools', 'onec-vecgraph', 'Scripts', 'python.exe'), src: '' },
    );
  }

  for (const binPath of venvBinCandidates) {
    if (existsSync(binPath)) {
      return wrapCmdRuntimeIfNeeded(binPath, modeArgs, 'venv_bin');
    }
  }
  for (const item of venvPyCandidates) {
    if (existsSync(item.py)) {
      return {
        found: true,
        source: 'venv_python',
        command: item.py,
        args: ['-m', 'onec_vecgraph.lite.launcher', ...modeArgs],
        rawPath: item.py,
        wrappedCmd: false,
        ...(item.src && existsSync(join(item.src, 'onec_vecgraph')) ? { env: { PYTHONPATH: item.src } } : {}),
      };
    }
  }

  const extraDirs = candidateBases.map((b) => join(b, 'bin'));
  const fromPath = resolveToolExecutable('onec-lite', extraDirs);
  if (fromPath.found) {
    return wrapCmdRuntimeIfNeeded(fromPath.path, modeArgs, 'path');
  }

  return {
    found: false,
    source: 'none',
    command: 'onec-lite',
    args: modeArgs,
    rawPath: '',
    wrappedCmd: false,
  };
}

/**
 * Fast lock-free reading of local Git HEAD/branch/commit without spawning `git`.
 * Supports standard repos, worktrees (`.git` file with `gitdir:`), loose refs, and `packed-refs`.
 */
export function readLocalGitHeadFast(repoDir) {
  const empty = { ok: false, head: '', shortHead: '', branch: '', ref: '', detached: false };
  const cleanDir = String(repoDir || '').trim();
  if (!cleanDir) return empty;
  try {
    const absDir = resolve(cleanDir);
    const dotGit = join(absDir, '.git');
    if (!existsSync(dotGit)) return empty;
    let gitDir = dotGit;
    const st = statSync(dotGit);
    if (st.isFile()) {
      const ptr = readFileSync(dotGit, 'utf8').trim();
      const m = ptr.match(/^gitdir:\s*(.+)$/i);
      if (!m || !m[1]) return empty;
      gitDir = isAbsolute(m[1].trim()) ? m[1].trim() : resolve(absDir, m[1].trim());
    }
    const headFile = join(gitDir, 'HEAD');
    if (!existsSync(headFile)) return empty;
    const headRaw = readFileSync(headFile, 'utf8').trim();
    if (!headRaw) return empty;

    if (!headRaw.startsWith('ref:')) {
      const sha = headRaw.split(/\s+/)[0];
      return {
        ok: /^[0-9a-f]{7,64}$/i.test(sha),
        head: sha,
        shortHead: sha.slice(0, 7),
        branch: 'HEAD',
        ref: '',
        detached: true,
      };
    }

    const refName = headRaw.replace(/^ref:\s*/i, '').trim();
    const branch = refName.replace(/^refs\/heads\//, '');
    let commonDir = gitDir;
    const commonDirFile = join(gitDir, 'commondir');
    if (existsSync(commonDirFile)) {
      const relCommon = readFileSync(commonDirFile, 'utf8').trim();
      if (relCommon) commonDir = resolve(gitDir, relCommon);
    }

    let sha = '';
    for (const base of [gitDir, commonDir]) {
      const looseRef = join(base, ...refName.split('/'));
      if (existsSync(looseRef)) {
        sha = readFileSync(looseRef, 'utf8').trim().split(/\s+/)[0];
        if (sha) break;
      }
    }
    if (!sha) {
      for (const base of [gitDir, commonDir]) {
        const packedPath = join(base, 'packed-refs');
        if (!existsSync(packedPath)) continue;
        const lines = readFileSync(packedPath, 'utf8').split(/\r?\n/);
        for (const line of lines) {
          if (!line || line.startsWith('#') || line.startsWith('^')) continue;
          const parts = line.trim().split(/\s+/);
          if (parts.length >= 2 && parts[1] === refName) {
            sha = parts[0];
            break;
          }
        }
        if (sha) break;
      }
    }

    return {
      ok: true,
      head: sha,
      shortHead: sha ? sha.slice(0, 7) : '',
      branch,
      ref: refName,
      detached: false,
    };
  } catch {
    return empty;
  }
}

function unquoteYamlVal(val) {
  const s = String(val || '').trim();
  if ((s.startsWith("'") && s.endsWith("'")) || (s.startsWith('"') && s.endsWith('"'))) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  return s;
}

export async function inspectConnectedState({ dshProfileDir = '', globalSkillsDir = '', bslExe = '', installBaseDir = '' } = {}) {
  const profileDir = dshProfileDir ? resolve(dshProfileDir) : join(homedir(), '.dsh', 'profiles', 'desktop');
  const skillsDir = globalSkillsDir ? resolve(globalSkillsDir) : join(homedir(), '.agents', 'skills');
  const cordisPatchPath = join(profileDir, 'cordis.patch.yml');

  const parsedServers = {};
  if (existsSync(cordisPatchPath)) {
    try {
      const txt = await readFile(cordisPatchPath, 'utf8');
      const blocks = txt.split(/^\s*-\s+id:\s+mcp-/m).slice(1);
      for (const blk of blocks) {
        const nameMatch = blk.match(/^\s*serverName:\s*(.+)$/m);
        if (!nameMatch) continue;
        const sName = unquoteYamlVal(nameMatch[1]);
        const trMatch = blk.match(/^\s*transport:\s*(.+)$/m);
        const cmdMatch = blk.match(/^\s*command:\s*(.+)$/m);
        const urlMatch = blk.match(/^\s*url:\s*(.+)$/m);
        const wsEnvMatch = blk.match(/^\s*ONEC_LITE_WORKSPACE:\s*(.+)$/m);
        const wsHdrMatch = blk.match(/^\s*X-Workspace:\s*(.+)$/m);
        const tokMatch = blk.match(/process\.env\.([A-Za-z_][A-Za-z0-9_]*)/);
        const standUrlMatch = blk.match(/^\s*ONEC_STAND_URL:\s*(.+)$/m);
        const bslExeMatch = blk.match(/^\s*ONEC_BSL_EXE:\s*(.+)$/m);

        const transport = trMatch ? unquoteYamlVal(trMatch[1]) : 'stdio';
        const command = cmdMatch ? unquoteYamlVal(cmdMatch[1]) : '';
        const url = urlMatch ? unquoteYamlVal(urlMatch[1]) : '';
        const resolved = command ? resolveToolExecutable(command) : { found: false, path: '' };
        parsedServers[sName] = {
          name: sName,
          configured: true,
          transport,
          command,
          resolvedCommand: resolved.path,
          commandExists: transport === 'streamable-http' ? Boolean(url) : resolved.found,
          url,
          workspace: wsHdrMatch ? unquoteYamlVal(wsHdrMatch[1]) : (wsEnvMatch ? unquoteYamlVal(wsEnvMatch[1]) : ''),
          tokenEnv: tokMatch ? tokMatch[1] : '',
          standUrl: standUrlMatch ? unquoteYamlVal(standUrlMatch[1]) : '',
          bslExe: bslExeMatch ? unquoteYamlVal(bslExeMatch[1]) : '',
          status: (transport === 'streamable-http' ? Boolean(url) : resolved.found) ? 'ready' : 'missing_bin',
        };
      }
    } catch {
      // ignore parse issues
    }
  }

  const canonical = ['onec_lite', 'onec_bsl', 'onec_stand'];
  const mcpServers = canonical.map((name) => {
    if (parsedServers[name]) return parsedServers[name];
    const fallbackCmd = name === 'onec_lite' ? 'onec-lite' : name === 'onec_bsl' ? 'onec-bsl-mcp' : 'onec-stand-mcp';
    const resolved = resolveToolExecutable(fallbackCmd);
    return {
      name,
      configured: false,
      transport: 'stdio',
      command: resolved.path || fallbackCmd,
      resolvedCommand: resolved.path,
      commandExists: resolved.found,
      url: '',
      workspace: '',
      tokenEnv: '',
      standUrl: '',
      bslExe: '',
      status: 'not_configured',
    };
  });

  const configuredBslExe = parsedServers.onec_bsl?.bslExe || bslExe || '';
  const bslServer = await inspectBslServer(configuredBslExe, installBaseDir);

  let installedSkillsCount = 0;
  try {
    const entries = await readdir(skillsDir, { withFileTypes: true });
    for (const ent of entries) {
      if (ent.isDirectory() && existsSync(join(skillsDir, ent.name, 'SKILL.md'))) {
        installedSkillsCount += 1;
      }
    }
  } catch {
    installedSkillsCount = 0;
  }

  return {
    cordisPatchPath,
    cordisPatchExists: existsSync(cordisPatchPath),
    mcpServers,
    bslServer,
    installedSkillsCount,
    globalSkillsDir: skillsDir,
  };
}

export function defaultStandsFilePath(installBaseDir = '') {
  const base = installBaseDir ? resolve(installBaseDir) : (process.env.ONEC_AI_HOME ? resolve(process.env.ONEC_AI_HOME) : join(homedir(), '.onec-ai'));
  return join(base, 'stands.json');
}

function normalizeStandRegistryObject(parsed = {}) {
  const stands = {};
  for (const [k, v] of Object.entries(parsed?.stands || {})) {
    if (!v || typeof v !== 'object') continue;
    const entry = { ...v };
    if ('allow_write' in entry) {
      entry.allow_write = entry.allow_write === true;
    }
    if ('allowAgentPartialLoad' in entry) {
      entry.allowAgentPartialLoad = entry.allowAgentPartialLoad === true;
    }
    if ('disableUnsafeActionProtection' in entry) {
      entry.disableUnsafeActionProtection = entry.disableUnsafeActionProtection === true;
    }
    stands[k] = entry;
  }
  const def = typeof parsed?.default === 'string' && stands[parsed.default]
    ? parsed.default
    : (Object.keys(stands)[0] || '');
  return { default: def, stands };
}

function normalizeStandFilePathCmp(rawPath = '') {
  const s = String(rawPath || '').trim();
  if (!s) return '';
  return s.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
}

const IPV4_LITERAL_RX = /^(?:\d{1,3}\.){3}\d{1,3}$/;

function normalizeStandHostCmp(rawServer = '') {
  const s = String(rawServer || '').trim().toLowerCase().replace(/^["']|["']$/g, '');
  if (!s) return { full: '', host: '', port: '', short: '', isIp: false };
  let host = s;
  let port = '';
  const ipv6Port = s.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (ipv6Port) {
    host = ipv6Port[1];
    port = ipv6Port[2] || '';
  } else {
    const portMatch = s.match(/^(.+):(\d+)$/);
    if (portMatch && !portMatch[1].includes(':')) {
      host = portMatch[1];
      port = portMatch[2];
    }
  }
  const isIp = IPV4_LITERAL_RX.test(host) || host.includes(':');
  const short = isIp ? host : (host.split('.')[0] || host);
  return { full: port ? `${host}:${port}` : host, host, port, short, isIp };
}

function sameStandServerEndpoint(a, b) {
  if (!a.host || !b.host) return false;
  // Different explicit ports point to different 1C server clusters!
  const portA = a.port || '1541';
  const portB = b.port || '1541';
  if (portA !== portB) return false;
  if (a.host === b.host) return true;
  // Never collapse IPv4/IPv6 literals by first dotted segment!
  if (a.isIp || b.isIp) return false;
  return a.short === b.short;
}

/**
 * Find an existing stand matching `candidate` by normalized file_path,
 * server (FQDN or short hostname) + ref, or normalized base URL.
 * Returns the matched stand ID string, or '' if no match is found.
 */
export function findMatchingStand(standsInput = {}, candidate = {}) {
  if (!candidate || typeof candidate !== 'object') return '';
  const candFile = normalizeStandFilePathCmp(candidate.file_path || candidate.filePath || '');
  const candSrv = normalizeStandHostCmp(candidate.server || '');
  const candRef = String(candidate.ref || '').trim().toLowerCase();
  const candUrl = normalizeBaseStandUrl(candidate.url || '').toLowerCase();
  const rawKind = String(candidate.kind || '').trim().toLowerCase();
  const candKind = rawKind || (candFile ? 'file' : (candSrv.full ? 'server' : 'http'));

  const entries = Array.isArray(standsInput)
    ? standsInput.map((s) => [String(s?.id || ''), s]).filter(([id, s]) => id && s)
    : Object.entries(standsInput || {});

  for (const [sid, st] of entries) {
    if (!st || typeof st !== 'object') continue;
    const stFile = normalizeStandFilePathCmp(st.file_path || st.filePath || '');
    const stSrv = normalizeStandHostCmp(st.server || '');
    const stRef = String(st.ref || '').trim().toLowerCase();
    const stUrl = normalizeBaseStandUrl(st.url || '').toLowerCase();
    const stKind = String(st.kind || '').trim().toLowerCase()
      || (stFile ? 'file' : (stSrv.full ? 'server' : 'http'));

    if (candKind === 'file' && stKind === 'file' && candFile && stFile && candFile === stFile) {
      return sid;
    }
    if (candKind === 'server' && stKind === 'server' && candRef && stRef && candRef === stRef) {
      if (sameStandServerEndpoint(candSrv, stSrv)) {
        return sid;
      }
    }
    if (candKind === 'http' && stKind === 'http' && candUrl && stUrl && candUrl === stUrl) {
      return sid;
    }
  }
  return '';
}

export async function readStandsRegistry(standsPath = defaultStandsFilePath(), opts = {}) {
  const parsed = await readJsonSafe(standsPath, { default: '', stands: {} }, opts);
  return normalizeStandRegistryObject(parsed);
}

export async function upsertStand(standsPath, standId, standConfig, { setDefault = false, previousId = '', dedup = true } = {}) {
  const prevKey = String(previousId || '').trim();
  const rawKind = String(standConfig?.kind || '').trim().toLowerCase();
  const filePath = String(standConfig?.file_path || standConfig?.filePath || '').trim();
  const server = String(standConfig?.server || '').trim();
  const ref = String(standConfig?.ref || '').trim();
  const platform = String(standConfig?.platform || '').trim();
  const kind = rawKind
    ? rawKind
    : (filePath ? 'file' : server ? 'server' : 'http');
  if (!['file', 'server', 'http'].includes(kind)) {
    throw new Error('Тип стенда должен быть file, server или http');
  }
  if (filePath.includes('\0') || server.includes('\0') || ref.includes('\0')) {
    throw new Error('Недопустимые символы в параметрах подключения стенда');
  }
  const url = validateCleanHttpUrl(normalizeBaseStandUrl(standConfig?.url || ''), 'URL стенда');
  if (kind === 'file' && !filePath) {
    throw new Error('Укажите каталог файловой базы 1С (1Cv8.1CD)');
  }
  if (kind === 'server' && (!server || !ref)) {
    throw new Error('Укажите сервер 1С (Srvr) и имя базы (Ref)');
  }
  if (kind === 'http' && !url) {
    throw new Error('URL стенда обязателен');
  }
  const role = String(standConfig?.role || 'dev').trim().toLowerCase();
  if (!['dev', 'test'].includes(role)) {
    throw new Error('Роль стенда должна быть dev или test (прод запрещён)');
  }
  const passwordEnv = validateEnvVarName(standConfig?.password_env || standConfig?.passwordEnv || '');
  const workspace = standConfig?.workspace ? sanitizeWorkspaceName(standConfig.workspace) : '';
  const fallbackSlug = ref || (filePath ? basename(filePath.replace(/[\\/]+$/, '')) : '') || 'stand';
  const cleanId = sanitizeWorkspaceName(String(standId || '').trim() || fallbackSlug);

  let targetId = cleanId;
  let deduplicated = false;
  const finalReg = await serializedJsonUpdate(standsPath, (raw) => {
    const reg = normalizeStandRegistryObject(raw);
    let wasDefault = false;
    let prevEntry = null;

    if (prevKey && prevKey !== cleanId && Object.hasOwn(reg.stands, prevKey)) {
      wasDefault = reg.default === prevKey;
      prevEntry = reg.stands[prevKey];
      delete reg.stands[prevKey];
    } else if (dedup !== false && !String(standId || '').trim()) {
      const matchedId = findMatchingStand(reg.stands, { kind, file_path: filePath, server, ref, url });
      if (matchedId) {
        targetId = matchedId;
        deduplicated = true;
        prevEntry = reg.stands[matchedId];
        wasDefault = reg.default === matchedId;
      } else if (Object.hasOwn(reg.stands, cleanId)) {
        // Different physical stand happened to derive the same slug (e.g. same Ref on another server/port): generate unique ID!
        let suffix = 2;
        while (Object.hasOwn(reg.stands, `${cleanId}_${suffix}`)) suffix += 1;
        targetId = `${cleanId}_${suffix}`;
      }
    } else if (Object.hasOwn(reg.stands, cleanId)) {
      prevEntry = reg.stands[cleanId];
      wasDefault = reg.default === cleanId;
    } else if (dedup !== false) {
      const matchedId = findMatchingStand(reg.stands, { kind, file_path: filePath, server, ref, url });
      if (matchedId) {
        targetId = matchedId;
        deduplicated = true;
        prevEntry = reg.stands[matchedId];
        wasDefault = reg.default === matchedId;
      }
    }

    const rawAllowWrite = standConfig?.allow_write !== undefined ? standConfig.allow_write : standConfig?.allowWrite;
    const strictAllowWrite = rawAllowWrite === true;

    reg.stands[targetId] = {
      kind,
      url,
      file_path: filePath,
      server,
      ref,
      platform,
      role,
      workspace,
      auth_mode: (standConfig?.auth_mode === 'windows' || standConfig?.authMode === 'windows' || standConfig?.authMode === 'os') ? 'windows' : 'user',
      user: String(standConfig?.user || '').trim(),
      password_env: passwordEnv,
      allow_write: strictAllowWrite,
      allowAgentPartialLoad: (
        standConfig?.allowAgentPartialLoad !== undefined
          ? standConfig.allowAgentPartialLoad === true
          : prevEntry?.allowAgentPartialLoad === true
      ),
      disableUnsafeActionProtection: (
        standConfig?.disableUnsafeActionProtection !== undefined
          ? standConfig.disableUnsafeActionProtection === true
          : prevEntry?.disableUnsafeActionProtection === true
      ),
    };
    if (setDefault || wasDefault || !reg.default) reg.default = targetId;
    return reg;
  }, { indent: 2, fallback: { default: '', stands: {} } });

  return { stand: targetId, deduplicated, registry: normalizeStandRegistryObject(finalReg) };
}

export async function removeStand(standsPath, standId) {
  let removed = false;
  const finalReg = await serializedJsonUpdate(standsPath, (raw) => {
    const reg = normalizeStandRegistryObject(raw);
    if (!(standId in reg.stands)) return undefined;
    removed = true;
    delete reg.stands[standId];
    if (reg.default === standId) reg.default = Object.keys(reg.stands)[0] || '';
    return reg;
  }, { indent: 2, fallback: { default: '', stands: {} } });
  return { removed, registry: normalizeStandRegistryObject(finalReg) };
}

export async function setDefaultStand(standsPath, standId) {
  const finalReg = await serializedJsonUpdate(standsPath, (raw) => {
    const reg = normalizeStandRegistryObject(raw);
    if (!(standId in reg.stands)) throw new Error(`Stand not found: ${standId}`);
    reg.default = standId;
    return reg;
  }, { indent: 2, fallback: { default: '', stands: {} } });
  return normalizeStandRegistryObject(finalReg);
}

export async function detectOnecLiteInstallations({ reposDir = '', installBaseDir = '', fetchFn = fetch, statePath = defaultOnecLiteStatePath() } = {}) {
  const binaries = [];
  const seenBins = new Set();
  const extraBinDirs = [];
  if (installBaseDir) extraBinDirs.push(join(resolve(installBaseDir), 'bin'));
  for (const cmd of ['onec-lite']) {
    const res = resolveToolExecutable(cmd, extraBinDirs);
    if (res.found && !seenBins.has(res.path.toLowerCase())) {
      seenBins.add(res.path.toLowerCase());
      binaries.push({ command: cmd, path: res.path });
    }
  }

  const repos = [];
  const seenRepos = new Set();
  const addRepoCandidate = (dirPath, source) => {
    if (!dirPath) return;
    const norm = resolve(dirPath);
    const key = norm.toLowerCase();
    if (!seenRepos.has(key) && existsSync(join(norm, 'pyproject.toml'))) {
      seenRepos.add(key);
      repos.push({ path: norm, source });
    }
  };

  if (reposDir) addRepoCandidate(join(resolve(reposDir), 'onec-vecgraph'), 'reposDir');
  if (installBaseDir) addRepoCandidate(join(resolve(installBaseDir), 'repos', 'onec-vecgraph'), 'installBaseDir');
  addRepoCandidate(join(homedir(), '.onec-ai', 'repos', 'onec-vecgraph'), 'default');

  // Inspect uv tool site-packages direct_url.json for editable install source
  const uvSitePkgs = process.platform === 'win32' && process.env.APPDATA
    ? [
        join(process.env.APPDATA, 'uv', 'tools', 'onec-lite', 'Lib', 'site-packages'),
        join(process.env.APPDATA, 'uv', 'tools', 'onec-vecgraph', 'Lib', 'site-packages'),
      ]
    : [];
  for (const sp of uvSitePkgs) {
    try {
      const dirs = await readdir(sp, { withFileTypes: true });
      for (const d of dirs) {
        if (!d.isDirectory() || !d.name.endsWith('.dist-info')) continue;
        if (!/onec[_-](lite|vecgraph)/i.test(d.name)) continue;
        const duFile = join(sp, d.name, 'direct_url.json');
        if (!existsSync(duFile)) continue;
        const du = JSON.parse(await readFile(duFile, 'utf8'));
        if (typeof du?.url === 'string' && du.url.startsWith('file://')) {
          addRepoCandidate(fileURLToPath(du.url), 'uv_editable');
        }
      }
    } catch {
      // ignore unreadable uv dir
    }
  }

  const httpServers = [];
  for (const url of ['http://127.0.0.1:8010/admin.json', 'http://127.0.0.1:8765/admin.json']) {
    try {
      const resp = await fetchFn(url, { signal: AbortSignal.timeout(800) });
      if (resp.ok) {
        const data = await resp.json();
        httpServers.push({
          url: url.replace(/\/admin\.json$/, '/mcp'),
          adminUrl: url,
          active: data?.active || '',
          workspaces: Object.keys(data?.workspaces || {}),
        });
      }
    } catch {
      // port not listening
    }
  }

  const stateExists = existsSync(resolve(statePath));
  return { binaries, repos, httpServers, statePath: resolve(statePath), stateExists };
}

export async function syncV8ProjectJson({
  projectRoot,
  standsRegistry = { default: '', stands: {} },
  liteState = { workspaces: {} },
  platforms = [],
  projectRules = {},
  removedStandIds = [],
} = {}) {
  const cleanRoot = String(projectRoot || '').trim();
  if (!cleanRoot || !existsSync(resolve(cleanRoot))) {
    return { skipped: true, reason: 'projectRoot missing' };
  }
  const absRoot = resolve(cleanRoot);
  const target = join(absRoot, '.v8-project.json');
  let existing = {};
  try {
    const raw = await readFile(target, 'utf8');
    const parsed = JSON.parse(raw.replace(/^\uFEFF/, ''));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) existing = parsed;
  } catch {
    existing = {};
  }

  const existingDbs = Array.isArray(existing.databases) ? existing.databases : [];
  const existingById = new Map();
  for (const d of existingDbs) {
    if (d && typeof d === 'object' && d.id) existingById.set(String(d.id), d);
  }
  const prevManaged = new Set(Array.isArray(existing._kitManagedStands) ? existing._kitManagedStands.map(String) : []);
  const explicitRemoved = new Set((removedStandIds || []).map(String).filter(Boolean));

  const syncedIds = new Set();
  const mergedDbs = [];
  for (const [sid, st] of Object.entries(standsRegistry?.stands || {})) {
    const kind = st.kind || (st.file_path ? 'file' : st.server ? 'server' : 'http');
    if (kind !== 'file' && kind !== 'server') continue;
    syncedIds.add(sid);
    const prev = existingById.get(sid) || {};
    const matchedPlatform = platforms.find((p) => p.version === st.platform) || null;
    const v8path = matchedPlatform?.path || prev.v8path || '';
    const entry = {
      ...prev,
      id: sid,
      name: prev.name || sid,
      type: kind,
      ...(kind === 'file' ? { path: st.file_path } : { server: st.server, ref: st.ref }),
      ...(v8path ? { v8path } : {}),
      user: st.user || prev.user || '',
      password: prev.password ?? '',
    };
    if (kind === 'file') {
      delete entry.server;
      delete entry.ref;
    } else {
      delete entry.path;
    }
    if (st.workspace && liteState?.workspaces?.[st.workspace]) {
      const ws = liteState.workspaces[st.workspace];
      if (ws.root) entry.configSrc = ws.root;
      if (Array.isArray(ws.ext_roots) && ws.ext_roots.length) {
        const prevExts = new Map((Array.isArray(prev.extensions) ? prev.extensions : []).map((e) => [e?.name, e]));
        entry.extensions = ws.ext_roots.map((extPath) => {
          const name = basename(extPath);
          const pe = prevExts.get(name);
          return {
            name,
            src: extPath,
            ...(pe?.repository ? { repository: pe.repository } : {}),
          };
        });
      }
    }
    mergedDbs.push(entry);
  }

  for (const d of existingDbs) {
    if (!d || typeof d !== 'object' || !d.id) continue;
    const idStr = String(d.id);
    if (syncedIds.has(idStr)) continue;
    // Drop previously kit-managed stands and explicitly removed stands, keep manual entries
    if (prevManaged.has(idStr) || explicitRemoved.has(idStr)) continue;
    mergedDbs.push(d);
  }

  const prefixes = String(projectRules?.devPrefix || '')
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const next = {
    ...existing,
    v8path: existing.v8path || platforms[0]?.path || '',
    ...(prefixes.length ? { devPrefix: prefixes } : {}),
    databases: mergedDbs,
    _kitManagedStands: [...syncedIds],
    default: syncedIds.has(standsRegistry?.default)
      ? standsRegistry.default
      : (mergedDbs.some((d) => String(d.id) === String(existing.default)) ? existing.default : (mergedDbs[0]?.id || '')),
  };
  await atomicWriteJson(target, next, 2);

  let gitignoreUpdated = false;
  if (existsSync(join(absRoot, '.git'))) {
    const giPath = join(absRoot, '.gitignore');
    let gi = '';
    try {
      gi = await readFile(giPath, 'utf8');
    } catch {
      gi = '';
    }
    if (!gi.split(/\r?\n/).some((l) => l.trim() === '.v8-project.json')) {
      const prefix = gi && !gi.endsWith('\n') ? '\n' : '';
      await writeFile(giPath, `${gi}${prefix}.v8-project.json\n`, 'utf8');
      gitignoreUpdated = true;
    }
  }
  return { skipped: false, path: target, databasesCount: mergedDbs.length, gitignoreUpdated };
}

async function copyMarkdownRulesRecursive(srcDir, destDir, depth = 0, outRelList = []) {
  if (depth > 2 || !existsSync(srcDir)) return 0;
  await mkdir(destDir, { recursive: true });
  let count = 0;
  const entries = await readdir(srcDir, { withFileTypes: true });
  for (const ent of entries) {
    if (ent.name === '.git' || ent.name === 'node_modules') continue;
    const srcPath = join(srcDir, ent.name);
    const dstPath = join(destDir, ent.name);
    if (ent.isDirectory()) {
      count += await copyMarkdownRulesRecursive(srcPath, dstPath, depth + 1, outRelList);
    } else if (ent.isFile() && ent.name.toLowerCase().endsWith('.md')) {
      await copyFile(srcPath, dstPath);
      outRelList.push(dstPath);
      count += 1;
    }
  }
  return count;
}

async function pullRulesGitRepo({ repoUrl, branch, cacheRoot, execRunner }) {
  if (/^https?:\/\//i.test(repoUrl)) {
    validateCleanHttpUrl(repoUrl, 'Git URL правил');
  } else if (/[;&|`$<>]/.test(repoUrl)) {
    throw new Error('Недопустимые символы в пути/URL репозитория правил');
  }
  const key = createHash('sha1').update(`${repoUrl}#${branch}`, 'utf8').digest('hex').slice(0, 12);
  const cacheDir = resolve(join(cacheRoot, `rules-${key}`));
  await mkdir(dirname(cacheDir), { recursive: true });
  const gitEnv = { GIT_TERMINAL_PROMPT: '0', GCM_INTERACTIVE: 'Never' };
  if (existsSync(join(cacheDir, '.git'))) {
    await execRunner('git', ['-C', cacheDir, 'pull', '--ff-only'], { timeoutMs: 60000, env: gitEnv });
  } else {
    await execRunner('git', ['clone', '--depth', '1', '--branch', branch, repoUrl, cacheDir], { timeoutMs: 60000, env: gitEnv });
  }
  return cacheDir;
}

export async function syncGlobalTeamRules({
  installBaseDir = '',
  globalRules = {},
  rulesRepoCacheDir = '',
  agentsMdPath = '',
  execRunner = execFileAsync,
} = {}) {
  const base = installBaseDir ? resolve(installBaseDir) : (process.env.ONEC_AI_HOME ? resolve(process.env.ONEC_AI_HOME) : join(homedir(), '.onec-ai'));
  const teamRulesDir = join(base, 'team-rules');
  const extDir = join(teamRulesDir, 'external');
  await mkdir(teamRulesDir, { recursive: true });
  await rm(extDir, { recursive: true, force: true });

  const standards = String(globalRules.standards || '').trim();
  const localDir = String(globalRules.localDir || '').trim();
  const repoUrl = String(globalRules.repoUrl || '').trim();
  const branch = String(globalRules.branch || 'main').trim() || 'main';

  const stdLines = [
    '# Общие правила разработки команды (team-standards)',
    '',
    standards || 'Общие текстовые стандарты команды не заданы.',
    ...(localDir ? ['', `- **Локальный источник:** \`${localDir}\``] : []),
    ...(repoUrl ? [`- **Git-источник:** ${repoUrl} (ветка \`${branch}\`)`] : []),
    '',
  ];
  const standardsPath = join(teamRulesDir, 'team-standards.md');
  await writeFile(standardsPath, stdLines.join('\n'), 'utf8');

  let externalFilesCopied = 0;
  let pulledRepo = false;
  const copiedPaths = [];
  if (localDir && existsSync(resolve(localDir))) {
    externalFilesCopied += await copyMarkdownRulesRecursive(resolve(localDir), extDir, 0, copiedPaths);
  }
  if (repoUrl) {
    const cacheRoot = resolve(rulesRepoCacheDir || join(base, 'repos', 'rules-cache'));
    const cacheDir = await pullRulesGitRepo({ repoUrl, branch, cacheRoot, execRunner });
    pulledRepo = true;
    externalFilesCopied += await copyMarkdownRulesRecursive(cacheDir, extDir, 0, copiedPaths);
  }

  const readmePath = join(teamRulesDir, 'README.md');
  const readmeLines = [
    '# Общие правила разработки 1С команды',
    '',
    '- `team-standards.md` — общие стандарты и запреты команды',
    ...copiedPaths.map((p) => `- \`external/${basename(p)}\``),
    '',
  ];
  await writeFile(readmePath, readmeLines.join('\n'), 'utf8');

  const targetAgentsMd = agentsMdPath ? resolve(agentsMdPath) : join(homedir(), '.agents', 'AGENTS.md');
  await mkdir(dirname(targetAgentsMd), { recursive: true });
  let prevAgents = '';
  try {
    prevAgents = await readFile(targetAgentsMd, 'utf8');
  } catch {
    prevAgents = '';
  }
  const beginMark = '<!-- OPEN-1C-AI-KIT-TEAM-RULES-BEGIN -->';
  const endMark = '<!-- OPEN-1C-AI-KIT-TEAM-RULES-END -->';
  const blockBody = [
    beginMark,
    '## Общие правила разработки 1С команды',
    `Читай общий индекс стандартов: \`${readmePath}\` (и \`${standardsPath}\`).`,
    endMark,
  ].join('\n');
  const rxBlock = new RegExp(`${beginMark}[\\s\\S]*?${endMark}`, 'm');
  const nextAgents = rxBlock.test(prevAgents)
    ? prevAgents.replace(rxBlock, blockBody)
    : `${prevAgents.trimEnd() ? `${prevAgents.trimEnd()}\n\n` : ''}${blockBody}\n`;
  await writeFile(targetAgentsMd, nextAgents, 'utf8');

  return { ok: true, teamRulesDir, readmePath, standardsPath, agentsMdPath: targetAgentsMd, externalFilesCopied, pulledRepo };
}

export async function syncProjectRules({
  projectRoot,
  projectRules = {},
  workspaceFormat = 'unknown',
  teamRulesReadmePath = '',
  rulesRepoCacheDir = '',
  execRunner = execFileAsync,
} = {}) {
  const cleanRoot = String(projectRoot || '').trim();
  if (!cleanRoot || !existsSync(resolve(cleanRoot))) {
    return { ok: false, skipped: true, reason: 'projectRoot missing' };
  }
  const absRoot = resolve(cleanRoot);
  const projRulesDir = join(absRoot, 'rules', 'project');
  const extDir = join(projRulesDir, 'external');
  await mkdir(projRulesDir, { recursive: true });
  await rm(extDir, { recursive: true, force: true });

  const devPrefix = String(projectRules.devPrefix || '').trim();
  const cfeOnly = Boolean(projectRules.cfeOnly);
  const configVersion = String(projectRules.configVersion || '').trim();
  const bspVersion = String(projectRules.bspVersion || '').trim();
  const sourceDir = String(projectRules.sourceDir || '').trim();
  const repoUrl = String(projectRules.repoUrl || '').trim();
  const branch = String(projectRules.branch || 'main').trim() || 'main';
  const notes = String(projectRules.notes || '').trim();
  const formatLabel = workspaceFormat === 'xml'
    ? 'Конфигуратор (XML)'
    : workspaceFormat === 'edt'
      ? '1C:EDT (.mdo)'
      : 'не определён';

  const lines = [
    '# Проектные правила команды (team-conventions)',
    '',
    `- **Формат исходников:** ${formatLabel}`,
    `- **Префиксы доработок (devPrefix):** ${devPrefix || 'не заданы'}`,
    `- **Политика изменений:** ${cfeOnly ? 'только расширения CFE (типовую конфигурацию не изменять)' : 'допускаются правки основной конфигурации и CFE'}`,
    `- **Конфигурация:** ${configVersion || 'не указана'}`,
    `- **Версия БСП:** ${bspVersion || 'не указана'}`,
    ...(sourceDir ? [`- **Локальный источник правил:** \`${sourceDir}\``] : []),
    ...(repoUrl ? [`- **Git-источник правил:** ${repoUrl} (ветка \`${branch}\`)`] : []),
    '',
  ];
  if (notes) {
    lines.push('## Заметки и запреты проекта', '', notes, '');
  }
  const conventionsPath = join(projRulesDir, 'team-conventions.md');
  await writeFile(conventionsPath, lines.join('\n'), 'utf8');

  let externalFilesCopied = 0;
  let pulledRepo = false;
  const copiedPaths = [];

  if (sourceDir && existsSync(resolve(sourceDir))) {
    externalFilesCopied += await copyMarkdownRulesRecursive(resolve(sourceDir), extDir, 0, copiedPaths);
  }

  if (repoUrl) {
    const cacheRoot = resolve(rulesRepoCacheDir || join(homedir(), '.onec-ai', 'repos', 'rules-cache'));
    const cacheDir = await pullRulesGitRepo({ repoUrl, branch, cacheRoot, execRunner });
    pulledRepo = true;
    externalFilesCopied += await copyMarkdownRulesRecursive(cacheDir, extDir, 0, copiedPaths);
  }

  const readmePath = join(projRulesDir, 'README.md');
  const readmeLines = [
    '# Проектные правила (rules/project)',
    '',
    ...(teamRulesReadmePath ? [`- Общие правила команды: \`${teamRulesReadmePath}\``] : []),
    '- `team-conventions.md` — префиксы, формат исходников, политика CFE и ограничения проекта',
    ...copiedPaths.map((p) => `- \`external/${basename(p)}\``),
    '',
  ];
  await writeFile(readmePath, readmeLines.join('\n'), 'utf8');

  return { ok: true, conventionsPath, readmePath, externalFilesCopied, pulledRepo };
}

function decodeTextAuto(buf) {
  if (!buf || buf.length === 0) return '';
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    return buf.slice(2).toString('utf16le');
  }
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    return buf.slice(3).toString('utf8');
  }
  return buf.toString('utf8');
}

function isProdLikeNameOrTarget(text) {
  const s = String(text || '').toLowerCase();
  if (!s) return false;
  if (/dev|test|copy|qa|stage|sandbox/.test(s)) return false;
  return /(?:^|[^a-zа-я0-9])(prod|prd|прод)(?:$|[^a-zа-я0-9])|[-_]1p\b/i.test(s);
}

export async function scanIbasesV8i({ appDataDir = '' } = {}) {
  const baseAppData = appDataDir
    ? resolve(appDataDir)
    : (process.env.APPDATA || join(homedir(), 'AppData', 'Roaming'));
  const v8iFiles = [join(baseAppData, '1C', '1CEStart', 'ibases.v8i')];
  const cfgPath = join(baseAppData, '1C', '1CEStart', '1cestart.cfg');
  if (existsSync(cfgPath)) {
    try {
      const cfgRaw = decodeTextAuto(await readFile(cfgPath));
      for (const line of cfgRaw.split(/\r?\n/)) {
        const m = line.match(/^\s*CommonInfoBases\s*=\s*(.+)$/i);
        if (m && m[1].trim() && existsSync(m[1].trim())) {
          v8iFiles.push(m[1].trim());
        }
      }
    } catch {
      // ignore
    }
  }

  const items = [];
  const seen = new Set();
  for (const file of v8iFiles) {
    if (!existsSync(file)) continue;
    const raw = decodeTextAuto(await readFile(file));
    let curTitle = '';
    let curConnect = '';
    const flush = () => {
      if (!curTitle || !curConnect) return;
      const fileM = curConnect.match(/File\s*=\s*"([^"]+)"/i);
      const srvM = curConnect.match(/Srvr\s*=\s*"([^"]+)"/i);
      const refM = curConnect.match(/Ref\s*=\s*"([^"]+)"/i);
      let kind = '';
      let filePath = '';
      let server = '';
      let ref = '';
      if (fileM) {
        kind = 'file';
        filePath = fileM[1];
      } else if (srvM && refM) {
        kind = 'server';
        server = srvM[1];
        ref = refM[1];
      } else {
        return;
      }
      const id = sanitizeWorkspaceName(curTitle.replace(/\s+/g, '_').toLowerCase());
      if (seen.has(id)) return;
      seen.add(id);
      const isProd = isProdLikeNameOrTarget(`${curTitle} ${server} ${ref} ${filePath}`);
      items.push({ id, title: curTitle, kind, file_path: filePath, server, ref, isProd, source: file });
    };
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      const sec = trimmed.match(/^\[(.+)\]$/);
      if (sec) {
        flush();
        curTitle = sec[1].trim();
        curConnect = '';
      } else if (/^Connect\s*=/i.test(trimmed)) {
        curConnect = trimmed.replace(/^Connect\s*=\s*/i, '');
      }
    }
    flush();
  }
  return { ok: true, items, sources: v8iFiles.filter((f) => existsSync(f)) };
}

export async function buildAgentPreview({
  projectRoot = '',
  workspaceName = '',
  installBaseDir = '',
  agentsMdPath = '',
} = {}) {
  const base = installBaseDir ? resolve(installBaseDir) : (process.env.ONEC_AI_HOME ? resolve(process.env.ONEC_AI_HOME) : join(homedir(), '.onec-ai'));
  const globalAgents = agentsMdPath ? resolve(agentsMdPath) : join(homedir(), '.agents', 'AGENTS.md');
  const teamReadme = join(base, 'team-rules', 'README.md');
  const files = [];
  let totalBytes = 0;

  const inspectFile = async (label, filePath) => {
    if (!filePath || !existsSync(filePath)) {
      files.push({ label, path: filePath, exists: false, bytes: 0 });
      return;
    }
    try {
      const st = await stat(filePath);
      totalBytes += st.size;
      files.push({ label, path: filePath, exists: true, bytes: st.size });
    } catch {
      files.push({ label, path: filePath, exists: false, bytes: 0 });
    }
  };

  await inspectFile('Глобальные инструкции (~/.agents/AGENTS.md)', globalAgents);
  await inspectFile('Общие правила команды (README)', teamReadme);
  if (projectRoot) {
    const absRoot = resolve(projectRoot);
    await inspectFile('Инструкции проекта (AGENTS.md)', join(absRoot, 'AGENTS.md'));
    await inspectFile('Оглавление правил проекта (rules/project/README.md)', join(absRoot, 'rules', 'project', 'README.md'));
    await inspectFile('Конвенции проекта (team-conventions.md)', join(absRoot, 'rules', 'project', 'team-conventions.md'));
    await inspectFile('Базы и префиксы (.v8-project.json)', join(absRoot, '.v8-project.json'));
  }
  const budgetBytes = 65536;
  const pct = Math.min(100, Math.round((totalBytes / budgetBytes) * 100));
  return { ok: true, workspaceName, projectRoot, files, totalBytes, budgetBytes, pct };
}
