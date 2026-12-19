// Clean-room MIT Configuration Repository (CR Server) operations manager.
import { execFile, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { closeSync, existsSync, mkdirSync, openSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  clearActiveJobPointer,
  evaluateJobProgress,
  findActiveJobForWorkspace,
  getBaseAJobKey,
  getJobFilePath,
  getWrapperStderrLogPath,
  inspectDumpProgress,
  killTrackedProcess,
  readJobRecord,
  readWrapperStderrTail,
  setActiveJobPointer,
  writeJobRecordAtomic,
} from './cr-job-tracker.js';

export function redactSecretsInText(input = '', maxLen = 4000) {
  let text = String(input ?? '');
  if (!text) return '';
  text = text
    .replace(/((?:\/ConfigurationRepositoryP|\/P)\s+)(?:"(?:""|[^"])*"|\S+)/gi, '$1"***"')
    .replace(/((?:\/ConfigurationRepositoryP|\/P))([^\s"']+)/gi, '$1***')
    .replace(/(--password(?:=|\s+))(?:"[^"]*"|'[^']*'|\S+)/gi, '$1***')
    .replace(/(\b(?:password|pwd)\s*[:=]\s*)(?:"(?:""|[^"])*"|'[^']*'|[^\s;,\r\n]+)/gi, '$1"***"')
    .replace(/(ONEC_(?:CR_REPO|IB)_PASSWORD\s*=\s*)(\S+)/gi, '$1***')
    .replace(/\bBearer\s+[A-Za-z0-9._-]{16,}/g, 'Bearer ***')
    .replace(/\b(?:ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,})\b/g, '***');
  if (Number.isFinite(maxLen) && maxLen > 0 && text.length > maxLen) {
    return text.slice(0, maxLen);
  }
  return text;
}

export function execFileTracked(file, args = [], opts = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const { onSpawnPid, signal, timeout, ...execOpts } = opts || {};
    const timeoutMs = Number(timeout) > 0 ? Number(timeout) : 0;
    if (signal?.aborted) {
      const e = new Error('Операция остановлена пользователем.');
      e.code = 'ABORT_ERR';
      rejectPromise(e);
      return;
    }
    let settled = false;
    let onAbort = null;
    let timer = null;
    const child = execFile(file, args, execOpts, (err, stdout, stderr) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal && onAbort) {
        try { signal.removeEventListener('abort', onAbort); } catch { /* ignore */ }
      }
      if (err) {
        err.stdout = stdout;
        err.stderr = stderr;
        if (child?.pid && !err.pid) err.pid = child.pid;
        rejectPromise(err);
      } else {
        resolvePromise({ stdout, stderr });
      }
    });
    if (child?.pid && typeof onSpawnPid === 'function') {
      try { onSpawnPid(child.pid); } catch { /* ignore */ }
    }
    // Custom tree-kill timeout instead of execFile timeout (which only terminates powershell.exe and leaves 1cv8 alive).
    if (timeoutMs > 0) {
      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        if (signal && onAbort) {
          try { signal.removeEventListener('abort', onAbort); } catch { /* ignore */ }
        }
        if (child?.pid) {
          killTrackedProcess(child.pid, /1cv8|ibcmd|powershell|pwsh/i);
        } else {
          try { child?.kill?.('SIGTERM'); } catch { /* ignore */ }
        }
        const e = new Error(`Превышен таймаут ${Math.round(timeoutMs / 1000)} с: операция 1С не завершилась и была остановлена.`);
        e.code = 'ETIMEDOUT';
        e.timedOut = true;
        e.timeoutSec = Math.round(timeoutMs / 1000);
        rejectPromise(e);
      }, timeoutMs);
    }
    onAbort = () => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (child?.pid) {
        killTrackedProcess(child.pid, /1cv8|ibcmd|powershell|pwsh/i);
      } else {
        try { child?.kill?.('SIGTERM'); } catch { /* ignore */ }
      }
      const e = new Error('Операция остановлена пользователем.');
      e.code = 'ABORT_ERR';
      rejectPromise(e);
    };
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

const execFileAsync = execFileTracked;
const __dirname = dirname(fileURLToPath(import.meta.url));
export const REPO_OPS_SCRIPT_PATH = resolve(__dirname, 'scripts', 'repo-ops.ps1');
/** Default & cap timeout for updating Base A from CR Server (70 min). */
export const CR_UPDATE_TIMEOUT_SEC = 4200;

export const ALLOWED_REPO_OPERATIONS = Object.freeze([
  'status',
  'history',
  'diff',
  'lock',
  'update',
  'commit',
  'unlock',
  'dump',
  'dump-files',
  'load-files',
]);

export const FORBIDDEN_OPERATIONS = Object.freeze(
  new Set(['bind', 'unbind', 'create', 'bindcfg', 'unbindcfg', 'createrep']),
);

export const ROOT_CONFIG_FILE_RX = /^(?:Configuration\.xml|Ext\/(?:ManagedApplicationModule|SessionModule|ExternalConnectionModule|OrdinaryApplicationModule|CommandInterface|MainSectionCommandInterface|HomePageWorkArea|ClientApplicationInterface)\.(?:bsl|xml))$/i;

export function normalizeRelativeXmlFiles(files = []) {
  const list = Array.isArray(files) ? files : String(files || '').split(/[,;\r\n]+/);
  const out = [];
  const seen = new Set();
  for (const raw of list) {
    const clean = String(raw || '').trim().replace(/\\/g, '/').replace(/^\.\//, '');
    if (!clean) continue;
    const key = clean.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(clean);
    }
  }
  return out;
}

const PROD_SERVER_HINT_RX = /(?:^|[._/\\:-])(?:prod|production|prd|live|master_prod|прод)(?:$|[._/\\:-])/i;
const PROD_REF_HINT_RX = /(?:^|[._/\\:-])(?:prod|production|prd|live|master_prod|прод)(?:$|[._/\\:-])/i;
const PROD_REPO_BRANCH_HINT_RX = /(?:^|[._/\\:-])(?:prod|production|prd|live|master_prod|прод)(?:$|[._/\\:-])/i;
const NON_PROD_REF_RX = /(?:^|[._/\\:-])(?:dev|test|stage|preprod|copy|mini|sandbox)(?:$|[._/\\:-]|\d)/i;

export function looksLikeProdCrTarget({
  ibServer = '',
  ibRef = '',
  ibFilePath = '',
  ibPath = '',
  repoName = '',
  standName = '',
  contour = '',
} = {}) {
  const c = String(contour || '').trim().toLowerCase();
  if (c === 'prod' || c === 'production' || c === 'prd') return true;
  // Check server host FIRST — a prod server is NEVER allowed regardless of ibRef naming
  if (PROD_SERVER_HINT_RX.test(String(ibServer || ''))) return true;
  // Explicit prod branch name in CR repository is blocked
  if (PROD_REPO_BRANCH_HINT_RX.test(String(repoName || ''))) return true;
  const standStr = String(standName || '').trim();
  if (standStr && !NON_PROD_REF_RX.test(standStr) && PROD_REF_HINT_RX.test(standStr)) {
    return true;
  }
  const refStr = String(ibRef || '').trim();
  if (refStr) {
    if (NON_PROD_REF_RX.test(refStr)) return false;
    return PROD_REF_HINT_RX.test(refStr);
  }
  const fileStr = String(ibFilePath || ibPath || '').trim();
  if (fileStr) {
    if (NON_PROD_REF_RX.test(fileStr)) return false;
    return PROD_REPO_BRANCH_HINT_RX.test(fileStr) || PROD_SERVER_HINT_RX.test(fileStr);
  }
  return false;
}

/**
 * Validate all safety invariants for 1C Configuration Repository (CR Server) operations BEFORE execution.
 * Returns structured `{ ok: true, op, operation, objects, files, comment }` or `{ ok: false, error, ... }`.
 */
export function validateCrRepoOperation({
  operation,
  objects = [],
  files = [],
  sourceDir = '',
  outputPath = '',
  comment = '',
  contour = 'dev',
  ibServer = '',
  ibRef = '',
  ibFilePath = '',
  ibPath = '',
  repoName = '',
  standName = '',
  force = false,
  confirmForce = false,
  allowRootConfig = false,
  allowAgentCommit = false,
  allowLoadToBaseA = false,
  crEnabled = true,
} = {}) {
  if (!crEnabled) {
    return {
      ok: false,
      error: 'Модуль работы с Хранилищем конфигураций 1С (CR Server) отключён в настройках.',
    };
  }
  const op = String(operation || '').trim().toLowerCase();
  if (FORBIDDEN_OPERATIONS.has(op)) {
    return {
      ok: false,
      error: `Операция «${op}» запрещена политикой безопасности (привязка/отвязка БД от хранилища выполняется вручную в Конфигураторе).`,
    };
  }
  if (!ALLOWED_REPO_OPERATIONS.includes(op)) {
    return {
      ok: false,
      error: `Неподдерживаемая операция хранилища «${op}». Разрешены: ${ALLOWED_REPO_OPERATIONS.join(', ')}.`,
    };
  }
  if (looksLikeProdCrTarget({ ibServer, ibRef, ibFilePath, ibPath, repoName, standName, contour })) {
    return {
      ok: false,
      error: 'Работа с Хранилищем конфигураций от имени продовой базы категорически запрещена (forbidden). Используйте личную dev/test базу.',
    };
  }

  const cleanObjects = (Array.isArray(objects) ? objects : String(objects || '').split(/[,;\r\n]+/))
    .map((o) => String(o || '').trim())
    .filter(Boolean);

  if (cleanObjects.some((o) => o === '*' || o === '.*' || o.includes('*') || o.includes('?') || /^Configuration$/i.test(o) || /^Конфигурация$/i.test(o))) {
    return {
      ok: false,
      error: 'Захват/помещение/отмена захвата всей конфигурации целиком или по маске (wildcard «*» / «Configuration») запрещены. Указывайте конкретный список объектов метаданных.',
    };
  }

  if (['lock', 'commit', 'unlock'].includes(op) && cleanObjects.length === 0) {
    return {
      ok: false,
      error: `Для операции «${op}» обязательно укажите явный список объектов метаданных (параметр objects, например ["CommonModule.МойМодуль"]).`,
    };
  }

  if (op === 'commit') {
    if (!allowAgentCommit) {
      return {
        ok: false,
        blockedByPolicy: true,
        error: 'Автоматическое помещение изменений агентом в Хранилище 1С отключено политикой безопасности (allowAgentCommit=false). Поместите изменения вручную в Конфигураторе 1С после проверки.',
      };
    }
    if (String(comment || '').trim().length < 5) {
      return {
        ok: false,
        error: 'Для операции «commit» обязателен осмысленный комментарий (минимум 5 символов, например "TASK-123: исправлен расчёт скидки").',
      };
    }
  }

  if (force && !confirmForce) {
    return {
      ok: false,
      error: 'Принудительный режим (force) требует явного двойного подтверждения confirmForce: true и согласования с владельцем захвата.',
    };
  }

  const cleanFiles = normalizeRelativeXmlFiles(files);
  for (const f of cleanFiles) {
    if (/(?:^|\/)\.\.(?:\/|$)/.test(f) || /^[A-Za-z]:/.test(f) || f.startsWith('/') || /[\r\n\0]/.test(f)) {
      return {
        ok: false,
        error: `Недопустимый относительный путь файла в files: «${f}».`,
      };
    }
  }

  if (op === 'dump-files' && !String(outputPath || '').trim()) {
    return {
      ok: false,
      error: 'Для операции «dump-files» обязательно укажите целевой каталог XML-выгрузки (outputPath).',
    };
  }

  if (op === 'load-files') {
    if (!String(sourceDir || '').trim()) {
      return {
        ok: false,
        error: 'Для операции «load-files» обязательно укажите исходный каталог XML-выгрузки (sourceDir).',
      };
    }
    if (cleanFiles.length === 0) {
      return {
        ok: false,
        error: 'Для операции «load-files» обязательно укажите непустой список относительных путей файлов (files).',
      };
    }
    if (!allowRootConfig) {
      const rootHits = cleanFiles.filter((f) => ROOT_CONFIG_FILE_RX.test(f));
      if (rootHits.length > 0) {
        return {
          ok: false,
          blockedByRootConfig: true,
          rootConfigFiles: rootHits,
          error: `Загрузка корневых файлов конфигурации (${rootHits.join(', ')}) заблокирована политикой безопасности. Перенесите добавление/удаление объектов через .cf («Сравнить, объединить») либо подтвердите явно с allowRootConfig: true.`,
        };
      }
    }
    if (!allowLoadToBaseA) {
      return {
        ok: false,
        blockedByPolicy: true,
        error: 'Загрузка изменений агентом в Базу А выключена по умолчанию (allowLoadToBaseA=false). Агент может помочь захватить объекты (lock), а перенос правок и помещение в Хранилище разработчик выполняет вручную через «Сравнить, объединить с конфигурацией из файла…».',
      };
    }
  }

  return {
    ok: true,
    op,
    operation: op,
    objects: cleanObjects,
    files: cleanFiles,
    comment: String(comment || '').trim(),
  };
}

const FORBIDDEN_1C_DIRECTIVE_RX = /(?:\/ConfigurationRepository|\/DumpIB|\/RestoreIB|\/LoadCfg|\/DumpCfg|\/DumpConfigToFiles|\/LoadConfigFromFiles|\/UpdateDBCfg|\/Execute|\/C\b|(?:\s|^)-force\b)/i;

export function sanitizeCrTextArg(val, label, { allowLeadingSlash = false } = {}) {
  const s = String(val ?? '').trim();
  if (/[\r\n\0]/.test(s)) {
    throw new Error(`Параметр «${label}» содержит недопустимые управляющие символы (перенос строки).`);
  }
  if (!allowLeadingSlash && /^[/-]/.test(s)) {
    throw new Error(`Параметр «${label}» не может начинаться с флага CLI («/» или «-»).`);
  }
  if (FORBIDDEN_1C_DIRECTIVE_RX.test(s)) {
    throw new Error(`Параметр «${label}» содержит запрещённую директиву CLI 1С.`);
  }
  return s;
}

export function sanitizeCrVersionArg(val, label) {
  if (val == null || String(val).trim() === '') return '';
  const s = String(val).trim();
  if (!/^\d{1,9}$/.test(s)) {
    throw new Error(`Параметр «${label}» должен быть целым положительным номером версии хранилища.`);
  }
  return s;
}

function normalizeDirCmp(p = '') {
  const raw = String(p || '').trim();
  if (!raw) return '';
  const abs = resolve(raw).replace(/[\\/]+$/, '');
  return process.platform === 'win32' ? abs.toLowerCase() : abs;
}

function isPathInsideDir(childPath = '', parentDir = '') {
  const c = normalizeDirCmp(childPath);
  const p = normalizeDirCmp(parentDir);
  if (!c || !p) return false;
  return c === p || c.startsWith(`${p}\\`) || c.startsWith(`${p}/`);
}

function parseRepoUrlFallback(raw = '') {
  const s = String(raw || '').trim();
  const m = s.match(/^tcp:\/\/([^/:\\\s]+)(?::(\d+))?(?:[\\/](.*))?$/i);
  if (!m) return { repoHost: '', repoPort: 0, repoName: s };
  return {
    repoHost: String(m[1] || '').trim(),
    repoPort: m[2] ? Number(m[2]) || 0 : 0,
    repoName: String(m[3] || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, ''),
  };
}

async function readSecretValue(keyOrEnv, { resolveSecret = null, vault = null } = {}) {
  const cleanKey = String(keyOrEnv || '').trim();
  if (!cleanKey) return '';
  if (typeof resolveSecret === 'function') {
    try {
      const val = await resolveSecret(cleanKey);
      if (val) return String(val);
    } catch { /* ignore */ }
  }
  if (vault?.getRaw) {
    try {
      const item = await vault.getRaw(cleanKey);
      if (item?.value) return String(item.value);
    } catch { /* ignore */ }
  }
  if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(cleanKey) && process.env[cleanKey]) {
    return String(process.env[cleanKey]);
  }
  return '';
}

/**
 * Разрешает активный профиль соответствия «Хранилище 1С ↔ Стенд / Песочница».
 */
export function resolveCrProfileSelection({ args = {}, state = {}, sessionCwd = '' } = {}) {
  const profiles = Array.isArray(state?.devKit?.crProfiles) ? state.devKit.crProfiles : [];
  const activeId = String(state?.devKit?.activeCrProfileId || '').trim();
  const explicitKey = String(args.profileId || args.profile || '').trim();

  if (explicitKey) {
    const low = explicitKey.toLowerCase();
    const found = profiles.find((p) => p.id === explicitKey)
      || profiles.find((p) => p.id.toLowerCase() === low)
      || profiles.find((p) => String(p.name || '').trim().toLowerCase() === low)
      || profiles.find((p) => String(p.repoName || '').trim().toLowerCase() === low);
    if (!found) {
      return {
        ok: false,
        error: `Профиль соответствия ХР «${explicitKey}» не найден. Доступные профили: ${profiles.map((p) => `${p.id} (${p.name || p.repoName})`).join(', ') || '(не настроены)'}.`,
      };
    }
    return { ok: true, profile: found, source: 'explicit' };
  }

  if (profiles.length > 0 && args.workspaceDir) {
    const wsMatch = profiles.find((p) => p.workspaceDir && normalizeDirCmp(p.workspaceDir) === normalizeDirCmp(args.workspaceDir));
    if (wsMatch) return { ok: true, profile: wsMatch, source: 'workspace' };
  }

  if (profiles.length > 0 && !args.repoName && !args.ibFilePath && !args.ibServer && sessionCwd) {
    const cwdMatch = profiles.find((p) => p.workspaceDir && isPathInsideDir(sessionCwd, p.workspaceDir));
    if (cwdMatch) return { ok: true, profile: cwdMatch, source: 'cwd' };
  }

  if (profiles.length > 0) {
    const active = profiles.find((p) => p.id === activeId) || profiles[0];
    return { ok: true, profile: active, source: active.id === activeId ? 'active' : 'first' };
  }

  return { ok: true, profile: null, source: 'legacy' };
}

export async function resolveCrConnectionContext({
  args = {},
  state = {},
  vault = null,
  resolveSecret = null,
  sessionCwd = '',
} = {}) {
  const crCfg = state?.devKit?.crRepo || {};
  const sbCfg = state?.devKit?.crSandbox || {};
  const crEnabled = args.crEnabled !== undefined ? Boolean(args.crEnabled) : Boolean(crCfg.enabled);

  const profSel = resolveCrProfileSelection({ args, state, sessionCwd });
  if (!profSel.ok) {
    return { ok: false, error: profSel.error, crEnabled };
  }
  const prof = profSel.profile;
  const profileId = prof?.id || '';
  const profileName = prof?.name || '';
  const profileSource = profSel.source;
  const secretOpts = { resolveSecret, vault };

  const normAuthMode = (v, fallback = 'auto') => {
    const s = String(v || '').trim().toLowerCase();
    if (s === 'windows') return 'os';
    if (s === 'user') return '1c';
    return ['auto', 'os', '1c', 'none'].includes(s) ? s : fallback;
  };
  const normDbms = (v) => {
    const s = String(v || '').trim();
    return ['MSSQLServer', 'PostgreSQL', 'IBMDB2', 'OracleDatabase'].find((k) => k.toLowerCase() === s.toLowerCase()) || 'MSSQLServer';
  };
  const normApplyEngine = (v) => {
    const s = String(v || '').trim().toLowerCase();
    return ['auto', 'ibcmd', 'designer'].includes(s) ? s : 'auto';
  };

  const parsedUrl = args.repoUrl ? parseRepoUrlFallback(args.repoUrl) : { repoHost: '', repoPort: 0, repoName: '' };
  let repoHost = String(args.repoHost || parsedUrl.repoHost || prof?.repoHost || crCfg.repoHost || '').trim();
  let repoPort = Number(args.repoPort || parsedUrl.repoPort || prof?.repoPort || crCfg.repoPort || 1542);
  let repoName = String(args.repoName || parsedUrl.repoName || prof?.repoName || crCfg.repoName || '').trim();
  let repoUser = String(args.repoUser || prof?.repoUser || crCfg.repoUser || '').trim();
  let repoPwd = '';
  let ibServer = String(args.ibServer || prof?.ibServer || crCfg.ibServer || '').trim();
  let ibRef = String(args.ibRef || prof?.ibRef || crCfg.ibRef || '').trim();
  let ibFilePath = String(args.ibFilePath || args.ibPath || prof?.ibFilePath || crCfg.ibFilePath || '').trim();
  let ibAuthMode = normAuthMode(args.ibAuthMode || args.authMode || prof?.ibAuthMode || crCfg.ibAuthMode, 'auto');
  let ibUser = String(args.ibUser || prof?.ibUser || crCfg.ibUser || '').trim();
  let ibPwd = '';
  let contour = String(args.targetContour || args.contour || 'dev').trim().toLowerCase() || 'dev';

  const effectiveStandId = String(args.standId || prof?.standId || (!prof ? crCfg.standId : '') || '').trim();
  if (effectiveStandId && !args.ibFilePath && !args.ibPath && !args.ibServer) {
    const stand = (state?.devKit?.stands || []).find((s) => s.id === effectiveStandId);
    if (stand) {
      const standFile = stand.filePath || stand.file_path || '';
      if (stand.kind === 'file' && standFile) {
        ibFilePath = standFile;
        ibServer = '';
        ibRef = '';
      } else if (stand.kind === 'server' && stand.server && stand.ref) {
        ibServer = stand.server;
        ibRef = stand.ref;
        ibFilePath = '';
      }
      if (ibAuthMode === 'auto') {
        if (stand.authMode === 'os' || stand.auth_mode === 'windows') ibAuthMode = 'os';
        else if (stand.user) ibAuthMode = '1c';
      }
      if (!ibUser && stand.user) ibUser = stand.user;
      ibPwd = await readSecretValue(stand.password_env || `devKit.stands.${stand.id}.password`, secretOpts);
    }
  }
  const effectiveIbAuthMode = ibAuthMode === 'auto'
    ? (ibUser ? '1c' : 'auto')
    : ibAuthMode;

  const bindings = Array.isArray(prof?.bindings) ? prof.bindings : [];
  const requestedBindingId = String(args.bindingId || '').trim();
  const requestedExtension = String(args.extensionName || args.extension || '').trim();
  let activeBinding = null;
  if (requestedBindingId) {
    activeBinding = bindings.find((b) => b.id === requestedBindingId) || null;
  } else if (requestedExtension) {
    activeBinding = bindings.find((b) => b.kind === 'cfe' && b.extensionName?.toLowerCase() === requestedExtension.toLowerCase()) || null;
  }
  if (!activeBinding) {
    activeBinding = bindings.find((b) => b.kind === 'cf') || bindings[0] || null;
  }
  const effectiveExtensionName = requestedExtension || (activeBinding?.kind === 'cfe' ? activeBinding.extensionName : '');
  const lockPolicy = ['early', 'late', 'check_then_lock'].includes(String(prof?.lockPolicy || '').trim().toLowerCase())
    ? String(prof.lockPolicy).trim().toLowerCase()
    : 'early';
  const workspaceLayout = prof?.workspaceLayout === 'multi_root' || prof?.workspaceLayout === 'flat'
    ? prof.workspaceLayout
    : (bindings.some((b) => b.kind === 'cfe') ? 'multi_root' : 'flat');

  if (activeBinding && !args.repoHost && !args.repoName && !args.repoUrl) {
    if (activeBinding.kind === 'cfe' && activeBinding.inheritAuthFromCf !== false) {
      if (activeBinding.repoName) repoName = activeBinding.repoName;
    } else {
      if (activeBinding.repoHost) repoHost = activeBinding.repoHost;
      if (activeBinding.repoPort) repoPort = Number(activeBinding.repoPort) || repoPort;
      if (activeBinding.repoName) repoName = activeBinding.repoName;
      if (activeBinding.repoUser) repoUser = activeBinding.repoUser;
    }
  }

  const slots = Array.isArray(prof?.slots) ? prof.slots : [];
  const requestedSlotId = String(args.slotId !== undefined ? args.slotId : (prof?.activeSlotId || '')).trim();
  const activeSlot = requestedSlotId ? (slots.find((s) => s.id === requestedSlotId) || null) : null;

  const baseWorkspaceDir = String(args.workspaceDir || prof?.workspaceDir || (!prof ? sbCfg.workspaceDir : '') || '').trim();
  const workspaceDir = String(args.workspaceDir || activeSlot?.worktreeDir || baseWorkspaceDir).trim();
  const ibExportEngine = String(args.exportEngine || args.ibExportEngine || prof?.ibExportEngine || 'designer').trim().toLowerCase() === 'ibcmd' ? 'ibcmd' : 'designer';
  const ibDbServer = String(args.ibDbServer || prof?.ibDbServer || '').trim();
  const ibDbName = String(args.ibDbName || prof?.ibDbName || '').trim();
  const rawIbDbAuth = String(args.ibDbAuthMode || prof?.ibDbAuthMode || 'inherit').trim().toLowerCase();
  const ibDbAuthMode = (rawIbDbAuth === 'os' || rawIbDbAuth === 'sql') ? rawIbDbAuth : 'inherit';
  const ibDbUser = String(args.ibDbUser || prof?.ibDbUser || '').trim();
  const ibDbPasswordEnv = String(args.ibDbPasswordEnv || prof?.ibDbPasswordEnv || '').trim();
  let ibDbPwd = '';
  const baseBranch = String(args.baseBranch || prof?.baseBranch || sbCfg.baseBranch || 'main').trim() || 'main';
  const ibcmdPath = String(args.ibcmdPath || prof?.ibcmdPath || sbCfg.ibcmdPath || '').trim();
  const effectiveDevStandId = String(args.devBaseStandId || activeSlot?.devBaseStandId || prof?.devBaseStandId || (!prof ? sbCfg.devBaseStandId : '') || '').trim();
  const explicitDevKind = String(args.devBaseKind || activeSlot?.devBaseKind || prof?.devBaseKind || (!prof ? sbCfg.devBaseKind : '') || '').trim().toLowerCase();
  let devBaseKind = explicitDevKind === 'server' || explicitDevKind === 'file' ? explicitDevKind : '';
  const devBaseApplyEnginePref = normApplyEngine(args.devBaseApplyEngine || activeSlot?.devBaseApplyEngine || prof?.devBaseApplyEngine || (!prof ? sbCfg.devBaseApplyEngine : 'auto'));
  let devBasePath = String(args.devBasePath || activeSlot?.devBasePath || prof?.devBasePath || (!prof ? sbCfg.devBasePath : '') || '').trim();
  let devBaseServer = String(args.devBaseServer || activeSlot?.devBaseServer || prof?.devBaseServer || (!prof ? sbCfg.devBaseServer : '') || '').trim();
  let devBaseRef = String(args.devBaseRef || activeSlot?.devBaseRef || prof?.devBaseRef || (!prof ? sbCfg.devBaseRef : '') || '').trim();
  const devBaseDbms = normDbms(args.devBaseDbms || activeSlot?.devBaseDbms || prof?.devBaseDbms || (!prof ? sbCfg.devBaseDbms : 'MSSQLServer'));
  const devBaseDbServer = String(args.devBaseDbServer || activeSlot?.devBaseDbServer || prof?.devBaseDbServer || (!prof ? sbCfg.devBaseDbServer : '') || '').trim();
  let devBaseDbName = String(args.devBaseDbName || activeSlot?.devBaseDbName || prof?.devBaseDbName || (!prof ? sbCfg.devBaseDbName : '') || '').trim();
  const devBaseDbAuthMode = String(args.devBaseDbAuthMode || activeSlot?.devBaseDbAuthMode || prof?.devBaseDbAuthMode || (!prof ? sbCfg.devBaseDbAuthMode : 'os') || 'os').trim().toLowerCase() === 'sql' ? 'sql' : 'os';
  const devBaseDbUser = String(args.devBaseDbUser || activeSlot?.devBaseDbUser || prof?.devBaseDbUser || (!prof ? sbCfg.devBaseDbUser : '') || '').trim();
  const devBaseDbPasswordEnv = String(args.devBaseDbPasswordEnv || activeSlot?.devBaseDbPasswordEnv || prof?.devBaseDbPasswordEnv || sbCfg.devBaseDbPasswordEnv || '').trim();
  let devBaseDbPwd = '';
  let devBaseAuthMode = normAuthMode(args.devBaseAuthMode || activeSlot?.devBaseAuthMode || prof?.devBaseAuthMode || (!prof ? sbCfg.devBaseAuthMode : 'auto'), 'auto');
  let devBaseUser = String(args.devBaseUser || activeSlot?.devBaseUser || prof?.devBaseUser || (!prof ? sbCfg.devBaseUser : '') || '').trim();
  const devBasePasswordEnv = String(args.devBasePasswordEnv || activeSlot?.devBasePasswordEnv || prof?.devBasePasswordEnv || sbCfg.devBasePasswordEnv || '').trim();
  let devBasePwd = '';
  let devBaseStandInvalidKind = '';

  if (effectiveDevStandId && !args.devBasePath && !args.devBaseServer) {
    const devStand = (state?.devKit?.stands || []).find((s) => s.id === effectiveDevStandId);
    if (devStand) {
      const devStandFile = devStand.filePath || devStand.file_path || '';
      if (devStand.kind === 'file' && devStandFile) {
        if (!explicitDevKind) devBaseKind = 'file';
        devBasePath = devStandFile;
        if (devBaseAuthMode === 'auto') {
          if (devStand.authMode === 'os' || devStand.auth_mode === 'windows') devBaseAuthMode = 'os';
          else if (devStand.user) devBaseAuthMode = '1c';
        }
        if (!devBaseUser && devStand.user) devBaseUser = devStand.user;
        devBasePwd = await readSecretValue(devStand.password_env || `devKit.stands.${devStand.id}.password`, secretOpts);
      } else if (devStand.kind === 'server' && devStand.server && devStand.ref) {
        devBaseKind = 'server';
        devBaseServer = devStand.server;
        devBaseRef = devStand.ref;
        if (devBaseAuthMode === 'auto') {
          if (devStand.authMode === 'os' || devStand.auth_mode === 'windows') devBaseAuthMode = 'os';
          else if (devStand.user) devBaseAuthMode = '1c';
        }
        if (!devBaseUser && devStand.user) devBaseUser = devStand.user;
        devBasePwd = await readSecretValue(devStand.password_env || `devKit.stands.${devStand.id}.password`, secretOpts);
      } else {
        devBaseStandInvalidKind = devStand.kind || 'unknown';
      }
    }
  }
  if (!devBaseKind) {
    devBaseKind = (devBaseServer || devBaseDbServer) && !args.devBasePath ? 'server' : 'file';
  }
  if (devBaseKind === 'server' && devBaseDbServer && !devBaseDbName && devBaseRef) {
    devBaseDbName = devBaseRef;
  }
  const effectiveDevBaseAuthMode = devBaseAuthMode === 'auto'
    ? (devBaseUser ? '1c' : 'auto')
    : devBaseAuthMode;
  const effectiveDevBaseApplyEngine = devBaseKind === 'file'
    ? 'ibcmd'
    : (devBaseApplyEnginePref !== 'auto'
      ? devBaseApplyEnginePref
      : (devBaseDbServer ? 'ibcmd' : (devBaseServer && devBaseRef ? 'designer' : 'ibcmd')));

  // Resolve secrets via resolveSecret / vault / env variables
  const repoPasswordEnv = String(args.repoPasswordEnv || activeBinding?.repoPasswordEnv || prof?.repoPasswordEnv || crCfg.repoPasswordEnv || '').trim();
  const ibPasswordEnv = String(args.ibPasswordEnv || prof?.ibPasswordEnv || crCfg.ibPasswordEnv || '').trim();

  if (repoPasswordEnv) repoPwd = await readSecretValue(repoPasswordEnv, secretOpts);
  if (!repoPwd && profileId && activeBinding?.kind === 'cfe' && activeBinding.inheritAuthFromCf === false) {
    repoPwd = await readSecretValue(`devKit.crProfiles.${profileId}.bindings.${activeBinding.id}.repoPassword`, secretOpts);
  }
  if (!repoPwd && profileId) {
    repoPwd = await readSecretValue(`devKit.crProfiles.${profileId}.repoPassword`, secretOpts);
  }
  if (!repoPwd) {
    repoPwd = await readSecretValue('devKit.crRepo.password', secretOpts);
  }
  if (!repoPwd && process.env.ONEC_CR_REPO_PASSWORD) {
    repoPwd = String(process.env.ONEC_CR_REPO_PASSWORD);
  }

  if (!ibPwd && ibPasswordEnv) ibPwd = await readSecretValue(ibPasswordEnv, secretOpts);
  if (!ibPwd && profileId) ibPwd = await readSecretValue(`devKit.crProfiles.${profileId}.ibPassword`, secretOpts);
  if (!ibPwd) ibPwd = await readSecretValue('buildInfobase.password', secretOpts);
  if (!ibPwd && process.env.ONEC_IB_PASSWORD) ibPwd = String(process.env.ONEC_IB_PASSWORD);

  if (!devBasePwd && devBasePasswordEnv) devBasePwd = await readSecretValue(devBasePasswordEnv, secretOpts);
  if (!devBasePwd && profileId) devBasePwd = await readSecretValue(`devKit.crProfiles.${profileId}.devBasePassword`, secretOpts);
  if (!devBasePwd) devBasePwd = await readSecretValue('devKit.crSandbox.devBasePassword', secretOpts);

  if (ibDbPasswordEnv) ibDbPwd = await readSecretValue(ibDbPasswordEnv, secretOpts);
  if (!ibDbPwd && profileId) ibDbPwd = await readSecretValue(`devKit.crProfiles.${profileId}.ibDbPassword`, secretOpts);

  if (devBaseDbPasswordEnv) devBaseDbPwd = await readSecretValue(devBaseDbPasswordEnv, secretOpts);
  if (!devBaseDbPwd && profileId) devBaseDbPwd = await readSecretValue(`devKit.crProfiles.${profileId}.devBaseDbPassword`, secretOpts);
  if (!devBaseDbPwd) devBaseDbPwd = await readSecretValue('devKit.crSandbox.devBaseDbPassword', secretOpts);

  const effBaseADbAuthMode = ibDbAuthMode === 'os'
    ? 'os'
    : (ibDbAuthMode === 'sql' ? 'sql' : devBaseDbAuthMode);
  const effBaseADbUser = ibDbAuthMode === 'os'
    ? ''
    : (ibDbAuthMode === 'sql' ? ibDbUser : devBaseDbUser);
  const effBaseADbPassword = ibDbAuthMode === 'os'
    ? ''
    : (ibDbAuthMode === 'sql' ? ibDbPwd : devBaseDbPwd);

  return {
    ok: true,
    crEnabled,
    profile: profileId ? { id: profileId, name: profileName, source: profileSource } : { id: '', name: '', source: profileSource },
    standId: effectiveStandId,
    devBaseStandId: effectiveDevStandId,
    devBaseStandInvalidKind,
    repoHost,
    repoPort,
    repoName,
    repoUser,
    repoPwd,
    ibServer,
    ibRef,
    ibFilePath,
    ibAuthMode: effectiveIbAuthMode,
    ibUser,
    ibPwd,
    ibExportEngine,
    ibDbServer,
    ibDbName,
    ibDbAuthMode,
    ibDbUser,
    ibDbPasswordEnv,
    ibDbPwd,
    effBaseADbAuthMode,
    effBaseADbUser,
    effBaseADbPassword,
    allowLoadToBaseA: Boolean(args.allowLoadToBaseA ?? prof?.allowLoadToBaseA ?? crCfg.allowLoadToBaseA ?? false),
    allowAgentCommit: Boolean(args.allowAgentCommit ?? prof?.allowAgentCommit ?? crCfg.allowAgentCommit ?? false),
    workspaceDir,
    devBaseKind,
    devBaseApplyEngine: effectiveDevBaseApplyEngine,
    devBasePath,
    devBaseServer,
    devBaseRef,
    devBaseDbms,
    devBaseDbServer,
    devBaseDbName,
    devBaseDbAuthMode,
    devBaseDbUser,
    devBaseDbPwd,
    devBaseAuthMode: effectiveDevBaseAuthMode,
    devBaseUser,
    devBasePwd,
    ibcmdPath,
    baseBranch,
    baseWorkspaceDir,
    lockPolicy,
    workspaceLayout,
    bindings,
    activeBinding,
    extensionName: effectiveExtensionName,
    slots,
    activeSlot,
    contour,
  };
}

/**
 * Явные признаки того, что 1cv8 DESIGNER не подключился к Хранилищу или к ИБ
 * (неверный логин/пароль, нет прав, недоступен сервер ХР). Код выхода 1cv8 в пакетном
 * режиме бывает 0 и при таких ошибках, поэтому текст лога /Out проверяется отдельно.
 */
export const CR_FAILURE_MARKERS_RX = /(?:ошибка\s+аутентификации|ошибка\s+авторизации|(?:неправильн|неверн)\S*\s+(?:имя\s+пользователя|логин|пароль)|пользователь\s+(?:хранилища\s+)?не\s+найден|(?:нет|недостаточно)\s+прав|не\s+удалось\s+(?:подключиться|соединиться|установить\s+соединение|открыть\s+хранилище)|ошибка\s+(?:соединения|подключения)\s+(?:с|к)\s+(?:сервер|хранилищ)|хранилище\s+(?:конфигурации\s+)?не\s+найдено|authentication\s+(?:failed|error)|invalid\s+(?:user\s*name|login|password)|access\s+denied|insufficient\s+(?:rights|privileges)|failed\s+to\s+connect|connection\s+(?:refused|failed))/i;

/** Признаки того, что в выводе есть сам отчёт ХР, а не только лог 1cv8. */
export const CR_REPORT_MARKERS_RX = /(?:ONEC_CR_REPORT_META|Отч[её]т\s+по\s+(?:версиям|объектам)|Report\s+on\s+(?:versions|objects)|^\s*(?:Версия(?:\s+хранилища)?|Version)\s*(?::|№|#)?\s*\d+)/im;

/**
 * Возвращает первую строку с признаком ошибки подключения/аутентификации или ''.
 * Для операций с отчётом (status/history/diff) текст отчёта не анализируется:
 * в нём могут быть комментарии версий со словами «ошибка аутентификации».
 */
export function detectCrFailureInOutput(text = '', { operation = '' } = {}) {
  const raw = String(text || '');
  if (!raw.trim()) return '';
  const reportOps = new Set(['status', 'history', 'diff']);
  if (reportOps.has(String(operation || '')) && CR_REPORT_MARKERS_RX.test(raw)) return '';
  for (const line of raw.split(/\r?\n/)) {
    const t = line.trim();
    if (t && CR_FAILURE_MARKERS_RX.test(t)) return t.slice(0, 400);
  }
  return '';
}

/** Actionable hint for 1cv8 sharing/access errors on Base A or XML workspace folder. */
export function explainCrAccessError(text = '') {
  const t = String(text || '');
  if (/(?:разделени[яе]\s+доступа|разделенного\s+доступа|совместного\s+доступа|монопольн|информационная\s+база\s+(?:уже\s+)?(?:заблокирована|используется)|файл\s+базы\s+данных\s+используется)/i.test(t)) {
    return 'Подсказка: База А сейчас занята другим процессом 1С — обычно это ещё не завершившаяся фоновая выгрузка 1cv8.exe (проверьте onec_cr_sandbox_sync({ operation: "job_status" }) и дождитесь её или остановите через job_cancel) или открытый вручную Конфигуратор/сеанс этой базы. Закройте их и повторите операцию; запускать вторую выгрузку параллельно нельзя.';
  }
  if (/(?:отказано\s+в\s+доступе|access\s+(?:is\s+)?denied|нет\s+доступа\s+к\s+(?:файлу|каталогу)|ошибка\s+доступа\s+к\s+файлу)/i.test(t)) {
    return 'Подсказка: Windows не дала записать/прочитать файлы. Проверьте, что папка XML не открыта в другой программе (проводник, антивирус, другой 1cv8.exe) и у вашей учётной записи есть права на запись в неё; при необходимости выберите другую папку в профиле ХР.';
  }
  if (/(?:недостаточно\s+прав|нет\s+прав|insufficient\s+(?:rights|privileges))/i.test(t)) {
    return 'Подсказка: у пользователя 1С Базы А не хватает прав. Для выгрузки конфигурации в файлы и работы с Хранилищем нужна роль «Администратор» в Базе А и права пользователя в Хранилище; проверьте права или укажите другого пользователя в профиле ХР.';
  }
  return '';
}

function withCrAccessHint(message = '') {
  const msg = String(message || '');
  const hint = explainCrAccessError(msg);
  return hint && !msg.includes(hint) ? `${msg}\n${hint}` : msg;
}

export function summarizeCrStatusReport(stdout = '', repoAddress = '') {
  const raw = String(stdout || '').trim();
  if (!CR_REPORT_MARKERS_RX.test(raw)) {
    const addrPartNoReport = repoAddress ? ` (${repoAddress})` : '';
    return `⚠ 1cv8 завершился без кода ошибки, но отчёт Хранилища${addrPartNoReport} не распознан: подключение не подтверждено. Проверьте вывод ниже.`;
  }
  const metaMatch = raw.match(/ONEC_CR_REPORT_META\s+lines=(\d+)\s+maxVersion=(\d+)/);
  let lineCount = 0;
  let latestVersion = 0;
  if (metaMatch) {
    lineCount = Number(metaMatch[1]) || 0;
    latestVersion = Number(metaMatch[2]) || 0;
  } else {
    const lines = raw ? raw.split(/\r?\n/).filter((l) => l.trim().length > 0) : [];
    lineCount = lines.length;
    for (const m of raw.matchAll(/(?:Версия|Version)\s*:\s*(\d+)/gi)) {
      const v = Number(m[1]) || 0;
      if (v > latestVersion) latestVersion = v;
    }
  }
  const addrPart = repoAddress ? ` (${repoAddress})` : '';
  const verPart = latestVersion > 0 ? `, последняя версия: v${latestVersion}` : '';
  const countPart = lineCount > 0 ? ` · строк в отчёте: ${lineCount}` : '';
  return `✓ Подключение к Хранилищу подтверждено${addrPart}${countPart}${verPart}.`;
}

/**
 * Spawn options for background `repo-ops.ps1` wrapper.
 * On Windows, `detached: true` sets `DETACHED_PROCESS`, causing Windows PowerShell 5.1
 * without a console to exit with code 0 before executing a single line of the script.
 * Using `detached: false` + `windowsHide: true` provides a hidden console; calling `unref()`
 * lets the background export survive tool return cleanly.
 */
export function buildBackgroundWrapperSpawnOptions(env, stderrFd, platform = process.platform) {
  return {
    env,
    detached: platform !== 'win32',
    windowsHide: true,
    stdio: ['ignore', 'ignore', stderrFd ?? 'ignore'],
  };
}

export async function executeCrRepoOperation(rawOpts = {}) {
  // Support both structured `{ args, state, ... }` and legacy flat OSS `{ operation, ibPath, ... }` calls
  const isFlatLegacy = !rawOpts?.args && typeof rawOpts?.operation === 'string';
  const normalizedOpts = isFlatLegacy
    ? {
      args: { ...rawOpts, crEnabled: rawOpts.crEnabled !== undefined ? rawOpts.crEnabled : true },
      state: rawOpts.state || {},
      vault: rawOpts.vault || null,
      resolveSecret: rawOpts.resolveSecret || null,
      detectedPlatforms: rawOpts.detectedPlatforms || [],
      execRunner: rawOpts.execRunner || null,
      spawnRunner: rawOpts.spawnRunner || null,
      allowBackground: Boolean(rawOpts.allowBackground),
      syncWaitSec: rawOpts.syncWaitSec || 0,
      jobMeta: rawOpts.jobMeta || null,
      pollIntervalMs: rawOpts.pollIntervalMs || 1000,
      sessionCwd: rawOpts.sessionCwd || '',
      signal: rawOpts.signal || null,
      onSpawnPid: rawOpts.onSpawnPid || null,
      processChecker: rawOpts.processChecker || null,
    }
    : (rawOpts || {});

  const {
    args = {},
    state = {},
    vault = null,
    resolveSecret = null,
    detectedPlatforms = [],
    execRunner = null,
    spawnRunner = null,
    allowBackground = false,
    syncWaitSec = 0,
    jobMeta = null,
    pollIntervalMs = 1000,
    sessionCwd = '',
    signal = null,
    onSpawnPid = null,
    processChecker = null,
  } = normalizedOpts;

  const conn = await resolveCrConnectionContext({ args, state, vault, resolveSecret, sessionCwd });
  if (!conn.ok) {
    return { ok: false, error: conn.error };
  }
  const { crEnabled, repoPort, repoPwd, ibPwd, ibAuthMode, profile, extensionName } = conn;
  let { repoHost, repoName, repoUser, ibServer, ibRef, ibFilePath, ibUser, contour } = conn;

  if (looksLikeProdCrTarget({ ibServer, ibRef, ibFilePath, repoName, standName: args.standName, contour })) {
    contour = 'prod';
  }

  let safeOutputPath = '';
  let safeSourceDir = '';
  let safeVersionFrom = '';
  let safeVersionTo = '';
  try {
    repoHost = sanitizeCrTextArg(repoHost, 'repoHost');
    repoName = sanitizeCrTextArg(repoName, 'repoName');
    repoUser = sanitizeCrTextArg(repoUser, 'repoUser');
    ibServer = sanitizeCrTextArg(ibServer, 'ibServer');
    ibRef = sanitizeCrTextArg(ibRef, 'ibRef');
    ibFilePath = sanitizeCrTextArg(ibFilePath, 'ibFilePath');
    ibUser = sanitizeCrTextArg(ibUser, 'ibUser');
    if (args.comment != null) sanitizeCrTextArg(args.comment, 'comment', { allowLeadingSlash: false });
    if (args.outputPath) safeOutputPath = sanitizeCrTextArg(args.outputPath, 'outputPath');
    if (args.sourceDir) safeSourceDir = sanitizeCrTextArg(args.sourceDir, 'sourceDir');
    safeVersionFrom = sanitizeCrVersionArg(args.versionFrom, 'versionFrom');
    safeVersionTo = sanitizeCrVersionArg(args.versionTo, 'versionTo');
  } catch (err) {
    return { ok: false, error: err.message };
  }

  const guard = validateCrRepoOperation({
    operation: args.operation,
    objects: args.objects,
    files: args.files,
    sourceDir: safeSourceDir,
    outputPath: safeOutputPath,
    comment: args.comment,
    contour,
    ibServer,
    ibRef,
    ibFilePath,
    repoName,
    standName: args.standName || '',
    force: Boolean(args.force),
    confirmForce: Boolean(args.confirmForce),
    allowRootConfig: Boolean(args.allowRootConfig),
    allowAgentCommit: Boolean(conn.allowAgentCommit),
    allowLoadToBaseA: Boolean(conn.allowLoadToBaseA),
    crEnabled,
  });
  if (!guard.ok) return guard;

  if (!repoHost || !repoName) {
    return {
      ok: false,
      error: 'Не указаны адрес или имя хранилища 1С (repoHost / repoName, например cr-server:1542 и MyRepo).',
    };
  }
  if (!ibFilePath && (!ibServer || !ibRef)) {
    return {
      ok: false,
      error: 'Не указана привязанная личная dev-ИБ (ibFilePath либо ibServer + ibRef).',
    };
  }

  const exeName = process.platform === 'win32' ? '1cv8.exe' : '1cv8';
  let platformExe = String(args.platformExe || state?.buildInfobase?.platformExe || '').trim();
  if (!platformExe) {
    for (const p of (detectedPlatforms || [])) {
      const binDir = String(p?.binDir || p?.path || '').trim();
      const cand = binDir ? join(binDir, exeName) : '';
      if (cand && existsSync(cand)) { platformExe = cand; break; }
    }
  }
  if (!platformExe && !execRunner) {
    return { ok: false, error: 'Не найден 1cv8.exe для выполнения операции Хранилища конфигураций.' };
  }

  // Prevent concurrent heavy operations against the same Base A (avoids 1cv8 sharing violations).
  const baseKey = getBaseAJobKey({ ibFilePath, ibServer, ibRef });
  if (!args.dryRun && ['update', 'dump-files', 'load-files', 'dump'].includes(guard.op)) {
    const wsCandidates = [...new Set([safeOutputPath, safeSourceDir, String(profile?.workspaceDir || '')]
      .map((p) => String(p || '').trim())
      .filter(Boolean)
      .map((p) => resolve(p)))];
    if (baseKey) wsCandidates.push(baseKey);
    for (const ws of wsCandidates) {
      const active = findActiveJobForWorkspace(ws, processChecker ? { processChecker } : {});
      if (active?.alive && active.record) {
        const rec = active.record;
        return {
          ok: false,
          operation: guard.op,
          busy: true,
          activeJobId: rec.jobId || '',
          error: `Операция «${guard.op}» не запущена: ${ws === baseKey ? `с Базой А (${ibFilePath || `${ibServer}\\${ibRef}`})` : `для папки «${ws}»`} ещё идёт фоновая операция 1С «${rec.operation || 'dump-files'}» (jobId=${rec.jobId || '?'}, PID 1cv8=${rec.platformPid || '?'}), и она держит Базу А. `
            + `Параллельный запуск дал бы «ошибку разделения доступа». Дождитесь завершения: onec_cr_sandbox_sync({ operation: "job_status", jobId: "${rec.jobId || ''}" }) или остановите её через job_cancel.`,
        };
      }
    }
  }

  const repoAddress = `tcp://${repoHost}:${repoPort}/${repoName}`;
  const psArgs = [
    '-NoProfile',
    '-ExecutionPolicy', 'Bypass',
    '-File', REPO_OPS_SCRIPT_PATH,
    '-Operation', guard.op,
    '-PlatformExe', platformExe || exeName,
    '-RepoAddress', repoAddress,
  ];
  if (ibFilePath) psArgs.push('-FilePath', ibFilePath);
  else psArgs.push('-Server', ibServer, '-Ref', ibRef);
  if (ibAuthMode && ibAuthMode !== 'auto') psArgs.push('-IbAuthMode', ibAuthMode);
  if (ibUser && ibAuthMode !== 'os' && ibAuthMode !== 'none') psArgs.push('-IbUser', ibUser);
  if (repoUser) psArgs.push('-RepoUser', repoUser);
  if (guard.objects.length > 0) psArgs.push('-Objects', guard.objects.join(','));
  if (guard.comment) psArgs.push('-Comment', guard.comment);
  if (safeOutputPath) psArgs.push('-OutputPath', safeOutputPath);
  if (safeSourceDir) psArgs.push('-SourceDir', safeSourceDir);
  if (guard.files.length > 0) psArgs.push('-Files', guard.files.join(','));
  if (safeVersionFrom) psArgs.push('-VersionFrom', safeVersionFrom);
  if (safeVersionTo) psArgs.push('-VersionTo', safeVersionTo);
  if (extensionName) psArgs.push('-Extension', extensionName);
  if (args.includeSubordinate) psArgs.push('-IncludeSubordinate');
  if (args.allowRootConfig) psArgs.push('-AllowRootConfig');
  if (args.updateDb) psArgs.push('-UpdateDb');
  if (args.force && args.confirmForce) psArgs.push('-Force');
  if (args.dryRun) psArgs.push('-DryRun');

  const runner = execRunner || execFileAsync;
  const env = {
    ...process.env,
    ONEC_CR_REPO_PASSWORD: repoPwd,
    ONEC_IB_PASSWORD: (ibAuthMode === 'os' || ibAuthMode === 'none') ? '' : ibPwd,
  };

  if (allowBackground && !args.dryRun && (spawnRunner || !execRunner)) {
    const rawWaitSec = (syncWaitSec === undefined || syncWaitSec === null || syncWaitSec === '') ? 90 : Number(syncWaitSec);
    const waitMs = Math.max(0, Number.isFinite(rawWaitSec) ? rawWaitSec : 90) * 1000;
    const stepMs = Math.max(20, Math.min(2000, Number(pollIntervalMs) || 1000));
    const jobId = String(jobMeta?.jobId || `crjob-${Date.now()}-${randomUUID().slice(0, 8)}`);
    const wsKeyDir = jobMeta?.workspaceDir || safeOutputPath || safeSourceDir || ibFilePath || repoName;
    const jobFile = getJobFilePath(jobId, wsKeyDir);
    const initSnap = inspectDumpProgress(safeOutputPath || '', '');
    writeJobRecordAtomic(jobFile, {
      ...(jobMeta && typeof jobMeta === 'object' ? jobMeta : {}),
      jobId,
      operation: guard.op,
      repoAddress,
      outputPath: safeOutputPath || '',
      sourceDir: safeSourceDir || '',
      status: 'starting',
      ...(baseKey ? { baseKey } : {}),
      initialFilesCount: initSnap.filesCount,
      startedAt: new Date().toISOString(),
    });
    if (jobMeta?.workspaceDir) {
      setActiveJobPointer(jobMeta.workspaceDir, {
        jobId,
        jobFile,
        operation: jobMeta.operation || guard.op,
      });
    }
    if (baseKey) setActiveJobPointer(baseKey, { jobId, jobFile, operation: guard.op });
    const releaseBase = () => { if (baseKey) clearActiveJobPointer(baseKey, jobId); };

    const bgArgs = [...psArgs, '-JobFile', jobFile];
    const spawner = spawnRunner || spawn;
    const stderrLog = getWrapperStderrLogPath(jobFile);
    let stderrFd = null;
    try {
      mkdirSync(dirname(stderrLog), { recursive: true });
      stderrFd = openSync(stderrLog, 'w');
    } catch { stderrFd = null; }
    let child;
    try {
      child = spawner('powershell.exe', bgArgs, buildBackgroundWrapperSpawnOptions(env, stderrFd));
    } finally {
      if (stderrFd !== null) { try { closeSync(stderrFd); } catch { /* ignore */ } }
    }
    if (stderrFd !== null) writeJobRecordAtomic(jobFile, { stderrLog });
    const withStderr = (msg) => {
      const tail = stderrFd !== null ? redactSecretsInText(readWrapperStderrTail(stderrLog), 2000) : '';
      return tail ? `${msg}\nstderr обёртки:\n${tail}` : msg;
    };
    if (child?.pid && typeof onSpawnPid === 'function') {
      try { onSpawnPid(child.pid); } catch { /* ignore */ }
    }
    if (child?.pid) writeJobRecordAtomic(jobFile, { wrapperPid: Number(child.pid) });

    let earlyExitCode = null;
    let earlySpawnErr = null;
    child?.on?.('error', (e) => { earlySpawnErr = e; });
    child?.on?.('exit', (code) => { earlyExitCode = code; });

    const deadline = Date.now() + waitMs;
    while (true) {
      const rec = readJobRecord(jobFile);
      if (rec?.platformPid && typeof onSpawnPid === 'function') {
        try { onSpawnPid(rec.platformPid); } catch { /* ignore */ }
      }
      if (signal?.aborted) {
        if (rec?.platformPid) killTrackedProcess(rec.platformPid, /1cv8|ibcmd|powershell|pwsh/i);
        if (rec?.wrapperPid) killTrackedProcess(rec.wrapperPid, /1cv8|ibcmd|powershell|pwsh/i);
        if (child?.pid) killTrackedProcess(child.pid, /1cv8|ibcmd|powershell|pwsh/i);
        writeJobRecordAtomic(jobFile, {
          status: 'cancelled',
          statusSetBy: 'node',
          finishedAt: new Date().toISOString(),
          error: 'Операция прервана пользователем',
        });
        if (jobMeta?.workspaceDir) clearActiveJobPointer(jobMeta.workspaceDir, jobId);
        releaseBase();
        return {
          ok: false,
          cancelled: true,
          operation: guard.op,
          repoAddress,
          jobId,
          jobFile,
          ...(profile?.id ? { profile } : {}),
          error: 'Операция прервана пользователем',
        };
      }
      if (rec?.status === 'completed') {
        releaseBase();
        if (jobMeta?.workspaceDir && !jobMeta?.keepActiveUntilFinalized) {
          clearActiveJobPointer(jobMeta.workspaceDir, jobId);
        }
        const stdout = redactSecretsInText(String(rec.logTail || ''), 24000);
        const bgFailureLine = detectCrFailureInOutput(stdout, { operation: guard.op });
        if (bgFailureLine) {
          return {
            ok: false,
            operation: guard.op,
            repoAddress,
            jobId,
            jobFile,
            ...(profile?.id ? { profile } : {}),
            error: withCrAccessHint(`1cv8 сообщил об ошибке, хотя код завершения нулевой: ${bgFailureLine}\n${stdout.trim()}`.trim()),
          };
        }
        return {
          ok: true,
          operation: guard.op,
          repoAddress,
          jobId,
          jobFile,
          ...(profile?.id ? { profile } : {}),
          objects: guard.objects,
          ...(guard.files.length > 0 ? { files: guard.files } : {}),
          ...(args.includeSubordinate ? { includeSubordinate: true } : {}),
          stdout: stdout.trim(),
        };
      }
      if (rec?.status === 'failed' || rec?.status === 'cancelled') {
        releaseBase();
        if (jobMeta?.workspaceDir) {
          clearActiveJobPointer(jobMeta.workspaceDir, jobId);
        }
        return {
          ok: false,
          operation: guard.op,
          repoAddress,
          jobId,
          jobFile,
          ...(profile?.id ? { profile } : {}),
          error: withCrAccessHint(redactSecretsInText(String(rec.error || rec.logTail || 'Операция 1cv8.exe завершилась с ошибкой.'), 4000).trim()),
        };
      }
      if (earlySpawnErr) {
        releaseBase();
        if (jobMeta?.workspaceDir) clearActiveJobPointer(jobMeta.workspaceDir, jobId);
        return { ok: false, operation: guard.op, repoAddress, jobId, error: earlySpawnErr.message || String(earlySpawnErr) };
      }
      if (earlyExitCode !== null && (!rec || rec.status === 'starting')) {
        // Exit code 0 before the wrapper transitions out of `starting` is also a failure
        // (e.g., PowerShell exited immediately without a console). Re-read once to avoid races.
        const recAfterExit = readJobRecord(jobFile);
        if (!recAfterExit || recAfterExit.status === 'starting') {
          releaseBase();
          if (jobMeta?.workspaceDir) clearActiveJobPointer(jobMeta.workspaceDir, jobId);
          writeJobRecordAtomic(jobFile, {
            status: 'failed',
            statusSetBy: 'node',
            finishedAt: new Date().toISOString(),
            exitCode: earlyExitCode,
            error: `Процесс powershell завершился (код ${earlyExitCode}), не отметив запуск 1cv8.exe. XML не выгружен.`,
          });
          const zeroHint = earlyExitCode === 0
            ? ' powershell вышел с кодом 0, не выполнив скрипт обёртки: так бывает, если его запустили без консоли.'
            : '';
          return { ok: false, operation: guard.op, repoAddress, jobId, jobFile, error: withStderr(`Процесс powershell/1cv8 завершился до старта выгрузки (код ${earlyExitCode}).${zeroHint}`) };
        }
        continue;
      }
      if (Date.now() >= deadline) {
        try { child?.unref?.(); } catch { /* ignore */ }
        const curRec = rec || readJobRecord(jobFile) || { status: 'running', outputPath: safeOutputPath || '', startedAt: new Date().toISOString() };
        const evalRes = evaluateJobProgress(curRec);
        writeJobRecordAtomic(jobFile, {
          lastProgress: evalRes.progress,
          lastActivityAt: evalRes.lastActivityAt,
        });
        return {
          ok: true,
          inProgress: true,
          status: 'in_progress',
          operation: guard.op,
          repoAddress,
          jobId,
          jobFile,
          ...(profile?.id ? { profile } : {}),
          platformPid: Number(curRec.platformPid || 0),
          wrapperPid: Number(curRec.wrapperPid || 0),
          elapsedSec: evalRes.elapsedSec,
          progress: evalRes.progress,
        };
      }
      await new Promise((r) => setTimeout(r, stepMs));
    }
  }

  const HEAVY_CR_OPS = new Set(['update', 'dump-files', 'load-files', 'dump', 'commit']);
  const maxTimeoutSec = guard.op === 'update' ? CR_UPDATE_TIMEOUT_SEC : 14400;
  const defaultTimeout = guard.op === 'update' ? CR_UPDATE_TIMEOUT_SEC : (HEAVY_CR_OPS.has(guard.op) ? 3600 : 600);
  const timeoutSec = Math.max(30, Math.min(maxTimeoutSec, Number(args.timeoutSec) || defaultTimeout));
  let spawnedPid = 0;
  const trackSpawnPid = (pid) => {
    const n = Number(pid || 0);
    if (n > 0) spawnedPid = n;
    if (typeof onSpawnPid === 'function') onSpawnPid(pid);
  };

  try {
    const res = await runner('powershell.exe', psArgs, {
      env,
      timeout: timeoutSec * 1000,
      maxBuffer: 16 * 1024 * 1024,
      windowsHide: true,
      ...(signal ? { signal } : {}),
      onSpawnPid: trackSpawnPid,
    });
    const stdout = redactSecretsInText(String(res?.stdout || ''), 24000);
    const stderr = redactSecretsInText(String(res?.stderr || ''), 4000);
    if (!args.dryRun) {
      const failureLine = detectCrFailureInOutput(`${stdout}\n${stderr}`, { operation: guard.op });
      if (failureLine) {
        return {
          ok: false,
          operation: guard.op,
          repoAddress,
          ...(profile?.id ? { profile } : {}),
          error: withCrAccessHint(`${failureLine}\n${[stdout.trim(), stderr.trim()].filter(Boolean).join('\n')}`.trim()),
        };
      }
    }
    const connectionConfirmed = guard.op === 'status' && !args.dryRun ? CR_REPORT_MARKERS_RX.test(stdout) : undefined;
    const summary = guard.op === 'status' ? summarizeCrStatusReport(stdout, repoAddress) : '';
    return {
      ok: true,
      operation: guard.op,
      repoAddress,
      ...(profile?.id ? { profile } : {}),
      ...(summary ? { summary } : {}),
      ...(typeof connectionConfirmed === 'boolean' ? { connectionConfirmed } : {}),
      objects: guard.objects,
      ...(guard.files.length > 0 ? { files: guard.files } : {}),
      ...(args.includeSubordinate ? { includeSubordinate: true } : {}),
      stdout: stdout.trim(),
      ...(stderr.trim() ? { stderr: stderr.trim() } : {}),
    };
  } catch (err) {
    const isTimeout = Boolean(err?.timedOut || err?.code === 'ETIMEDOUT' || err?.killed || err?.signal === 'SIGTERM');
    if (isTimeout) {
      const pidToKill = Number(err?.pid || spawnedPid || 0);
      if (pidToKill > 0) {
        try { killTrackedProcess(pidToKill, /1cv8|ibcmd|powershell|pwsh/i); } catch { /* ignore */ }
      }
    }
    const rawDetail = redactSecretsInText(String(err?.stderr || err?.stdout || err?.message || err), 4000).trim();
    const timeoutPrefix = isTimeout
      ? `Таймаут операции "${guard.op}" (${timeoutSec}с): процесс 1cv8/powershell не завершился вовремя и был принудительно остановлен. Для долгих операций передайте timeoutSec (до ${maxTimeoutSec}).`
      : '';
    const msg = timeoutPrefix
      ? (rawDetail && !/^Превышен таймаут/.test(rawDetail) ? `${timeoutPrefix}\n${rawDetail}` : timeoutPrefix)
      : rawDetail;
    const modifiedUnlockHint = guard.op === 'unlock' && !args.force && /(?:был(?:и|а)?\s+измен[её]н|was\s+modified)/i.test(msg);
    return {
      ok: false,
      operation: guard.op,
      repoAddress,
      ...(profile?.id ? { profile } : {}),
      ...(modifiedUnlockHint ? { modifiedObjectRequiresForce: true } : {}),
      error: modifiedUnlockHint
        ? `${msg}\nПодсказка: объект был локально изменён в Базе А (например, после prepare_cr_push). Чтобы отменить захват со сбросом локальных изменений в Базе А, повторите unlock с force: true, confirmForce: true.`
        : withCrAccessHint(msg),
    };
  }
}
