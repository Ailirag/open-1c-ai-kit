// Clean-room MIT two-base 1C CR Sandbox Sync: CR (Base A) <-> local Git XML <-> Dev Sandbox (Base B).
import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  clearActiveJobPointer,
  evaluateJobProgress,
  findActiveJobForWorkspace,
  findJobById,
  killTrackedProcess,
  writeJobRecordAtomic,
} from './cr-job-tracker.js';
import {
  executeCrRepoOperation,
  looksLikeProdCrTarget,
  normalizeRelativeXmlFiles,
  redactSecretsInText,
  REPO_OPS_SCRIPT_PATH,
  resolveCrConnectionContext,
  ROOT_CONFIG_FILE_RX,
  sanitizeCrTextArg,
} from './cr-repo-manager.js';
import { lockFileToCurrentUser, writeLockedFile } from './file-acl.js';
import { resolvePreferredIbcmd } from './platform-tools.js';

const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });

// Exact IBM866 (OEM CP866) Unicode mapping for bytes 0x80..0xFF.
const CP866_HIGH_TABLE =
  // 0x80..0x8F (А..П)
  '\u0410\u0411\u0412\u0413\u0414\u0415\u0416\u0417\u0418\u0419\u041A\u041B\u041C\u041D\u041E\u041F' +
  // 0x90..0x9F (Р..Я)
  '\u0420\u0421\u0422\u0423\u0424\u0425\u0426\u0427\u0428\u0429\u042A\u042B\u042C\u042D\u042E\u042F' +
  // 0xA0..0xAF (а..п)
  '\u0430\u0431\u0432\u0433\u0434\u0435\u0436\u0437\u0438\u0439\u043A\u043B\u043C\u043D\u043E\u043F' +
  // 0xB0..0xBF
  '\u2591\u2592\u2593\u2502\u2524\u2561\u2562\u2556\u2555\u2563\u2551\u2557\u255D\u255C\u255B\u2510' +
  // 0xC0..0xCF
  '\u2514\u2534\u252C\u251C\u2500\u253C\u255E\u255F\u255A\u2554\u2569\u2566\u2560\u2550\u256C\u2567' +
  // 0xD0..0xDF
  '\u2568\u2564\u2565\u2559\u2558\u2552\u2553\u256B\u256A\u2518\u250C\u2588\u2584\u258C\u2590\u2580' +
  // 0xE0..0xEF (р..я)
  '\u0440\u0441\u0442\u0443\u0444\u0445\u0446\u0447\u0448\u0449\u044A\u044B\u044C\u044D\u044E\u044F' +
  // 0xF0..0xFF (Ё, ё, Є, є, Ї, ї, Ў, ў, °, ∙, ·, √, №, ¤, ■, NBSP)
  '\u0401\u0451\u0404\u0454\u0407\u0457\u040E\u045E\u00B0\u2219\u00B7\u221A\u2116\u00A4\u25A0\u00A0';

export function parseCrRepoAddress(rawValue) {
  const s = String(rawValue || '').trim();
  if (!s) return { isUrl: false, repoHost: null, repoPort: null, repoName: '' };
  const m = s.match(/^tcp:\/\/([^/:\\\s]+)(?::(\d+))?(?:[\\/](.*))?$/i);
  if (m) {
    return {
      isUrl: true,
      repoHost: String(m[1] || '').trim() || null,
      repoPort: m[2] ? Number(m[2]) || null : null,
      repoName: String(m[3] || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, ''),
    };
  }
  return {
    isUrl: false,
    repoHost: null,
    repoPort: null,
    repoName: s.replace(/\\/g, '/').replace(/^\/+|\/+$/g, ''),
  };
}

function translitRuAscii(str = '') {
  const map = {
    а: 'a', б: 'b', в: 'v', г: 'g', д: 'd', е: 'e', ё: 'yo', ж: 'zh', з: 'z', и: 'i', й: 'y', к: 'k', л: 'l', м: 'm', н: 'n', о: 'o',
    п: 'p', р: 'r', с: 's', т: 't', у: 'u', ф: 'f', х: 'h', ц: 'ts', ч: 'ch', ш: 'sh', щ: 'sch', ъ: '', ы: 'y', ь: '', э: 'e', ю: 'yu', я: 'ya',
  };
  return String(str || '').toLowerCase().split('').map((ch) => map[ch] ?? ch).join('');
}

export function shortStableHash4(str = '') {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, '0').slice(0, 4);
}

export function normalizeCrBindingEntry(raw, idx = 0, cfDefaults = {}, layout = 'flat') {
  const rawKind = String(raw?.kind || '').trim().toLowerCase();
  const extensionName = String(raw?.extensionName || '').trim();
  const kind = rawKind === 'cfe' || (rawKind !== 'cf' && Boolean(extensionName)) ? 'cfe' : 'cf';
  const asciiSlug = translitRuAscii(extensionName || `ext_${idx}`)
    .replace(/[^a-z0-9.-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 32) || `ext_${idx}`;
  const fallbackId = kind === 'cf'
    ? 'cf'
    : `cfe_${asciiSlug}_${shortStableHash4(extensionName || String(idx))}`;
  const cleanId = String(raw?.id || fallbackId).trim().replace(/[^\w.-]/g, '_') || fallbackId;
  const inheritAuthFromCf = kind === 'cfe' ? raw?.inheritAuthFromCf !== false : false;
  const defaultSubdir = kind === 'cf'
    ? (layout === 'multi_root' ? 'src/cf' : '')
    : (extensionName ? `src/cfe/${extensionName}` : `src/cfe/${cleanId}`);
  const rawSubdir = raw?.subdir !== undefined
    ? String(raw.subdir || '').trim().replace(/^[/\\]+|[/\\]+$/g, '').replace(/\\/g, '/')
    : defaultSubdir;
  const parsedName = parseCrRepoAddress(raw?.repoName || (kind === 'cf' ? cfDefaults.repoName : '') || '');
  const parsedHost = parseCrRepoAddress(raw?.repoHost || '');
  const effectiveHost = parsedName.repoHost || parsedHost.repoHost || String(raw?.repoHost || cfDefaults.repoHost || '').trim();
  const effectivePort = parsedName.repoPort || parsedHost.repoPort || Number(raw?.repoPort || cfDefaults.repoPort) || 1542;
  return {
    id: cleanId,
    kind,
    extensionName: kind === 'cfe' ? extensionName : '',
    enabled: raw?.enabled !== false,
    repoHost: inheritAuthFromCf ? String(cfDefaults.repoHost || '').trim() : effectiveHost,
    repoPort: inheritAuthFromCf ? (Number(cfDefaults.repoPort) || 1542) : effectivePort,
    repoName: parsedName.repoName || parsedHost.repoName || '',
    repoUser: inheritAuthFromCf ? String(cfDefaults.repoUser || '').trim() : String(raw?.repoUser || cfDefaults.repoUser || '').trim(),
    inheritAuthFromCf,
    subdir: rawSubdir,
    workspaceDir: String(raw?.workspaceDir || '').trim(),
  };
}

export function decodeWindowsCliBuffer(buf, opts = {}) {
  if (!buf) return '';
  if (typeof buf === 'string') return buf;
  const bytes = Buffer.isBuffer(buf)
    ? buf
    : (buf instanceof Uint8Array ? buf : Buffer.from(String(buf)));
  if (bytes.length === 0) return '';
  try {
    return UTF8_FATAL_DECODER.decode(bytes);
  } catch {
    if (process.platform === 'win32' || opts.forceCp866) {
      let out = '';
      for (let i = 0; i < bytes.length; i += 1) {
        const b = bytes[i];
        out += b < 0x80 ? String.fromCharCode(b) : CP866_HIGH_TABLE[b - 0x80];
      }
      return out;
    }
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('utf8');
  }
}

export function runExecNoStdin(file, args = [], opts = {}) {
  const timeoutMs = Math.max(0, Number(opts.timeout) || 0);
  const maxBuf = Math.max(1024 * 1024, Number(opts.maxBuffer) || 16 * 1024 * 1024);
  const signal = opts.signal || null;
  const onSpawnPid = typeof opts.onSpawnPid === 'function' ? opts.onSpawnPid : null;
  return new Promise((resolvePromise, rejectPromise) => {
    if (signal?.aborted) {
      const e = new Error('Операция остановлена пользователем.');
      e.code = 'ABORT_ERR';
      rejectPromise(e);
      return;
    }
    const child = spawn(file, args, {
      cwd: opts.cwd || undefined,
      env: opts.env || process.env,
      windowsHide: opts.windowsHide !== false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (child?.pid && onSpawnPid) {
      try { onSpawnPid(child.pid); } catch { /* ignore */ }
    }
    const outChunks = [];
    const errChunks = [];
    let totalBytes = 0;
    let settled = false;
    let timer = null;
    const cleanup = () => {
      if (timer) { clearTimeout(timer); timer = null; }
      if (signal && onAbort) {
        try { signal.removeEventListener('abort', onAbort); } catch { /* ignore */ }
      }
    };
    const killTree = () => {
      if (child?.pid && process.platform === 'win32') {
        killTrackedProcess(child.pid, /1cv8|ibcmd|powershell|pwsh|git|node/i);
      } else {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
      }
    };
    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      killTree();
      const e = new Error('Операция остановлена пользователем.');
      e.code = 'ABORT_ERR';
      e.stdout = decodeWindowsCliBuffer(Buffer.concat(outChunks));
      e.stderr = decodeWindowsCliBuffer(Buffer.concat(errChunks));
      rejectPromise(e);
    };
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
    if (timeoutMs > 0) {
      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        killTree();
        const e = new Error(`Превышен таймаут ${Math.round(timeoutMs / 1000)} с при запуске ${file}`);
        e.stdout = decodeWindowsCliBuffer(Buffer.concat(outChunks));
        e.stderr = decodeWindowsCliBuffer(Buffer.concat(errChunks));
        rejectPromise(e);
      }, timeoutMs);
    }
    const pushChunk = (arr, chunk) => {
      totalBytes += chunk.length;
      if (totalBytes <= maxBuf) arr.push(chunk);
      if (!settled) {
        const txt = decodeWindowsCliBuffer(chunk);
        if (/(?:Имя пользователя:|Пароль:|Для выполнения операции требуется аутентификация|User name:|Password:)/i.test(txt)) {
          settled = true;
          cleanup();
          killTree();
          const e = new Error('Требуется аутентификация в информационной базе 1С (ibcmd запросил логин/пароль).');
          e.stdout = decodeWindowsCliBuffer(Buffer.concat(outChunks));
          e.stderr = decodeWindowsCliBuffer(Buffer.concat(errChunks));
          rejectPromise(e);
        }
      }
    };
    child.stdout?.on('data', (c) => pushChunk(outChunks, c));
    child.stderr?.on('data', (c) => pushChunk(errChunks, c));
    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      rejectPromise(err);
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      cleanup();
      const stdout = decodeWindowsCliBuffer(Buffer.concat(outChunks));
      const stderr = decodeWindowsCliBuffer(Buffer.concat(errChunks));
      if (code === 0) {
        resolvePromise({ stdout, stderr });
      } else {
        const e = new Error(stderr.trim() || stdout.trim() || `Process exited with code ${code}`);
        e.code = code;
        e.stdout = stdout;
        e.stderr = stderr;
        rejectPromise(e);
      }
    });
  });
}

const execFileAsync = runExecNoStdin;

export const XML_DIR_TO_1C_TYPE = Object.freeze({
  Catalogs: 'Catalog',
  Documents: 'Document',
  CommonModules: 'CommonModule',
  DataProcessors: 'DataProcessor',
  Reports: 'Report',
  InformationRegisters: 'InformationRegister',
  AccumulationRegisters: 'AccumulationRegister',
  AccountingRegisters: 'AccountingRegister',
  CalculationRegisters: 'CalculationRegister',
  Enums: 'Enum',
  Constants: 'Constant',
  CommonForms: 'CommonForm',
  CommonTemplates: 'CommonTemplate',
  CommonCommands: 'CommonCommand',
  CommonPictures: 'CommonPicture',
  CommonAttributes: 'CommonAttribute',
  Subsystems: 'Subsystem',
  Roles: 'Role',
  SessionParameters: 'SessionParameter',
  FilterCriteria: 'FilterCriterion',
  EventSubscriptions: 'EventSubscription',
  ScheduledJobs: 'ScheduledJob',
  FunctionalOptions: 'FunctionalOption',
  FunctionalOptionsParameters: 'FunctionalOptionsParameter',
  DefinedTypes: 'DefinedType',
  SettingsStorages: 'SettingsStorage',
  DocumentJournals: 'DocumentJournal',
  DocumentNumerators: 'DocumentNumerator',
  Sequences: 'Sequence',
  ChartsOfCharacteristicTypes: 'ChartOfCharacteristicTypes',
  ChartsOfAccounts: 'ChartOfAccounts',
  ChartsOfCalculationTypes: 'ChartOfCalculationTypes',
  BusinessProcesses: 'BusinessProcess',
  Tasks: 'Task',
  ExchangePlans: 'ExchangePlan',
  HTTPServices: 'HTTPService',
  WebServices: 'WebService',
  XDTOPackages: 'XDTOPackage',
  WSReferences: 'WSReference',
  ExternalDataSources: 'ExternalDataSource',
  CommandGroups: 'CommandGroup',
  StyleItems: 'StyleItem',
  Styles: 'Style',
  Languages: 'Language',
  Bots: 'Bot',
  IntegrationServices: 'IntegrationService',
});

const SUBORDINATE_DIR_TO_1C_TYPE = Object.freeze({
  Forms: 'Form',
  Templates: 'Template',
  Commands: 'Command',
});

const IGNORED_SYNC_FILES = new Set([
  'configdumpinfo.xml',
  '.gitignore',
  '.gitattributes',
]);

/**
 * Преобразует список относительных путей иерархической XML-выгрузки 1С в канонические имена объектов метаданных 1С.
 */
export function mapXmlPathsTo1cObjects(relPaths = []) {
  const cleanPaths = normalizeRelativeXmlFiles(relPaths).filter((p) => {
    const low = p.toLowerCase();
    if (low.startsWith('.git/')) return false;
    if (IGNORED_SYNC_FILES.has(low)) return false;
    return true;
  });

  const detailedSet = new Set();
  const topLevelSet = new Set();
  const ownerSubordinates = new Map();
  const rootConfigFiles = [];
  const unmappedFiles = [];
  const loadableFiles = [];
  let hasSubordinateChanges = false;

  for (const relPath of cleanPaths) {
    if (ROOT_CONFIG_FILE_RX.test(relPath)) {
      rootConfigFiles.push(relPath);
      loadableFiles.push(relPath);
      continue;
    }
    const segs = relPath.split('/').filter(Boolean);
    if (segs.length < 2) {
      unmappedFiles.push(relPath);
      continue;
    }
    const mdType = XML_DIR_TO_1C_TYPE[segs[0]];
    if (!mdType) {
      unmappedFiles.push(relPath);
      continue;
    }

    const objRaw = segs[1];
    const objName = segs.length === 2 && objRaw.toLowerCase().endsWith('.xml')
      ? objRaw.slice(0, -4)
      : objRaw;
    if (!objName || objName.startsWith('.')) {
      unmappedFiles.push(relPath);
      continue;
    }

    const ownerFull = `${mdType}.${objName}`;
    topLevelSet.add(ownerFull);
    loadableFiles.push(relPath);

    const subDir = segs[2];
    const subType = subDir ? SUBORDINATE_DIR_TO_1C_TYPE[subDir] : '';
    if (subType && segs.length >= 4) {
      const subRaw = segs[3];
      const subName = segs.length === 4 && subRaw.toLowerCase().endsWith('.xml')
        ? subRaw.slice(0, -4)
        : subRaw;
      if (subName) {
        const detailed = `${ownerFull}.${subType}.${subName}`;
        detailedSet.add(detailed);
        hasSubordinateChanges = true;
        if (!ownerSubordinates.has(ownerFull)) ownerSubordinates.set(ownerFull, new Set());
        ownerSubordinates.get(ownerFull).add(detailed);
        continue;
      }
    }

    detailedSet.add(ownerFull);
  }

  const topLevelObjects = [...topLevelSet];
  const detailedObjects = [...detailedSet];

  return {
    ok: unmappedFiles.length === 0,
    objects: topLevelObjects,
    topLevelObjects,
    detailedObjects,
    hasSubordinateChanges,
    includeSubordinateRecommended: hasSubordinateChanges,
    rootConfigFiles,
    unmappedFiles,
    loadableFiles,
  };
}

/**
 * Разбирает текстовый отчёт 1С `/ConfigurationRepositoryReport ... -ReportFormat txt`.
 */
export function parseCrHistoryReport(reportText = '') {
  const rawText = String(reportText || '').replace(/^\uFEFF/, '');
  const metaMatch = rawText.match(/ONEC_CR_REPORT_META\s+lines=\d+\s+maxVersion=(\d+)/);
  const metaMaxVer = metaMatch ? (Number(metaMatch[1]) || 0) : 0;
  const lines = rawText.split(/\r?\n/);
  const revisions = [];
  let current = null;
  let section = '';

  const flush = () => {
    if (!current) return;
    current.allObjects = [...new Set([...current.added, ...current.modified, ...current.deleted])];
    revisions.push(current);
    current = null;
    section = '';
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    const verMatch = trimmed.match(/^(?:Версия(?:\s+хранилища)?|Version)\s*(?::|№|#)?\s*(\d+)(?:\s|$)/i);
    if (verMatch) {
      flush();
      current = {
        version: Number(verMatch[1]),
        user: '',
        date: '',
        time: '',
        comment: '',
        added: [],
        modified: [],
        deleted: [],
        allObjects: [],
      };
      section = 'header';
      continue;
    }
    if (!current) continue;

    const userMatch = trimmed.match(/^(?:Пользователь|User)\s*:\s*(.+)$/i);
    if (userMatch) { current.user = userMatch[1].trim(); section = 'header'; continue; }
    const dateMatch = trimmed.match(/^(?:Дата создания|Creation date)\s*:\s*(.+)$/i);
    if (dateMatch) { current.date = dateMatch[1].trim(); section = 'header'; continue; }
    const timeMatch = trimmed.match(/^(?:Время создания|Creation time)\s*:\s*(.+)$/i);
    if (timeMatch) { current.time = timeMatch[1].trim(); section = 'header'; continue; }
    if (/^(?:Версия конфигурации|Configuration version)\s*:/i.test(trimmed)) { section = 'header'; continue; }
    if (/^(?:Комментарий|Comment)\s*:/i.test(trimmed)) {
      const rest = trimmed.replace(/^(?:Комментарий|Comment)\s*:\s*/i, '').trim();
      if (rest) current.comment = rest;
      section = 'comment';
      continue;
    }
    if (/^(?:Добавлены|Added)(?:\s|$|:)/i.test(trimmed)) { section = 'added'; continue; }
    if (/^(?:Изменены|Modified|Changed)(?:\s|$|:)/i.test(trimmed)) { section = 'modified'; continue; }
    if (/^(?:Удалены|Deleted|Removed)(?:\s|$|:)/i.test(trimmed)) { section = 'deleted'; continue; }

    if (!trimmed) continue;

    if (section === 'comment') {
      current.comment = current.comment ? `${current.comment}\n${trimmed}` : trimmed;
    } else if (section === 'added') {
      current.added.push(trimmed);
    } else if (section === 'modified') {
      current.modified.push(trimmed);
    } else if (section === 'deleted') {
      current.deleted.push(trimmed);
    }
  }
  flush();

  const latestVersion = revisions.reduce((max, r) => Math.max(max, Number(r.version) || 0), metaMaxVer);
  return { revisions, latestVersion };
}

function extractObjectTailIdentifier(fullName = '') {
  const parts = String(fullName || '').trim().split('.').filter(Boolean);
  if (parts.length < 2) return '';
  return parts[1].toLowerCase();
}

export function normalizePathForCompare(p = '') {
  const raw = String(p || '').trim();
  if (!raw) return '';
  const abs = resolve(raw).replace(/[\\/]+$/, '');
  return process.platform === 'win32' ? abs.toLowerCase() : abs;
}

export function assertDistinctSandboxPaths(crBaseFilePath = '', devBasePath = '') {
  const cleanDev = String(devBasePath || '').trim();
  if (!cleanDev) {
    return {
      ok: false,
      error: 'Не указан путь к файловой Базе Б (dev-песочнице без ХР, параметр devBasePath или настройка crSandbox.devBasePath).',
    };
  }
  if (looksLikeProdCrTarget({ ibFilePath: cleanDev })) {
    return {
      ok: false,
      error: `Путь Базы Б «${cleanDev}» похож на продовую базу — запуск ibcmd заблокирован политикой безопасности.`,
    };
  }
  const cleanCr = String(crBaseFilePath || '').trim();
  if (cleanCr && normalizePathForCompare(cleanCr) === normalizePathForCompare(cleanDev)) {
    return {
      ok: false,
      sameInfobase: true,
      error: 'Запрещено указывать одну и ту же базу как Базу А (привязанную к ХР) и Базу Б (dev-песочницу для ibcmd)! Сделайте отдельную локальную копию для Базы Б.',
    };
  }
  return { ok: true, devBasePath: cleanDev, targetLabel: cleanDev };
}

export function resolveServerApplyEngine(crConn) {
  const raw = String(crConn?.devBaseApplyEngine || 'auto').trim().toLowerCase();
  if (raw === 'designer') return 'designer';
  if (raw === 'ibcmd') return 'ibcmd';
  const hasDbTarget = Boolean(String(crConn?.devBaseDbServer || '').trim() || String(crConn?.devBaseDbName || '').trim());
  if (hasDbTarget) return 'ibcmd';
  const hasClusterTarget = Boolean(
    String(crConn?.devBaseServer || '').trim()
    || String(crConn?.devBaseRef || '').trim()
    || String(crConn?.devBaseStandId || '').trim(),
  );
  return hasClusterTarget ? 'designer' : 'ibcmd';
}

export function assertDistinctSandboxTarget(crConn = {}) {
  if (crConn.devBaseStandInvalidKind) {
    return {
      ok: false,
      error: `База Б (devBaseStandId) должна быть файловой или серверной ИБ, а выбрана база типа «${crConn.devBaseStandInvalidKind}».`,
    };
  }
  if (crConn.standId && crConn.devBaseStandId && crConn.standId === crConn.devBaseStandId) {
    return {
      ok: false,
      sameInfobase: true,
      error: 'Запрещено указывать один и тот же стенд как Базу А (привязанную к ХР) и Базу Б (песочницу для apply_dev)!',
    };
  }

  const kind = crConn.devBaseKind === 'server' ? 'server' : 'file';
  if (kind === 'file') {
    return assertDistinctSandboxPaths(crConn.ibFilePath, crConn.devBasePath);
  }

  const engine = resolveServerApplyEngine(crConn);
  const crSrv = String(crConn.ibServer || '').trim().toLowerCase();
  const crRef = String(crConn.ibRef || '').trim().toLowerCase();
  const devSrv = String(crConn.devBaseServer || '').trim();
  const devRef = String(crConn.devBaseRef || '').trim();
  const dbSrv = String(crConn.devBaseDbServer || '').trim();
  const dbName = String(crConn.devBaseDbName || '').trim();
  const dbms = String(crConn.devBaseDbms || 'MSSQLServer').trim();

  if (crSrv && crRef && devSrv && devRef && crSrv === devSrv.toLowerCase() && crRef === devRef.toLowerCase()) {
    return {
      ok: false,
      sameInfobase: true,
      error: `Запрещено указывать одну и ту же серверную базу (${devSrv}\\${devRef}) как Базу А (ХР) и Базу Б (песочницу)!`,
    };
  }

  if (engine === 'ibcmd') {
    if (!dbSrv || !dbName) {
      return {
        ok: false,
        error: 'Для серверной Базы Б в режиме ibcmd укажите «Сервер СУБД» (devBaseDbServer, например db-dev-01) и «Имя БД в СУБД» (devBaseDbName) — либо переключите способ заливки Базы Б на «Конфигуратор 1cv8 (кластер 1С)».',
      };
    }
    if (looksLikeProdCrTarget({ ibServer: dbSrv, ibRef: dbName }) || (devSrv && looksLikeProdCrTarget({ ibServer: devSrv, ibRef: devRef || dbName }))) {
      return {
        ok: false,
        error: `Серверная База Б (${dbms}://${dbSrv}/${dbName}) похожа на продовую БД — запуск ibcmd заблокирован политикой безопасности.`,
      };
    }
    if (crRef && dbName.toLowerCase() === crRef) {
      return {
        ok: false,
        sameInfobase: true,
        error: `Имя БД Базы Б в СУБД («${dbName}») совпадает с именем серверной Базы А (ХР)! Укажите отдельную БД без привязки к Хранилищу 1С.`,
      };
    }
    if (crConn.devBaseDbAuthMode === 'sql' && !String(crConn.devBaseDbUser || '').trim()) {
      return {
        ok: false,
        error: 'Для SQL-авторизации СУБД (devBaseDbAuthMode="sql") укажите логин СУБД (devBaseDbUser) либо переключите на доменную Windows-авторизацию (devBaseDbAuthMode="os").',
      };
    }
    return {
      ok: true,
      devBaseKind: 'server',
      applyEngine: 'ibcmd',
      devBaseDbms: dbms,
      devBaseDbServer: dbSrv,
      devBaseDbName: dbName,
      targetLabel: `${dbms}://${dbSrv}/${dbName}`,
    };
  }

  if (!devSrv || !devRef) {
    return {
      ok: false,
      error: 'Для серверной Базы Б в режиме Конфигуратора 1cv8 укажите серверный стенд (devBaseStandId) либо «Сервер кластера 1С» (devBaseServer) и «Имя ИБ» (devBaseRef).',
    };
  }
  if (looksLikeProdCrTarget({ ibServer: devSrv, ibRef: devRef })) {
    return {
      ok: false,
      error: `Серверная База Б (${devSrv}\\${devRef}) похожа на продовую базу — операция заблокирована политикой безопасности.`,
    };
  }
  return {
    ok: true,
    devBaseKind: 'server',
    applyEngine: 'designer',
    devBaseServer: devSrv,
    devBaseRef: devRef,
    targetLabel: `${devSrv}\\${devRef}`,
  };
}

export function buildIbcmdBaseAExportArgs({
  configPath = '',
  dbPath = '',
  dataDir = '',
  workspaceDir = '',
  incremental = false,
  threads = 3,
  extensionName = '',
  authMode = 'auto',
  user = '',
  password = '',
} = {}) {
  const safeThreads = Math.max(1, Math.min(16, Number(threads) || 3));
  const auth = [];
  const cleanAuth = String(authMode || 'auto').trim().toLowerCase();
  if (cleanAuth !== 'os' && cleanAuth !== 'none') {
    if (String(user || '').trim()) auth.push(`--user=${String(user).trim()}`);
    if (String(password || '')) auth.push(`--password=${String(password)}`);
  }
  const args = [
    'config',
    'export',
    ...(configPath ? [`--config=${configPath}`] : [`--db-path=${dbPath}`]),
    ...(dataDir ? [`--data=${dataDir}`] : []),
    ...auth,
    `--threads=${safeThreads}`,
  ];
  const cleanExt = String(extensionName || '').trim();
  if (cleanExt) args.push(`--extension=${cleanExt}`);
  if (incremental) args.push('--sync');
  args.push(workspaceDir);
  return args;
}

export function buildIbcmdExtensionCreateArgs({
  devBasePath = '',
  dbPath = '',
  configPath = '',
  dataDir = '',
  extensionName = '',
  namePrefix = '',
  authMode = 'auto',
  user = '',
  password = '',
} = {}) {
  const cleanExt = String(extensionName || '').trim();
  if (!cleanExt) throw new Error('Не указано имя расширения (extensionName) для ibcmd extension create.');
  const effectiveDbPath = String(devBasePath || dbPath || '').trim();
  if (!configPath && !effectiveDbPath) {
    throw new Error('Не указан путь к Базе Б (devBasePath/dbPath) или configPath для ibcmd extension create.');
  }
  const auth = [];
  const cleanAuth = String(authMode || 'auto').trim().toLowerCase();
  if (cleanAuth !== 'os' && cleanAuth !== 'none') {
    if (String(user || '').trim()) auth.push(`--user=${String(user).trim()}`);
    if (String(password || '')) auth.push(`--password=${String(password)}`);
  }
  const targetFlag = configPath
    ? `--config=${resolve(configPath)}`
    : `--db-path=${resolve(effectiveDbPath)}`;
  const args = [
    'infobase',
    'config',
    'extension',
    'create',
    targetFlag,
    ...(dataDir ? [`--data=${resolve(dataDir)}`] : []),
    ...auth,
    `--name=${cleanExt}`,
  ];
  if (String(namePrefix || '').trim()) args.push(`--name-prefix=${String(namePrefix).trim()}`);
  return args;
}

export function buildIbcmdServerConfigYaml({
  dbms = 'MSSQLServer',
  dbServer = '',
  dbName = '',
  dbAuthMode = 'os',
  dbUser = '',
  dbPwd = '',
} = {}) {
  const cleanDbms = ['MSSQLServer', 'PostgreSQL', 'IBMDB2', 'OracleDatabase'].includes(dbms) ? dbms : 'MSSQLServer';
  const cleanSrv = String(dbServer || '').trim();
  const cleanName = String(dbName || '').trim();
  const cleanUser = String(dbUser || '').trim();
  if (/[\r\n\0]/.test(cleanSrv) || /[\r\n\0]/.test(cleanName) || /[\r\n\0]/.test(cleanUser) || /[\r\n\0]/.test(String(dbPwd || ''))) {
    throw new Error('Параметры подключения к СУБД содержат недопустимые управляющие символы.');
  }
  const lines = [
    'database:',
    `  dbms: ${JSON.stringify(cleanDbms)}`,
    `  server: ${JSON.stringify(cleanSrv)}`,
    `  name: ${JSON.stringify(cleanName)}`,
  ];
  if (dbAuthMode === 'sql') {
    if (cleanUser) lines.push(`  user: ${JSON.stringify(cleanUser)}`);
    if (dbPwd) lines.push(`  password: ${JSON.stringify(String(dbPwd))}`);
  }
  return `${lines.join('\n')}\n`;
}

async function writePrivateTempConfigYaml(filePath, yamlContent) {
  await writeLockedFile(filePath, yamlContent, 'utf8');
}

function normalizeTextForDiff(text = '') {
  return String(text || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
}

function sanitizeGitBranchName(raw = '') {
  const b = String(raw || '').trim();
  if (!b) return '';
  if (!/^[A-Za-z0-9._/-]{1,120}$/.test(b) || b.includes('..') || b.startsWith('-') || b.startsWith('/') || b.endsWith('/')) {
    throw new Error(`Некорректное имя ветки Git: «${b}».`);
  }
  return b;
}

function readSyncMeta(workspaceDir) {
  const metaPath = join(workspaceDir, '.git', 'onec-cr-sync.json');
  if (!existsSync(metaPath)) return null;
  try {
    return JSON.parse(readFileSync(metaPath, 'utf8'));
  } catch {
    return null;
  }
}

function writeSyncMeta(workspaceDir, meta) {
  const gitDir = join(workspaceDir, '.git');
  if (!existsSync(gitDir)) return;
  writeFileSync(join(gitDir, 'onec-cr-sync.json'), `${JSON.stringify(meta, null, 2)}\n`, 'utf8');
}

export function readCrSandboxState(workspaceDir) {
  const stPath = join(workspaceDir, '.git', 'onec-cr-state.json');
  const empty = { baseCrVersions: {}, lockedByUs: {}, baseAOccupiedBySlot: null };
  if (!existsSync(stPath)) return empty;
  try {
    const parsed = JSON.parse(readFileSync(stPath, 'utf8'));
    return {
      baseCrVersions: parsed?.baseCrVersions && typeof parsed.baseCrVersions === 'object' ? parsed.baseCrVersions : {},
      lockedByUs: parsed?.lockedByUs && typeof parsed.lockedByUs === 'object' ? parsed.lockedByUs : {},
      baseAOccupiedBySlot: parsed?.baseAOccupiedBySlot && typeof parsed.baseAOccupiedBySlot === 'object' ? parsed.baseAOccupiedBySlot : null,
    };
  } catch {
    return empty;
  }
}

export function writeCrSandboxState(workspaceDir, patchOrFull) {
  const gitDir = join(workspaceDir, '.git');
  if (!existsSync(gitDir)) return null;
  const current = readCrSandboxState(workspaceDir);
  const next = {
    baseCrVersions: { ...current.baseCrVersions, ...(patchOrFull?.baseCrVersions || {}) },
    lockedByUs: { ...current.lockedByUs, ...(patchOrFull?.lockedByUs || {}) },
    baseAOccupiedBySlot: patchOrFull && 'baseAOccupiedBySlot' in patchOrFull
      ? patchOrFull.baseAOccupiedBySlot
      : current.baseAOccupiedBySlot,
    updatedAt: new Date().toISOString(),
  };
  writeFileSync(join(gitDir, 'onec-cr-state.json'), `${JSON.stringify(next, null, 2)}\n`, 'utf8');
  return next;
}

export function parseCrLockedObjects(reportStdout = '') {
  const locks = new Map();
  const lines = String(reportStdout || '').split(/\r?\n/);
  let currentObject = '';
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    const objMatch = line.match(/^(?:Объект|Object)\s*:\s*(.+)$/i);
    if (objMatch) {
      currentObject = objMatch[1].trim();
      continue;
    }
    const inlineMatch = line.match(/^([A-Za-zА-Яа-я0-9_]+\.[A-Za-zА-Яа-я0-9_.]+)\s*[-—:]\s*(?:Захвачен|Locked)(?:\s+(?:пользователем|by)\s+(.+))?$/i);
    if (inlineMatch) {
      const objName = inlineMatch[1].trim();
      locks.set(objName.toLowerCase(), {
        object: objName,
        owner: String(inlineMatch[2] || '').trim(),
      });
      continue;
    }
    const userMatch = line.match(/^(?:Захвачен|Locked|Пользователь|User)\s*:\s*(.+)$/i);
    if (userMatch && currentObject) {
      locks.set(currentObject.toLowerCase(), {
        object: currentObject,
        owner: userMatch[1].trim(),
      });
    }
  }
  return locks;
}

export function routeWorkspaceFilesByBinding(files = [], crConn = {}, absWorkspace = '') {
  const normFiles = normalizeRelativeXmlFiles(files);
  const rawBindings = Array.isArray(crConn?.bindings) && crConn.bindings.length > 0
    ? crConn.bindings.filter((b) => b && b.enabled !== false)
    : [{ id: 'cf', kind: 'cf', extensionName: '', subdir: crConn?.workspaceLayout === 'multi_root' ? 'src/cf' : '', workspaceDir: '' }];

  const orderedBindings = [
    ...rawBindings.filter((b) => b.kind === 'cf'),
    ...rawBindings.filter((b) => b.kind === 'cfe'),
  ];

  const groupsMap = new Map();
  const unroutedFiles = [];

  for (const relPath of normFiles) {
    let matchedBinding = null;
    let bindingRelPath = relPath;

    const bySubdir = [...orderedBindings].sort((a, b) => String(b.subdir || '').length - String(a.subdir || '').length);
    for (const b of bySubdir) {
      const sub = String(b.subdir || '').trim().replace(/^[/\\]+|[/\\]+$/g, '').replace(/\\/g, '/');
      if (sub && (relPath === sub || relPath.startsWith(`${sub}/`))) {
        matchedBinding = b;
        bindingRelPath = relPath.slice(sub.length + 1);
        break;
      }
    }

    if (!matchedBinding) {
      const cfB = orderedBindings.find((b) => b.kind === 'cf');
      if (cfB && (!cfB.subdir || crConn?.workspaceLayout !== 'multi_root')) {
        matchedBinding = cfB;
        bindingRelPath = relPath;
      }
    }

    if (!matchedBinding || !bindingRelPath) {
      unroutedFiles.push(relPath);
      continue;
    }

    if (!groupsMap.has(matchedBinding.id)) {
      const sub = String(matchedBinding.subdir || '').trim().replace(/^[/\\]+|[/\\]+$/g, '').replace(/\\/g, '/');
      const baseRoot = matchedBinding.workspaceDir ? resolve(matchedBinding.workspaceDir) : absWorkspace;
      const targetDir = sub ? join(baseRoot, sub) : baseRoot;
      groupsMap.set(matchedBinding.id, {
        binding: matchedBinding,
        targetDir,
        files: [],
        bindingRelativeFiles: [],
      });
    }
    const g = groupsMap.get(matchedBinding.id);
    g.files.push(relPath);
    g.bindingRelativeFiles.push(bindingRelPath);
  }

  const groups = orderedBindings
    .map((b) => groupsMap.get(b.id))
    .filter(Boolean);

  return { groups, unroutedFiles };
}

async function runGit(cwd, gitArgs, { gitRunner = null, allowNonZero = false, signal = null, onSpawnPid = null } = {}) {
  const runner = gitRunner || execFileAsync;
  try {
    const res = await runner('git', gitArgs, {
      cwd,
      timeout: 600_000,
      windowsHide: true,
      maxBuffer: 32 * 1024 * 1024,
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
      ...(signal ? { signal } : {}),
      ...(typeof onSpawnPid === 'function' ? { onSpawnPid } : {}),
    });
    return { ok: true, stdout: String(res?.stdout || ''), stderr: String(res?.stderr || ''), code: 0 };
  } catch (err) {
    if (allowNonZero) {
      return {
        ok: false,
        stdout: String(err?.stdout || ''),
        stderr: String(err?.stderr || err?.message || err),
        code: Number(err?.code) || 1,
      };
    }
    throw new Error(`git ${gitArgs[0]} failed: ${String(err?.stderr || err?.stdout || err?.message || err).trim()}`);
  }
}

async function collectWorkspaceChangedFiles(workspaceDir, baseBranch = 'main', { gitRunner = null } = {}) {
  const files = new Set();
  const rBranch = await runGit(workspaceDir, ['-c', 'core.quotepath=false', 'diff', '--name-only', `${baseBranch}...HEAD`], { gitRunner, allowNonZero: true });
  if (rBranch.ok) {
    for (const line of rBranch.stdout.split(/\r?\n/)) {
      if (line.trim()) files.add(line.trim());
    }
  }
  const rWork = await runGit(workspaceDir, ['-c', 'core.quotepath=false', 'diff', '--name-only'], { gitRunner, allowNonZero: true });
  if (rWork.ok) {
    for (const line of rWork.stdout.split(/\r?\n/)) {
      if (line.trim()) files.add(line.trim());
    }
  }
  const rStaged = await runGit(workspaceDir, ['-c', 'core.quotepath=false', 'diff', '--cached', '--name-only'], { gitRunner, allowNonZero: true });
  if (rStaged.ok) {
    for (const line of rStaged.stdout.split(/\r?\n/)) {
      if (line.trim()) files.add(line.trim());
    }
  }
  const rUntracked = await runGit(workspaceDir, ['-c', 'core.quotepath=false', 'ls-files', '--others', '--exclude-standard'], { gitRunner, allowNonZero: true });
  if (rUntracked.ok) {
    for (const line of rUntracked.stdout.split(/\r?\n/)) {
      if (line.trim()) files.add(line.trim());
    }
  }
  return normalizeRelativeXmlFiles([...files]).filter((f) => {
    const low = f.toLowerCase();
    return !low.startsWith('.git/') && !IGNORED_SYNC_FILES.has(low);
  });
}

function isFileLockErrorText(text = '') {
  return /(?:заблокирован|блокировк|монопольн|используется другим процессом|файл занят|cannot open file|file is locked|exclusive lock|sharing violation|1Cv8\.1CD|lock\.pid)/i.test(String(text || ''));
}

// 1C errors where objects were NOT loaded even though the process exited with code 0
export const ONEC_LOAD_ERROR_RX = /(?:Неизвестный объект метаданных|Unknown metadata object|не найден в конфигурации|не соответствует конфигурации)/i;

/**
 * Throws an error if a zero-exit 1cv8/ibcmd log contains a metadata load error.
 * Must be called on the FULL untruncated log BEFORE slicing to 6000 chars.
 */
export function throwIfOnecLoadLogHasError(text = '', toolLabel = '1С') {
  const src = String(text || '');
  if (!ONEC_LOAD_ERROR_RX.test(src)) return;
  const line = src.split(/\r?\n/).find((l) => ONEC_LOAD_ERROR_RX.test(l)) || '';
  const err = new Error(`${toolLabel} завершился с кодом 0, но в журнале загрузки есть ошибка: ${line.trim()}`);
  err.stderr = `${err.message}\n${src}`;
  throw err;
}

export function buildIbcmdSandboxImportArgs({
  devBasePath = '',
  configPath = '',
  workspaceDir,
  files = [],
  dataDir,
  authMode = 'auto',
  user = '',
  password = '',
  fullImport = false,
  extensionName = '',
  threads = 3,
} = {}) {
  const safeThreads = Math.max(1, Math.min(16, Number(threads) || 3));
  const auth = [];
  const cleanAuth = String(authMode || 'auto').trim().toLowerCase();
  if (cleanAuth !== 'os' && cleanAuth !== 'none') {
    if (String(user || '').trim()) auth.push(`--user=${String(user).trim()}`);
    if (String(password || '')) auth.push(`--password=${String(password)}`);
  }

  const targetFlag = configPath
    ? `--config=${resolve(configPath)}`
    : `--db-path=${resolve(devBasePath)}`;
  const cleanExt = String(extensionName || '').trim();
  const extFlags = cleanExt ? [`--extension=${cleanExt}`] : [];
  const baseFlags = [targetFlag, `--data=${resolve(dataDir)}`, ...auth, ...extFlags];
  const importArgs = fullImport
    ? ['infobase', 'config', 'import', ...baseFlags, `--threads=${safeThreads}`, resolve(workspaceDir)]
    : ['infobase', 'config', 'import', 'files', ...baseFlags, `--threads=${safeThreads}`, `--base-dir=${resolve(workspaceDir)}`, '--partial', ...normalizeRelativeXmlFiles(files)];
  const applyArgs = ['infobase', 'config', 'apply', ...baseFlags, '--force'];
  return { importArgs, applyArgs };
}

/**
 * Основная точка входа для операций двухбазовой песочницы ХР:
 * - list_profiles, status, sync_workspace, job_status, job_cancel, apply_dev, pull_from_dev,
 *   prepare_cr_push (3-way merge, НИКОГДА не автокоммитит в ХР), dump_cf, probe_cr_auth,
 *   activate_ibcmd_auth, check_locks, lock_objects, unlock_objects, release_base_a, manage_slot.
 */
export async function executeCrSandboxSync({
  args = {},
  state = {},
  vault = null,
  resolveSecret = null,
  detectedPlatforms = [],
  execRunner = null,
  gitRunner = null,
  ibcmdRunner = null,
  spawnRunner = null,
  processChecker = null,
  processKiller = null,
  externalLintRunner = null,
  developerLintRunner = null,
  sessionCwd = '',
  onProgress = null,
  signal = null,
  onSpawnPid = null,
} = {}) {
  const lintRunner = externalLintRunner || developerLintRunner;
  const runCrRepoOperation = (opts = {}) => executeCrRepoOperation({
    ...opts,
    ...(resolveSecret ? { resolveSecret } : {}),
    ...(signal ? { signal } : {}),
    ...(typeof onSpawnPid === 'function' ? { onSpawnPid } : {}),
  });
  const trackedExecFileAsync = (file, callArgs = [], callOpts = {}) => execFileAsync(file, callArgs, {
    ...callOpts,
    ...(signal ? { signal } : {}),
    ...(typeof onSpawnPid === 'function' ? { onSpawnPid } : {}),
  });

  const rawOp = String(args.operation || '').trim().toLowerCase();
  const op = rawOp === 'export_from_b' ? 'pull_from_dev' : rawOp;
  const VALID_OPS = [
    'list_profiles',
    'status',
    'sync_workspace',
    'job_status',
    'job_cancel',
    'apply_dev',
    'pull_from_dev',
    'prepare_cr_push',
    'dump_cf',
    'probe_cr_auth',
    'activate_ibcmd_auth',
    'check_locks',
    'lock_objects',
    'unlock_objects',
    'release_base_a',
    'manage_slot',
  ];
  if (!VALID_OPS.includes(op)) {
    return {
      ok: false,
      error: `Неподдерживаемая операция песочницы ХР «${op || '(пусто)'}». Допустимы: ${VALID_OPS.join(', ')}.`,
    };
  }

  // --- 0. LIST_PROFILES ---
  if (op === 'list_profiles') {
    const profiles = Array.isArray(state?.devKit?.crProfiles) ? state.devKit.crProfiles : [];
    const activeId = String(state?.devKit?.activeCrProfileId || '').trim();
    const summaries = [];
    for (const p of profiles) {
      const st = await executeCrSandboxSync({
        args: { operation: 'status', profileId: p.id },
        state,
        vault,
        resolveSecret,
        detectedPlatforms,
        gitRunner,
      });
      summaries.push({
        id: p.id,
        name: p.name,
        isActive: p.id === activeId,
        repoAddress: st.crRepo?.repoAddress || '',
        repoUser: p.repoUser || '',
        standId: p.standId || '',
        ibAuthMode: st.crRepo?.ibAuthMode || 'auto',
        devBaseStandId: p.devBaseStandId || '',
        devBaseKind: st.sandbox?.devBaseKind || 'file',
        devBaseApplyEngine: st.sandbox?.devBaseApplyEngine || 'ibcmd',
        devBaseTarget: st.sandbox?.targetLabel || st.sandbox?.devBasePath || '',
        devBaseDbAuthMode: st.sandbox?.devBaseDbAuthMode || 'os',
        devBaseAuthMode: st.sandbox?.devBaseAuthMode || 'auto',
        workspaceDir: st.sandbox?.workspaceDir || '',
        devBasePath: st.sandbox?.devBasePath || '',
        currentBranch: st.sandbox?.currentBranch || '',
        syncedCrVersion: st.sandbox?.syncedCrVersion ?? null,
        dirtyCount: st.sandbox?.dirtyCount ?? 0,
        ready: Boolean(st.ready),
        issues: st.issues || [],
      });
    }
    return {
      ok: true,
      operation: 'list_profiles',
      crEnabled: Boolean(state?.devKit?.crRepo?.enabled),
      activeProfileId: activeId,
      count: summaries.length,
      profiles: summaries,
    };
  }

  const crConn = await resolveCrConnectionContext({ args, state, vault, resolveSecret, sessionCwd });
  if (!crConn.ok) {
    return { ok: false, operation: op, error: crConn.error };
  }
  const crRepoEnabled = crConn.crEnabled;
  const resolvedProfile = crConn.profile;
  const workspaceDir = crConn.workspaceDir;
  const devBasePath = crConn.devBasePath;
  const baseBranch = crConn.baseBranch || 'main';
  const devBaseUser = crConn.devBaseUser || '';
  const devBasePwd = crConn.devBasePwd || '';
  const targetRepoAddress = crConn.repoHost && crConn.repoName
    ? `tcp://${crConn.repoHost}:${crConn.repoPort}/${crConn.repoName}`
    : '';
  const ibcmdPath = crConn.ibcmdPath || resolvePreferredIbcmd(detectedPlatforms, state?.buildInfobase?.platformExe || '', state?.buildInfobase?.preferredVersion || '');
  const exeName = process.platform === 'win32' ? '1cv8.exe' : '1cv8';
  let platformExe = String(args.platformExe || state?.buildInfobase?.platformExe || '').trim();
  if (!platformExe) {
    for (const p of (detectedPlatforms || [])) {
      const binDir = String(p?.binDir || p?.path || '').trim();
      const cand = binDir ? join(binDir, exeName) : '';
      if (cand && existsSync(cand)) { platformExe = cand; break; }
    }
  }

  const checkWorkspaceRepoMatch = (absWs) => {
    const meta = readSyncMeta(absWs);
    if (meta?.repoAddress && targetRepoAddress && meta.repoAddress.trim().toLowerCase() !== targetRepoAddress.trim().toLowerCase()) {
      return {
        ok: false,
        repoMismatch: true,
        expectedRepoAddress: meta.repoAddress,
        targetRepoAddress,
        error: `ОСТАНОВЛЕНО: XML-папка «${absWs}» синхронизирована с другим Хранилищем 1С (${meta.repoAddress}), а выбран профиль с Хранилищем ${targetRepoAddress}. Переключите соответствие (profileId) или укажите правильную XML-папку, чтобы не смешать конфигурации!`,
      };
    }
    return { ok: true, meta };
  };

  // --- 1. STATUS ---
  if (op === 'status') {
    const wsExists = Boolean(workspaceDir) && existsSync(workspaceDir);
    const hasGit = wsExists && existsSync(join(workspaceDir, '.git'));
    const hasConfigDumpInfo = wsExists && existsSync(join(workspaceDir, 'ConfigDumpInfo.xml'));
    let currentBranch = '';
    let dirtyFiles = [];
    let changedSinceBase = [];
    let syncMeta = null;
    if (hasGit) {
      syncMeta = readSyncMeta(workspaceDir);
      const bRes = await runGit(workspaceDir, ['rev-parse', '--abbrev-ref', 'HEAD'], { gitRunner, allowNonZero: true });
      if (bRes.ok) currentBranch = bRes.stdout.trim();
      const stRes = await runGit(workspaceDir, ['-c', 'core.quotepath=false', 'status', '--porcelain'], { gitRunner, allowNonZero: true });
      if (stRes.ok) {
        dirtyFiles = stRes.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      }
      changedSinceBase = await collectWorkspaceChangedFiles(workspaceDir, syncMeta?.baseBranch || baseBranch, { gitRunner });
    }
    const distinctCheck = assertDistinctSandboxTarget(crConn);
    const isFileBaseB = crConn.devBaseKind !== 'server';
    const applyEngine = isFileBaseB ? 'ibcmd' : resolveServerApplyEngine(crConn);
    const devBaseExists = isFileBaseB ? (Boolean(devBasePath) && existsSync(devBasePath)) : Boolean(distinctCheck.ok);
    const ibcmdExists = Boolean(ibcmdPath) && existsSync(ibcmdPath);
    const platform1cExists = Boolean(platformExe) && existsSync(platformExe);

    const issues = [];
    if (!crRepoEnabled) issues.push('Модуль Хранилища 1С (CR) выключен.');
    if (!crConn.repoName) issues.push('Не задано имя Хранилища 1С (repoName).');
    if (!crConn.ibFilePath && (!crConn.ibServer || !crConn.ibRef)) issues.push('Не задана База А (привязанная к ХР).');
    if (!workspaceDir) issues.push('Не задана локальная XML-папка (workspaceDir).');
    if (hasGit && syncMeta?.repoAddress && targetRepoAddress && syncMeta.repoAddress.trim().toLowerCase() !== targetRepoAddress.trim().toLowerCase()) {
      issues.push(`XML-папка привязана к другому ХР (${syncMeta.repoAddress} ≠ ${targetRepoAddress}).`);
    }
    if (!distinctCheck.ok) issues.push(distinctCheck.error);
    else if (isFileBaseB && !devBaseExists) issues.push(`Каталог Базы Б не найден на диске: ${devBasePath}`);
    if (applyEngine === 'ibcmd' && !ibcmdExists) issues.push('Не найден ibcmd.exe (укажите платформу 1С или путь к ibcmd.exe).');
    if (applyEngine === 'designer' && !platform1cExists) issues.push('Не найден 1cv8.exe для загрузки в серверную Базу Б через Конфигуратор.');

    const sandboxState = wsExists && hasGit ? readCrSandboxState(workspaceDir) : { baseCrVersions: {}, lockedByUs: {}, baseAOccupiedBySlot: null };
    return {
      ok: true,
      operation: 'status',
      profile: resolvedProfile,
      ready: issues.length === 0,
      issues,
      lockPolicy: crConn.lockPolicy || 'early',
      workspaceLayout: crConn.workspaceLayout || 'flat',
      bindings: Array.isArray(crConn.bindings) ? crConn.bindings : [],
      slots: Array.isArray(crConn.slots) ? crConn.slots : [],
      activeSlot: crConn.activeSlot || null,
      crSandboxState: sandboxState,
      crRepo: {
        enabled: crRepoEnabled,
        repoAddress: targetRepoAddress,
        standId: crConn.standId || '',
        ibFilePath: crConn.ibFilePath,
        ibServer: crConn.ibServer,
        ibRef: crConn.ibRef,
        ibAuthMode: crConn.ibAuthMode || 'auto',
      },
      sandbox: {
        workspaceDir,
        workspaceExists: wsExists,
        hasGit,
        hasConfigDumpInfo,
        currentBranch,
        baseBranch: syncMeta?.baseBranch || baseBranch,
        dirtyCount: dirtyFiles.length,
        dirtyFiles: dirtyFiles.slice(0, 30),
        changedSinceBase,
        syncedCrVersion: syncMeta?.crVersion ?? null,
        syncedRepoAddress: syncMeta?.repoAddress || null,
        syncedAt: syncMeta?.syncedAt || null,
        devBaseKind: isFileBaseB ? 'file' : 'server',
        devBaseApplyEngine: applyEngine,
        devBaseStandId: crConn.devBaseStandId || '',
        devBasePath,
        devBaseServer: crConn.devBaseServer || '',
        devBaseRef: crConn.devBaseRef || '',
        devBaseDbms: crConn.devBaseDbms || 'MSSQLServer',
        devBaseDbServer: crConn.devBaseDbServer || '',
        devBaseDbName: crConn.devBaseDbName || '',
        devBaseDbAuthMode: crConn.devBaseDbAuthMode || 'os',
        devBaseAuthMode: crConn.devBaseAuthMode || 'auto',
        targetLabel: distinctCheck.targetLabel || devBasePath || '',
        devBaseExists,
        distinctFromCrBase: distinctCheck.ok,
        ibcmdPath,
        ibcmdExists,
        platformExe,
        platform1cExists,
      },
      activeJob: (() => {
        const aj = workspaceDir ? findActiveJobForWorkspace(workspaceDir, { processChecker }) : null;
        if (!aj || aj.record?.status !== 'running') return null;
        const ev = evaluateJobProgress(aj.record, { processChecker });
        return ev.status === 'running' ? { jobId: aj.record.jobId, operation: aj.record.operation, pid: aj.record.platformPid || 0, elapsedSec: ev.elapsedSec, progress: ev.progress, stalled: ev.stalled } : null;
      })(),
    };
  }

  // --- 1B. CHECK_LOCKS ---
  if (op === 'check_locks') {
    if (!crRepoEnabled) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Модуль Хранилища конфигураций 1С отключён в настройках.' };
    }
    const targetObjects = Array.isArray(args.objects)
      ? args.objects.map((x) => String(x || '').trim()).filter(Boolean)
      : (typeof args.objects === 'string' ? args.objects.split(',').map((x) => x.trim()).filter(Boolean) : []);
    const allBindings = (Array.isArray(crConn.bindings) && crConn.bindings.length > 0
      ? crConn.bindings.filter((b) => b && b.enabled !== false)
      : [{ id: 'cf', kind: 'cf', extensionName: '', repoName: crConn.repoName }]);
    const selectedBindings = args.bindingId || args.extensionName
      ? allBindings.filter((b) => (args.bindingId ? b.id === args.bindingId : b.extensionName?.toLowerCase() === String(args.extensionName).toLowerCase()))
      : allBindings;
    if (selectedBindings.length === 0) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Не найдена указанная привязка Хранилища (bindingId / extensionName).' };
    }

    const absWs = workspaceDir ? resolve(workspaceDir) : '';
    const sbState = absWs && existsSync(join(absWs, '.git')) ? readCrSandboxState(absWs) : { lockedByUs: {} };
    const reports = [];
    const results = [];
    for (let i = 0; i < selectedBindings.length; i += 1) {
      const b = selectedBindings[i];
      const bindLabel = b.extensionName ? `расширение «${b.extensionName}»` : 'основная конфигурация';
      onProgress?.({
        stage: 'check_locks',
        stageLabel: `Проверка блокировок (${i + 1}/${selectedBindings.length}): ${bindLabel}`,
      });
      const stRes = await runCrRepoOperation({
        args: {
          ...args,
          ...(resolvedProfile?.id ? { profileId: resolvedProfile.id } : {}),
          bindingId: b.id,
          extensionName: b.extensionName || '',
          operation: 'status',
        },
        state,
        vault,
        detectedPlatforms,
        execRunner,
        sessionCwd,
      });
      if (!stRes.ok) {
        return { ok: false, operation: op, profile: resolvedProfile, bindingId: b.id, error: stRes.error };
      }
      const lockedMap = parseCrLockedObjects(stRes.stdout);
      const ourSet = new Set((sbState.lockedByUs?.[b.id] || []).map((o) => String(o).toLowerCase()));
      reports.push({ bindingId: b.id, extensionName: b.extensionName || '', repoAddress: stRes.repoAddress, lockedCount: lockedMap.size });
      if (targetObjects.length > 0) {
        for (const obj of targetObjects) {
          const hit = lockedMap.get(obj.toLowerCase());
          results.push({
            bindingId: b.id,
            extensionName: b.extensionName || '',
            object: obj,
            locked: Boolean(hit),
            owner: hit?.owner || '',
            lockedByUs: ourSet.has(obj.toLowerCase()),
          });
        }
      } else {
        for (const [, info] of lockedMap.entries()) {
          results.push({
            bindingId: b.id,
            extensionName: b.extensionName || '',
            object: info.object,
            locked: true,
            owner: info.owner,
            lockedByUs: ourSet.has(info.object.toLowerCase()),
          });
        }
      }
    }
    const totalLocked = reports.reduce((acc, r) => acc + (Number(r.lockedCount) || 0), 0);
    const lockedPreview = results
      .filter((r) => r.locked)
      .slice(0, 5)
      .map((r) => `${r.object}${r.owner ? ` (${r.owner})` : ''}`)
      .join(', ');
    const summary = totalLocked === 0
      ? `Блокировок нет (проверено привязок: ${reports.length}).`
      : `Занято объектов: ${totalLocked} (проверено привязок: ${reports.length})${lockedPreview ? ` — ${lockedPreview}${totalLocked > 5 ? '…' : ''}` : ''}.`;
    return { ok: true, operation: op, profile: resolvedProfile, reports, results, summary };
  }

  // --- 1C. LOCK_OBJECTS ---
  if (op === 'lock_objects') {
    if (!crRepoEnabled) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Модуль Хранилища конфигураций 1С отключён в настройках.' };
    }
    const targetObjects = Array.isArray(args.objects)
      ? args.objects.map((x) => String(x || '').trim()).filter(Boolean)
      : (typeof args.objects === 'string' ? args.objects.split(',').map((x) => x.trim()).filter(Boolean) : []);
    if (targetObjects.length === 0) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Укажите objects (список объектов 1С для захвата в ХР).' };
    }
    const targetBinding = crConn.activeBinding || { id: 'cf', kind: 'cf', extensionName: '' };
    const lockRes = await runCrRepoOperation({
      args: {
        ...args,
        ...(resolvedProfile?.id ? { profileId: resolvedProfile.id } : {}),
        bindingId: targetBinding.id,
        extensionName: targetBinding.extensionName || '',
        operation: 'lock',
        objects: targetObjects,
        includeSubordinate: typeof args.includeSubordinate === 'boolean' ? args.includeSubordinate : true,
      },
      state,
      vault,
      detectedPlatforms,
      execRunner,
      sessionCwd,
    });
    if (!lockRes.ok) {
      return { ok: false, operation: op, profile: resolvedProfile, bindingId: targetBinding.id, error: lockRes.error };
    }
    const absWs = workspaceDir ? resolve(workspaceDir) : '';
    if (absWs && existsSync(join(absWs, '.git'))) {
      const curState = readCrSandboxState(absWs);
      const merged = [...new Set([...(curState.lockedByUs?.[targetBinding.id] || []), ...targetObjects])];
      writeCrSandboxState(absWs, { lockedByUs: { [targetBinding.id]: merged } });
    }
    let syncResult = null;
    if (args.syncAfterLock && absWs) {
      syncResult = await executeCrSandboxSync({
        args: {
          operation: 'sync_workspace',
          ...(resolvedProfile?.id ? { profileId: resolvedProfile.id } : {}),
          targets: [targetBinding.id],
          workspaceDir: absWs,
          taskBranch: args.taskBranch || '',
        },
        state,
        vault,
        resolveSecret,
        detectedPlatforms,
        execRunner,
        gitRunner,
        ibcmdRunner,
        sessionCwd,
      });
    }
    return {
      ok: true,
      operation: op,
      profile: resolvedProfile,
      bindingId: targetBinding.id,
      extensionName: targetBinding.extensionName || '',
      lockedObjects: targetObjects,
      stdout: lockRes.stdout,
      ...(syncResult ? { syncResult } : {}),
    };
  }

  // --- 1D. UNLOCK_OBJECTS ---
  if (op === 'unlock_objects') {
    if (!crRepoEnabled) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Модуль Хранилища конфигураций 1С отключён в настройках.' };
    }
    const targetBinding = crConn.activeBinding || { id: 'cf', kind: 'cf', extensionName: '' };
    const absWs = workspaceDir ? resolve(workspaceDir) : '';
    const curState = absWs && existsSync(join(absWs, '.git')) ? readCrSandboxState(absWs) : { lockedByUs: {} };
    let targetObjects = Array.isArray(args.objects)
      ? args.objects.map((x) => String(x || '').trim()).filter(Boolean)
      : (typeof args.objects === 'string' ? args.objects.split(',').map((x) => x.trim()).filter(Boolean) : []);
    if (targetObjects.length === 0) {
      targetObjects = [...(curState.lockedByUs?.[targetBinding.id] || [])];
    }
    if (targetObjects.length === 0) {
      return { ok: true, operation: op, profile: resolvedProfile, bindingId: targetBinding.id, unlockedObjects: [], summary: 'Нет захваченных объектов для снятия.' };
    }
    const unlockRes = await runCrRepoOperation({
      args: {
        ...args,
        ...(resolvedProfile?.id ? { profileId: resolvedProfile.id } : {}),
        bindingId: targetBinding.id,
        extensionName: targetBinding.extensionName || '',
        operation: 'unlock',
        objects: targetObjects,
        force: Boolean(args.force),
        confirmForce: Boolean(args.confirmForce),
      },
      state,
      vault,
      detectedPlatforms,
      execRunner,
      sessionCwd,
    });
    if (!unlockRes.ok) {
      return { ok: false, operation: op, profile: resolvedProfile, bindingId: targetBinding.id, ...unlockRes };
    }
    if (absWs && existsSync(join(absWs, '.git'))) {
      const removedSet = new Set(targetObjects.map((o) => o.toLowerCase()));
      const remaining = (curState.lockedByUs?.[targetBinding.id] || []).filter((o) => !removedSet.has(String(o).toLowerCase()));
      writeCrSandboxState(absWs, { lockedByUs: { [targetBinding.id]: remaining } });
    }
    return {
      ok: true,
      operation: op,
      profile: resolvedProfile,
      bindingId: targetBinding.id,
      unlockedObjects: targetObjects,
      stdout: unlockRes.stdout,
    };
  }

  // --- 1E. RELEASE_BASE_A ---
  if (op === 'release_base_a') {
    if (!workspaceDir) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Не указан workspaceDir.' };
    }
    const absWs = resolve(workspaceDir);
    writeCrSandboxState(absWs, { baseAOccupiedBySlot: null });
    return {
      ok: true,
      operation: op,
      profile: resolvedProfile,
      baseAOccupiedBySlot: null,
      summary: 'Блокировка Базы А (soft-lock) снята.',
    };
  }

  // --- 1F. MANAGE_SLOT ---
  if (op === 'manage_slot') {
    const slotAction = String(args.slotAction || '').trim().toLowerCase();
    const baseRoot = crConn.baseWorkspaceDir || workspaceDir;
    if (!baseRoot || !existsSync(join(resolve(baseRoot), '.git'))) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Основной каталог XML не инициализирован как Git-репозиторий. Сначала выполните sync_workspace.' };
    }
    const absRoot = resolve(baseRoot);
    const wtDir = String(args.worktreeDir || args.slotConfig?.worktreeDir || '').trim();
    const branchName = String(args.branch || args.slotConfig?.branch || '').trim();
    if (slotAction === 'create') {
      if (!wtDir || !branchName) {
        return { ok: false, operation: op, profile: resolvedProfile, error: 'Для создания слота укажите branch и worktreeDir.' };
      }
      sanitizeGitBranchName(branchName);
      const absWt = resolve(wtDir);
      const brExists = (await runGit(absRoot, ['rev-parse', '--verify', branchName], { gitRunner, allowNonZero: true })).ok;
      const wtArgs = brExists
        ? ['worktree', 'add', absWt, branchName]
        : ['worktree', 'add', '-b', branchName, absWt, baseBranch];
      await runGit(absRoot, wtArgs, { gitRunner });
      return { ok: true, operation: op, slotAction, worktreeDir: absWt, branch: branchName };
    }
    if (slotAction === 'remove') {
      if (!wtDir) {
        return { ok: false, operation: op, profile: resolvedProfile, error: 'Для удаления слота укажите worktreeDir.' };
      }
      const absWt = resolve(wtDir);
      await runGit(absRoot, ['worktree', 'remove', ...(args.force ? ['--force'] : []), absWt], { gitRunner });
      return { ok: true, operation: op, slotAction, removedWorktreeDir: absWt };
    }
    const listRes = await runGit(absRoot, ['worktree', 'list', '--porcelain'], { gitRunner, allowNonZero: true });
    return { ok: true, operation: op, slotAction: slotAction || 'list', worktreesRaw: listRes.stdout };
  }

  const finalizeSyncWorkspace = async ({
    opName = 'sync_workspace',
    absWorkspace,
    hasGit,
    baseBranch: targetBaseBranch,
    cleanTaskBranch,
    repoUser = '',
    resolvedProfile: prof,
    crVersion,
    baseCrVersionsUpdate,
    anyIncremental,
    anyInitialFullDump,
    usedExportEngine,
    exportFallbackReason = '',
    bindingResults = [],
    repoAddress = '',
    startedAt = Date.now(),
  }) => {
    const incremental = anyIncremental && !anyInitialFullDump;
    if (!hasGit) {
      await runGit(absWorkspace, ['init'], { gitRunner });
      await runGit(absWorkspace, ['checkout', '-B', targetBaseBranch], { gitRunner });
    }
    await runGit(absWorkspace, ['config', 'core.autocrlf', 'false'], { gitRunner, allowNonZero: true });
    await runGit(absWorkspace, ['config', 'core.safecrlf', 'false'], { gitRunner, allowNonZero: true });
    await runGit(absWorkspace, ['config', 'core.longpaths', 'true'], { gitRunner, allowNonZero: true });
    await runGit(absWorkspace, ['config', 'core.quotepath', 'false'], { gitRunner, allowNonZero: true });

    const nameCheck = await runGit(absWorkspace, ['config', 'user.name'], { gitRunner, allowNonZero: true });
    if (!nameCheck.ok || !nameCheck.stdout.trim()) {
      await runGit(absWorkspace, ['config', 'user.name', repoUser || '1C Developer'], { gitRunner });
    }
    const emailCheck = await runGit(absWorkspace, ['config', 'user.email'], { gitRunner, allowNonZero: true });
    if (!emailCheck.ok || !emailCheck.stdout.trim()) {
      await runGit(absWorkspace, ['config', 'user.email', 'dev-sandbox@local.invalid'], { gitRunner });
    }

    await runGit(absWorkspace, ['-c', 'core.autocrlf=false', '-c', 'core.safecrlf=false', 'add', '-A'], { gitRunner });
    const hasHead = (await runGit(absWorkspace, ['rev-parse', '--verify', 'HEAD'], { gitRunner, allowNonZero: true })).ok;
    const stagedDiff = await runGit(absWorkspace, ['diff', '--cached', '--quiet'], { gitRunner, allowNonZero: true });
    const commitMsg = crVersion > 0 ? `sync: CR v${crVersion}` : `sync: CR ${new Date().toISOString().slice(0, 16)}`;
    let committed = false;
    if (!hasHead || !stagedDiff.ok) {
      await runGit(absWorkspace, ['commit', '-m', commitMsg, ...(hasHead ? [] : ['--allow-empty'])], { gitRunner });
      committed = true;
    }

    const revRes = await runGit(absWorkspace, ['rev-parse', 'HEAD'], { gitRunner });
    const baseCommit = revRes.stdout.trim();

    writeSyncMeta(absWorkspace, {
      profileId: prof?.id || '',
      baseBranch: targetBaseBranch,
      baseCommit,
      crVersion,
      repoAddress,
      syncedAt: new Date().toISOString(),
    });
    writeCrSandboxState(absWorkspace, { baseCrVersions: baseCrVersionsUpdate });

    let activeBranch = targetBaseBranch;
    if (cleanTaskBranch) {
      await runGit(absWorkspace, ['checkout', '-B', cleanTaskBranch, targetBaseBranch], { gitRunner });
      activeBranch = cleanTaskBranch;
    }

    const initialFullDump = !incremental;
    const nextStep = initialFullDump
      ? 'После первичной выгрузки XML загрузите конфигурацию в отвязанную Базу Б командой onec_cr_sandbox_sync({ operation: "apply_dev", fullImport: true }) перед внесением правок.'
      : '';

    return {
      ok: true,
      operation: opName,
      profile: prof,
      workspaceDir: absWorkspace,
      repoAddress,
      baseBranch: targetBaseBranch,
      branch: activeBranch,
      baseCommit,
      crVersion,
      incremental,
      initialFullDump,
      exportEngine: usedExportEngine,
      bindingResults,
      ...(exportFallbackReason ? { exportFallbackReason } : {}),
      ...(nextStep ? { nextStep } : {}),
      committed,
      elapsedMs: Date.now() - startedAt,
      summary: `Синхронизация ХР -> XML выполнена (${prof?.name ? `${prof.name}, ` : ''}${bindingResults.length > 1 ? `привязок: ${bindingResults.length}, ` : ''}${incremental ? (usedExportEngine === 'ibcmd' ? 'инкрементально ibcmd --sync' : 'инкрементально -update') : (usedExportEngine === 'ibcmd' ? 'полная выгрузка ibcmd' : 'полная выгрузка')}, ХР v${crVersion || '?'}, ветка ${activeBranch}).${initialFullDump ? ' Следующий шаг: загрузите XML в Базу Б (apply_dev с fullImport: true).' : ''}`,
    };
  };

  // --- 1G. JOB_STATUS / JOB_CANCEL ---
  if (op === 'job_status' || op === 'job_cancel') {
    const absWs = workspaceDir ? resolve(workspaceDir) : '';
    const found = args.jobId
      ? findJobById(args.jobId, absWs)
      : (absWs ? findActiveJobForWorkspace(absWs, { processChecker }) : null);
    if (!found?.record) {
      return {
        ok: false,
        operation: op,
        profile: resolvedProfile,
        error: args.jobId
          ? `Фоновая задача 1С «${args.jobId}» не найдена.`
          : 'Активных фоновых задач 1С для текущей XML-папки не найдено.',
      };
    }
    const { jobFile, record } = found;
    const jobWs = record.workspaceDir || absWs;

    if (op === 'job_cancel') {
      const kRes = killTrackedProcess(record.platformPid, /1cv8|ibcmd|powershell|pwsh/i, { processChecker, processKiller });
      if (record.wrapperPid) {
        killTrackedProcess(record.wrapperPid, /powershell|pwsh/i, { processChecker, processKiller });
      }
      writeJobRecordAtomic(jobFile, {
        status: 'cancelled',
        finishedAt: new Date().toISOString(),
        error: 'Остановлено пользователем (job_cancel).',
      });
      clearActiveJobPointer(jobWs, record.jobId);
      return {
        ok: true,
        operation: op,
        status: 'cancelled',
        jobId: record.jobId,
        killed: Boolean(kRes?.killed),
        pid: Number(record.platformPid || 0),
        summary: `Фоновая операция 1cv8.exe (jobId=${record.jobId}, PID=${record.platformPid || '?'}) остановлена.`,
      };
    }

    const ev = evaluateJobProgress(record, { processChecker, stallThresholdSec: args.stallThresholdSec || 300 });
    if (ev.status === 'running') {
      writeJobRecordAtomic(jobFile, {
        lastProgress: ev.progress,
        lastActivityAt: ev.lastActivityAt,
      });
      return {
        ok: true,
        operation: op,
        status: 'in_progress',
        jobId: record.jobId,
        profile: resolvedProfile,
        workspaceDir: jobWs,
        bindingId: record.bindingId || '',
        extensionName: record.extensionName || '',
        pid: Number(record.platformPid || 0),
        elapsedSec: ev.elapsedSec,
        idleSec: ev.idleSec,
        stalled: ev.stalled,
        progress: ev.progress,
        summary: ev.stalled
          ? `Внимание: процесс 1cv8.exe (PID=${record.platformPid || '?'}, jobId=${record.jobId}) не проявляет активности уже ${ev.idleSec} с (файлов: ${ev.progress.filesCount}). Возможно зависание или модальное окно; можно прервать через job_cancel.`
          : `Выгрузка 1cv8.exe продолжается (PID=${record.platformPid || '?'}, прошло ${ev.elapsedSec} с, файлов в XML: ${ev.progress.filesCount}, новых: +${ev.progress.deltaFiles}).`,
        nextAction: ev.stalled
          ? `Проверьте состояние или остановите зависшую задачу: onec_cr_sandbox_sync({ operation: "job_cancel", jobId: "${record.jobId}" }).`
          : `Подождите 30–60 с и проверьте снова: onec_cr_sandbox_sync({ operation: "job_status", jobId: "${record.jobId}" }).`,
      };
    }

    if (ev.status === 'failed' || ev.status === 'cancelled') {
      writeJobRecordAtomic(jobFile, { status: ev.status, error: ev.error || record.error || '' });
      clearActiveJobPointer(jobWs, record.jobId);
      return {
        ok: false,
        operation: op,
        status: ev.status,
        jobId: record.jobId,
        profile: resolvedProfile,
        error: ev.error || record.error || record.logTail || 'Операция 1cv8.exe завершилась с ошибкой.',
      };
    }

    if (record.finalResult) {
      clearActiveJobPointer(jobWs, record.jobId);
      return { ...record.finalResult, operation: op, jobId: record.jobId, finalizedFromBackgroundJob: true };
    }

    if (record.continuation && jobWs) {
      const cont = record.continuation;
      const doneResults = Array.isArray(cont.completedBindingResults) ? [...cont.completedBindingResults] : [];
      if (record.currentBindingResult) {
        doneResults.push(record.currentBindingResult);
      }
      const fin = await finalizeSyncWorkspace({
        opName: op,
        absWorkspace: jobWs,
        hasGit: existsSync(join(jobWs, '.git')),
        baseBranch: cont.baseBranch || baseBranch,
        cleanTaskBranch: cont.cleanTaskBranch || '',
        repoUser: cont.repoUser || crConn.repoUser || '',
        resolvedProfile,
        crVersion: cont.crVersion || 0,
        baseCrVersionsUpdate: cont.baseCrVersionsUpdate || {},
        anyIncremental: Boolean(cont.anyIncremental),
        anyInitialFullDump: Boolean(cont.anyInitialFullDump),
        usedExportEngine: 'designer',
        exportFallbackReason: cont.exportFallbackReason || '',
        bindingResults: doneResults,
        repoAddress: cont.lastRepoAddress || record.repoAddress || '',
        startedAt: cont.startedAt || Date.now(),
      });
      writeJobRecordAtomic(jobFile, { finalResult: fin, status: 'completed' });
      clearActiveJobPointer(jobWs, record.jobId);
      return { ...fin, jobId: record.jobId, finalizedFromBackgroundJob: true };
    }

    clearActiveJobPointer(jobWs, record.jobId);
    return {
      ok: true,
      operation: op,
      status: 'completed',
      jobId: record.jobId,
      profile: resolvedProfile,
      stdout: redactSecretsInText(String(record.logTail || ''), 24000),
      summary: `Фоновая операция 1cv8.exe (${record.jobId}) успешно завершена.`,
    };
  }

  // --- 2. SYNC_WORKSPACE ---
  if (op === 'sync_workspace') {
    if (!crRepoEnabled) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Модуль Хранилища конфигураций 1С отключён в настройках.' };
    }
    if (!workspaceDir) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Укажите путь к локальной XML-папке (workspaceDir или профиль ХР).' };
    }
    let cleanTaskBranch = '';
    try {
      sanitizeGitBranchName(baseBranch);
      if (args.taskBranch) cleanTaskBranch = sanitizeGitBranchName(args.taskBranch);
    } catch (err) {
      return { ok: false, operation: op, profile: resolvedProfile, error: err.message };
    }

    const startedAt = Date.now();
    const absWorkspace = resolve(workspaceDir);

    const existingActive = findActiveJobForWorkspace(absWorkspace, { processChecker });
    if (existingActive?.record?.status === 'running' && existingActive.alive) {
      const ev = evaluateJobProgress(existingActive.record, { processChecker, stallThresholdSec: args.stallThresholdSec || 300 });
      if (ev.status === 'running') {
        writeJobRecordAtomic(existingActive.jobFile, {
          lastProgress: ev.progress,
          lastActivityAt: ev.lastActivityAt,
        });
        return {
          ok: true,
          operation: op,
          status: 'in_progress',
          alreadyRunning: true,
          jobId: existingActive.record.jobId,
          profile: resolvedProfile,
          workspaceDir: absWorkspace,
          pid: Number(existingActive.record.platformPid || 0),
          elapsedSec: ev.elapsedSec,
          idleSec: ev.idleSec,
          stalled: ev.stalled,
          progress: ev.progress,
          summary: `Выгрузка 1cv8.exe уже выполняется в фоне (jobId=${existingActive.record.jobId}, PID=${existingActive.record.platformPid || '?'}, прошло ${ev.elapsedSec} с, файлов в XML: ${ev.progress.filesCount}). Повторный запуск заблокирован.`,
          nextAction: `Дождитесь завершения и проверьте прогресс: onec_cr_sandbox_sync({ operation: "job_status", jobId: "${existingActive.record.jobId}" }).`,
        };
      }
    }

    const hasGit = existsSync(join(absWorkspace, '.git'));
    if (hasGit) {
      const repoMatch = checkWorkspaceRepoMatch(absWorkspace);
      if (!repoMatch.ok) {
        return { ok: false, operation: op, profile: resolvedProfile, ...repoMatch };
      }
      const hasHeadBeforeSync = (await runGit(absWorkspace, ['rev-parse', '--verify', 'HEAD'], { gitRunner, allowNonZero: true })).ok;
      if (hasHeadBeforeSync) {
        const stRes = await runGit(absWorkspace, ['-c', 'core.quotepath=false', 'status', '--porcelain'], { gitRunner, allowNonZero: true });
        const dirtyLines = stRes.ok ? stRes.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean) : [];
        if (dirtyLines.length > 0) {
          return {
            ok: false,
            operation: op,
            profile: resolvedProfile,
            dirtyWorkspace: true,
            dirtyFiles: dirtyLines.slice(0, 50),
            error: `Локальная XML-папка «${absWorkspace}» содержит незакоммиченные изменения (${dirtyLines.length} шт.). Закоммитьте или откатите правки перед sync_workspace, чтобы не потерять работу.`,
          };
        }
      }
    }

    const rawBindings = Array.isArray(crConn.bindings) && crConn.bindings.length > 0
      ? crConn.bindings.filter((b) => b && b.enabled !== false)
      : [{ id: 'cf', kind: 'cf', extensionName: '', subdir: crConn.workspaceLayout === 'multi_root' ? 'src/cf' : '', workspaceDir: '' }];
    const reqTargets = Array.isArray(args.targets)
      ? args.targets.map((t) => String(t || '').trim().toLowerCase()).filter(Boolean)
      : [];
    const syncBindings = reqTargets.length > 0
      ? rawBindings.filter((b) => reqTargets.includes(b.id.toLowerCase()) || (b.extensionName && reqTargets.includes(b.extensionName.toLowerCase())))
      : rawBindings;
    if (syncBindings.length === 0) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Не найдено ни одной привязки Хранилища для синхронизации (targets).' };
    }
    const orderedSyncBindings = [
      ...syncBindings.filter((b) => b.kind === 'cf'),
      ...syncBindings.filter((b) => b.kind === 'cfe'),
    ];

    if (!existsSync(absWorkspace)) {
      mkdirSync(absWorkspace, { recursive: true });
    }
    if (hasGit) {
      await runGit(absWorkspace, ['checkout', baseBranch], { gitRunner });
    }

    const bindingResults = [];
    const baseCrVersionsUpdate = {};
    let crVersion = 0;
    let usedExportEngine = 'designer';
    let exportFallbackReason = '';
    let lastRepoAddress = '';
    let anyIncremental = false;
    let anyInitialFullDump = false;

    for (const b of orderedSyncBindings) {
      const bSubdir = String(b.subdir || '').trim().replace(/^[/\\]+|[/\\]+$/g, '').replace(/\\/g, '/');
      const bRoot = b.workspaceDir ? resolve(b.workspaceDir) : absWorkspace;
      const targetOutDir = bSubdir ? join(bRoot, bSubdir) : bRoot;
      if (!existsSync(targetOutDir)) {
        mkdirSync(targetOutDir, { recursive: true });
      }
      const bOpArgs = {
        ...args,
        ...(resolvedProfile?.id ? { profileId: resolvedProfile.id } : {}),
        bindingId: b.id,
        extensionName: b.extensionName || '',
      };

      onProgress?.({
        stage: 'update_base_a',
        stageLabel: `Обновление Базы А из ХР (${b.extensionName || 'Основная конфигурация'})`,
        bindingId: b.id,
        extensionName: b.extensionName || '',
        outputPath: targetOutDir,
      });
      const updRes = await runCrRepoOperation({
        args: { ...bOpArgs, operation: 'update', timeoutSec: Math.max(30, Math.min(3600, Number(args.timeoutSec) || 3600)) },
        state,
        vault,
        detectedPlatforms,
        execRunner,
        sessionCwd,
      });
      if (!updRes.ok) {
        return { ok: false, operation: op, profile: resolvedProfile, bindingId: b.id, extensionName: b.extensionName || '', stage: 'cr_update', error: updRes.error };
      }
      lastRepoAddress = updRes.repoAddress;

      onProgress?.({
        stage: 'cr_history',
        stageLabel: `Чтение истории ХР (${b.extensionName || 'Основная конфигурация'})`,
        bindingId: b.id,
        extensionName: b.extensionName || '',
        outputPath: targetOutDir,
      });
      let bCrVersion = 0;
      const histRes = await runCrRepoOperation({
        args: { ...bOpArgs, operation: 'history' },
        state,
        vault,
        detectedPlatforms,
        execRunner,
        sessionCwd,
      });
      if (histRes.ok) {
        bCrVersion = parseCrHistoryReport(histRes.stdout).latestVersion;
      }
      if (b.kind === 'cf' || crVersion === 0) crVersion = bCrVersion;
      baseCrVersionsUpdate[b.id] = bCrVersion;

      const bIncremental = existsSync(join(targetOutDir, 'ConfigDumpInfo.xml'));
      if (bIncremental) anyIncremental = true;
      else anyInitialFullDump = true;

      let bExportEngine = 'designer';
      let bFallbackReason = '';
      const wantIbcmdExport = String(args.exportEngine || crConn.ibExportEngine || '').trim().toLowerCase() === 'ibcmd';
      onProgress?.({
        stage: 'export_xml',
        stageLabel: `Выгрузка XML из Базы А (${wantIbcmdExport ? 'ibcmd' : '1cv8'}, ${b.extensionName || 'Основная конфигурация'})`,
        bindingId: b.id,
        extensionName: b.extensionName || '',
        outputPath: targetOutDir,
      });
      if (wantIbcmdExport) {
        const resolvedIbcmd = String(args.ibcmdPath || crConn.ibcmdPath || resolvePreferredIbcmd(detectedPlatforms) || '').trim();
        const isFileBaseA = Boolean(crConn.ibFilePath && !crConn.ibServer && !crConn.ibRef);
        const exportDbServer = String(crConn.ibDbServer || crConn.devBaseDbServer || '').trim();
        const exportDbName = String(crConn.ibDbName || crConn.ibRef || '').trim();
        if (looksLikeProdCrTarget({ ibServer: exportDbServer, ibRef: exportDbName, ibFilePath: crConn.ibFilePath })) {
          return {
            ok: false,
            operation: op,
            profile: resolvedProfile,
            bindingId: b.id,
            stage: 'dump_files',
            error: `Целевая База А для выгрузки ibcmd (${isFileBaseA ? crConn.ibFilePath : `${exportDbServer}\\${exportDbName}`}) похожа на продовую базу — операция заблокирована политикой безопасности.`,
          };
        }
        if (!resolvedIbcmd || (!execRunner && !existsSync(resolvedIbcmd))) {
          return {
            ok: false,
            operation: op,
            profile: resolvedProfile,
            bindingId: b.id,
            stage: 'dump_files',
            exportEngine: 'ibcmd',
            error: 'Для Базы А выбран движок ibcmd, но ibcmd.exe не найден. Укажите путь к ibcmd.exe или явно переключите выгрузку Базы А на Конфигуратор 1cv8.',
          };
        }
        if (!isFileBaseA && (!exportDbServer || !exportDbName)) {
          return {
            ok: false,
            operation: op,
            profile: resolvedProfile,
            bindingId: b.id,
            stage: 'dump_files',
            exportEngine: 'ibcmd',
            error: 'Для выгрузки серверной Базы А через ibcmd не указаны Сервер СУБД и Имя БД в СУБД. Заполните их в профиле ХР или переключите выгрузку на Конфигуратор 1cv8.',
          };
        }
        const effBaseADbAuthMode = crConn.effBaseADbAuthMode
          || (crConn.ibDbAuthMode === 'os' ? 'os' : (crConn.ibDbAuthMode === 'sql' ? 'sql' : (crConn.devBaseDbAuthMode || 'os')));
        const effBaseADbUser = crConn.effBaseADbUser !== undefined
          ? String(crConn.effBaseADbUser || '').trim()
          : (crConn.ibDbAuthMode === 'os' ? '' : (crConn.ibDbAuthMode === 'sql' ? String(crConn.ibDbUser || '').trim() : String(crConn.devBaseDbUser || '').trim()));
        const effBaseADbPassword = crConn.effBaseADbPassword !== undefined
          ? String(crConn.effBaseADbPassword || '')
          : (crConn.ibDbAuthMode === 'os' ? '' : (crConn.ibDbAuthMode === 'sql' ? String(crConn.ibDbPwd || '') : String(crConn.devBaseDbPwd || '')));
        if (!isFileBaseA && effBaseADbAuthMode === 'sql' && !effBaseADbUser) {
          return {
            ok: false,
            operation: op,
            profile: resolvedProfile,
            bindingId: b.id,
            stage: 'dump_files',
            exportEngine: 'ibcmd',
            error: 'Для серверной Базы А выбрана SQL-авторизация СУБД, но не указан логин СУБД. Заполните логин СУБД Базы А в профиле ХР или выберите доменную авторизацию Windows.',
          };
        }
        const tmpExportData = join(tmpdir(), `onec-ibcmd-export-${randomUUID().slice(0, 8)}`);
        mkdirSync(tmpExportData, { recursive: true });
        let exportCfgPath = '';
        try {
          if (!isFileBaseA) {
            const yamlText = buildIbcmdServerConfigYaml({
              dbms: crConn.devBaseDbms || 'MSSQLServer',
              dbServer: exportDbServer,
              dbName: exportDbName,
              dbAuthMode: effBaseADbAuthMode,
              dbUser: effBaseADbUser,
              dbPwd: effBaseADbPassword,
            });
            exportCfgPath = join(tmpExportData, 'ibcmd-base-a.yml');
            await writePrivateTempConfigYaml(exportCfgPath, yamlText);
          }
          const ibcmdArgs = buildIbcmdBaseAExportArgs({
            configPath: exportCfgPath,
            dbPath: isFileBaseA ? crConn.ibFilePath : '',
            dataDir: tmpExportData,
            workspaceDir: targetOutDir,
            incremental: bIncremental,
            threads: args.threads || 3,
            extensionName: b.extensionName || '',
            authMode: crConn.ibAuthMode || 'auto',
            user: crConn.ibUser || '',
            password: crConn.ibPwd || '',
          });
          const runner = execRunner || trackedExecFileAsync;
          await runner(resolvedIbcmd, ibcmdArgs, {
            timeout: Math.max(30, Math.min(3600, Number(args.timeoutSec) || 3600)) * 1000,
            windowsHide: true,
            maxBuffer: 16 * 1024 * 1024,
          });
          bExportEngine = 'ibcmd';
        } catch (err) {
          const msg = redactSecretsInText(String(err?.stderr || err?.stdout || err?.message || err), 600).trim();
          const isAuthErr = /(?:аутентиф|пользовател|authentication|user|парол)/i.test(msg);
          const hint = isAuthErr && !String(crConn.ibUser || '').trim()
            ? 'ibcmd не поддерживает доменный вход 1С (/WA+): укажите 1С-логин и пароль администратора Базы А в профиле ХР, либо явно переключите выгрузку Базы А на Конфигуратор 1cv8.'
            : 'Проверьте доступ к СУБД и логин/пароль Базы А (или переключите выгрузку Базы А на Конфигуратор 1cv8).';
          return {
            ok: false,
            operation: op,
            profile: resolvedProfile,
            bindingId: b.id,
            stage: 'dump_files',
            exportEngine: 'ibcmd',
            error: `Ошибка выгрузки Базы А через ibcmd (${msg}). ${hint}`,
          };
        } finally {
          try { rmSync(tmpExportData, { recursive: true, force: true }); } catch { /* ignore */ }
        }
      }

      if (bExportEngine !== 'ibcmd') {
        const currentBindingResult = {
          bindingId: b.id,
          kind: b.kind,
          extensionName: b.extensionName || '',
          repoAddress: updRes.repoAddress,
          targetDir: targetOutDir,
          crVersion: bCrVersion,
          incremental: bIncremental,
          exportEngine: bExportEngine,
          ...(bFallbackReason ? { exportFallbackReason: bFallbackReason } : {}),
        };
        const dumpRes = await runCrRepoOperation({
          args: { ...bOpArgs, operation: 'dump-files', outputPath: targetOutDir },
          state,
          vault,
          detectedPlatforms,
          execRunner,
          spawnRunner,
          allowBackground: Boolean(spawnRunner || !execRunner),
          syncWaitSec: args.syncWaitSec ?? 90,
          jobMeta: {
            workspaceDir: absWorkspace,
            operation: op,
            profileId: resolvedProfile?.id || '',
            bindingId: b.id,
            extensionName: b.extensionName || '',
            keepActiveUntilFinalized: true,
            currentBindingResult,
            continuation: {
              baseBranch,
              cleanTaskBranch,
              repoUser: crConn.repoUser || '',
              crVersion,
              baseCrVersionsUpdate,
              anyIncremental,
              anyInitialFullDump,
              exportFallbackReason: bFallbackReason || exportFallbackReason || '',
              lastRepoAddress,
              startedAt,
              completedBindingResults: [...bindingResults],
              remainingBindingIds: orderedSyncBindings.filter((x) => x.id !== b.id && !bindingResults.some((r) => r.bindingId === x.id)).map((x) => x.id),
            },
          },
          sessionCwd,
        });
        if (!dumpRes.ok) {
          return { ok: false, operation: op, profile: resolvedProfile, bindingId: b.id, extensionName: b.extensionName || '', stage: 'dump_files', error: dumpRes.error };
        }
        if (dumpRes.inProgress) {
          return {
            ok: true,
            operation: op,
            status: 'in_progress',
            jobId: dumpRes.jobId,
            profile: resolvedProfile,
            workspaceDir: absWorkspace,
            bindingId: b.id,
            extensionName: b.extensionName || '',
            exportEngine: 'designer',
            ...(bFallbackReason ? { exportFallbackReason: bFallbackReason } : {}),
            pid: dumpRes.platformPid,
            elapsedSec: dumpRes.elapsedSec,
            stalled: false,
            progress: dumpRes.progress,
            summary: `Выгрузка 1cv8.exe запущена и продолжается в фоне (jobId=${dumpRes.jobId}, PID=${dumpRes.platformPid || '?'}, прошло ${dumpRes.elapsedSec} с, файлов в XML: ${dumpRes.progress?.filesCount || 0}).`,
            nextAction: `Не перезапускайте sync_workspace — подождите 30–60 с и проверьте прогресс: onec_cr_sandbox_sync({ operation: "job_status", jobId: "${dumpRes.jobId}" }).`,
          };
        }
      }
      usedExportEngine = bExportEngine;
      if (bFallbackReason) exportFallbackReason = bFallbackReason;
      bindingResults.push({
        bindingId: b.id,
        kind: b.kind,
        extensionName: b.extensionName || '',
        repoAddress: updRes.repoAddress,
        targetDir: targetOutDir,
        crVersion: bCrVersion,
        incremental: bIncremental,
        exportEngine: bExportEngine,
        ...(bFallbackReason ? { exportFallbackReason: bFallbackReason } : {}),
      });
    }

    onProgress?.({
      stage: 'git_commit',
      stageLabel: 'Фиксация выгруженного снимка в локальном Git',
      outputPath: absWorkspace,
    });
    return finalizeSyncWorkspace({
      opName: op,
      absWorkspace,
      hasGit,
      baseBranch,
      cleanTaskBranch,
      repoUser: crConn.repoUser || '',
      resolvedProfile,
      crVersion,
      baseCrVersionsUpdate,
      anyIncremental,
      anyInitialFullDump,
      usedExportEngine,
      exportFallbackReason,
      bindingResults,
      repoAddress: lastRepoAddress,
      startedAt,
    });
  }

  // --- 3. APPLY_DEV ---
  if (op === 'apply_dev') {
    if (!workspaceDir || !existsSync(workspaceDir)) {
      return { ok: false, operation: op, profile: resolvedProfile, error: `Локальная XML-папка не найдена: ${workspaceDir || '(не задана)'}.` };
    }
    const distinctCheck = assertDistinctSandboxTarget(crConn);
    if (!distinctCheck.ok) {
      return { ok: false, operation: op, profile: resolvedProfile, ...distinctCheck };
    }
    const isFileBaseB = crConn.devBaseKind !== 'server';
    const applyEngine = isFileBaseB ? 'ibcmd' : resolveServerApplyEngine(crConn);
    if (isFileBaseB && !existsSync(distinctCheck.devBasePath)) {
      return { ok: false, operation: op, profile: resolvedProfile, error: `Каталог файловой Базы Б (песочницы) не найден: ${distinctCheck.devBasePath}` };
    }
    if (applyEngine === 'ibcmd' && (!ibcmdPath || (!ibcmdRunner && !existsSync(ibcmdPath)))) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Не найден ibcmd.exe для быстрой загрузки в Базу Б. Укажите путь к платформе 1С или ibcmdPath.' };
    }
    if (applyEngine === 'designer' && (!platformExe && !execRunner)) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Не найден 1cv8.exe для загрузки в серверную Базу Б через Конфигуратор.' };
    }

    const absWorkspace = resolve(workspaceDir);
    onProgress?.({
      stage: 'apply_dev',
      stageLabel: `Заливка изменений в Базу Б (${applyEngine === 'ibcmd' ? 'ibcmd' : '1cv8'})`,
      outputPath: absWorkspace,
    });
    const meta = readSyncMeta(absWorkspace);
    const effBaseBranch = meta?.baseBranch || baseBranch;
    const fullImport = Boolean(args.fullImport);
    const explicitFiles = args.files ? normalizeRelativeXmlFiles(args.files) : null;

    let changedFiles = explicitFiles;
    if (!changedFiles) {
      if (existsSync(join(absWorkspace, '.git'))) {
        changedFiles = await collectWorkspaceChangedFiles(absWorkspace, effBaseBranch, { gitRunner });
      } else if (fullImport) {
        changedFiles = [];
      } else {
        return { ok: false, operation: op, profile: resolvedProfile, error: `В каталоге «${absWorkspace}» нет локального Git. Сначала выполните sync_workspace.` };
      }
    }

    if (!fullImport && changedFiles.length === 0) {
      return {
        ok: true,
        operation: op,
        profile: resolvedProfile,
        skipped: true,
        files: [],
        devBaseKind: isFileBaseB ? 'file' : 'server',
        applyEngine,
        devBasePath: distinctCheck.devBasePath || '',
        targetLabel: distinctCheck.targetLabel || '',
        summary: `Изменённых файлов относительно ветки ${effBaseBranch} не обнаружено — загрузка в Базу Б не требуется.`,
      };
    }

    const missingFiles = changedFiles.filter((f) => !existsSync(join(absWorkspace, f)));
    if (!fullImport && missingFiles.length > 0) {
      return {
        ok: false,
        operation: op,
        profile: resolvedProfile,
        missingFiles,
        error: `Частичный импорт не поддерживает удалённые файлы (${missingFiles.join(', ')}). Выполните apply_dev с fullImport: true.`,
      };
    }

    // Optional external lint diff-gate
    if (!args.skipLint && !args.dryRun && typeof lintRunner === 'function') {
      try {
        const lintRes = await lintRunner({
          root: absWorkspace,
          base: existsSync(join(absWorkspace, '.git')) ? effBaseBranch : null,
          paths: changedFiles,
        });
        const lintReport = lintRes?.report && typeof lintRes.report === 'object' ? lintRes.report : lintRes;
        const blockingCount = Number(lintReport?.counts?.blocking ?? 0);
        if (lintRes?.ok && lintReport?.status === 'failed' && blockingCount > 0) {
          return {
            ok: false,
            operation: op,
            profile: resolvedProfile,
            lintBlocked: true,
            lintReport,
            lintText: lintRes.text || '',
            files: changedFiles,
            error: `Линтер остановил apply_dev до заливки в Базу Б: найдено ${blockingCount} новых блокирующих ошибок относительно ${effBaseBranch}. Исправьте ошибки (или передайте skipLint: true при осознанном исключении).\n${lintRes.text || ''}`,
          };
        }
      } catch { /* non-fatal */ }
    }

    const startedAt = Date.now();
    const rawApplyBindings = Array.isArray(crConn.bindings) && crConn.bindings.length > 0
      ? crConn.bindings.filter((b) => b && b.enabled !== false)
      : [{ id: 'cf', kind: 'cf', extensionName: '', subdir: crConn.workspaceLayout === 'multi_root' ? 'src/cf' : '', workspaceDir: '' }];

    let applyGroups = [];
    if (fullImport) {
      const targetFullBindings = args.bindingId || args.extensionName
        ? rawApplyBindings.filter((b) => (args.bindingId ? b.id === args.bindingId : b.extensionName?.toLowerCase() === String(args.extensionName).toLowerCase()))
        : [
          ...rawApplyBindings.filter((b) => b.kind === 'cf'),
          ...rawApplyBindings.filter((b) => b.kind === 'cfe'),
        ];
      applyGroups = targetFullBindings.map((b) => {
        const sub = String(b.subdir || '').trim().replace(/^[/\\]+|[/\\]+$/g, '').replace(/\\/g, '/');
        const bRoot = b.workspaceDir ? resolve(b.workspaceDir) : absWorkspace;
        return {
          binding: b,
          targetDir: sub ? join(bRoot, sub) : bRoot,
          files: changedFiles,
          bindingRelativeFiles: [],
        };
      });
    } else {
      const routed = routeWorkspaceFilesByBinding(changedFiles, crConn, absWorkspace);
      applyGroups = routed.groups;
      if (applyGroups.length === 0) {
        return {
          ok: false,
          operation: op,
          profile: resolvedProfile,
          files: changedFiles,
          error: `Не удалось сопоставить изменённые файлы ни с одной привязкой (CF/CFE): ${changedFiles.join(', ')}`,
        };
      }
    }

    // --- 3A. Server Base B via 1cv8 DESIGNER ---
    if (!isFileBaseB && applyEngine === 'designer') {
      let safeSrv = '';
      let safeRef = '';
      let safeUser = '';
      try {
        safeSrv = sanitizeCrTextArg(distinctCheck.devBaseServer, 'devBaseServer');
        safeRef = sanitizeCrTextArg(distinctCheck.devBaseRef, 'devBaseRef');
        safeUser = sanitizeCrTextArg(devBaseUser, 'devBaseUser');
      } catch (err) {
        return { ok: false, operation: op, profile: resolvedProfile, error: err.message };
      }
      const effAuth = crConn.devBaseAuthMode || 'auto';
      const runner = execRunner || trackedExecFileAsync;
      const env = {
        ...process.env,
        ONEC_CR_REPO_PASSWORD: '',
        ONEC_IB_PASSWORD: (effAuth === 'os' || effAuth === 'none') ? '' : devBasePwd,
      };
      const importLogs = [];
      for (const grp of applyGroups) {
        const psArgs = [
          '-NoProfile',
          '-ExecutionPolicy', 'Bypass',
          '-File', REPO_OPS_SCRIPT_PATH,
          '-Operation', 'load-files',
          '-SkipRepo',
          '-AllowRootConfig',
          '-PlatformExe', platformExe || exeName,
          '-Server', safeSrv,
          '-Ref', safeRef,
          '-SourceDir', grp.targetDir,
        ];
        if (grp.binding.extensionName) psArgs.push('-Extension', grp.binding.extensionName);
        if (effAuth && effAuth !== 'auto') psArgs.push('-IbAuthMode', effAuth);
        if (safeUser && effAuth !== 'os' && effAuth !== 'none') psArgs.push('-IbUser', safeUser);
        if (fullImport) psArgs.push('-FullImport');
        else psArgs.push('-Files', grp.bindingRelativeFiles.join(','));
        if (args.apply !== false) psArgs.push('-UpdateDb');
        if (args.dryRun) psArgs.push('-DryRun');

        try {
          const res = await runner('powershell.exe', psArgs, {
            env,
            timeout: Math.max(30, Math.min(3600, Number(args.timeoutSec) || 3600)) * 1000,
            windowsHide: true,
            maxBuffer: 16 * 1024 * 1024,
          });
          const rawOut = String(res?.stdout || res?.stderr || '');
          throwIfOnecLoadLogHasError(rawOut, '1cv8 DESIGNER');
          const out = redactSecretsInText(rawOut, 6000).trim();
          if (out) importLogs.push(grp.binding.extensionName ? `[${grp.binding.extensionName}] ${out}` : out);
        } catch (err) {
          const rawErr = redactSecretsInText(String(err?.stderr || err?.stdout || err?.message || err), 4000).trim();
          const locked = isFileLockErrorText(rawErr);
          const needsFullImport = !fullImport && ONEC_LOAD_ERROR_RX.test(rawErr);
          return {
            ok: false,
            operation: op,
            profile: resolvedProfile,
            bindingId: grp.binding.id,
            extensionName: grp.binding.extensionName || '',
            devBaseKind: 'server',
            applyEngine: 'designer',
            targetLabel: distinctCheck.targetLabel,
            lockedBySession: locked,
            ...(needsFullImport ? { needsFullImport: true } : {}),
            files: changedFiles,
            error: locked
              ? `Серверная База Б («${distinctCheck.targetLabel}») заблокирована активным сеансом Конфигуратора/обновления. Закройте Конфигуратор на этой базе и повторите apply_dev. Детали: ${rawErr}`
              : (needsFullImport
                ? `Ошибка 1cv8 при загрузке в серверную Базу Б (${distinctCheck.targetLabel}): ${rawErr}\nПодсказка: База Б, похоже, пустая или её конфигурация отстала от ХР. Выполните первичную полную загрузку из XML: onec_cr_sandbox_sync({ operation: "apply_dev", fullImport: true }).`
                : `Ошибка 1cv8 при загрузке в серверную Базу Б (${distinctCheck.targetLabel}): ${rawErr}`),
          };
        }
      }
      const elapsedMs = Date.now() - startedAt;
      return {
        ok: true,
        operation: op,
        profile: resolvedProfile,
        devBaseKind: 'server',
        applyEngine: 'designer',
        devBaseAuthMode: effAuth,
        targetLabel: distinctCheck.targetLabel,
        platformExe: platformExe || exeName,
        fullImport,
        files: changedFiles,
        appliedBindings: applyGroups.map((g) => ({ id: g.binding.id, extensionName: g.binding.extensionName || '' })),
        elapsedMs,
        importLog: importLogs.join('\n'),
        applyLog: '',
        summary: `Загрузка в серверную Базу Б (${distinctCheck.targetLabel}, Конфигуратор 1cv8${effAuth === 'os' ? ' · ОС /WA+' : ''}) завершена за ${(elapsedMs / 1000).toFixed(1)} с (${fullImport ? 'полная загрузка' : `${changedFiles.length} файл(ов)`}${applyGroups.length > 1 ? `, привязок: ${applyGroups.length}` : ''}).`,
      };
    }

    // --- 3B. File Base B OR Server DBMS Base B via ibcmd ---
    const tmpDataDir = join(tmpdir(), `onec-ibcmd-sandbox-${randomUUID().slice(0, 8)}`);
    mkdirSync(tmpDataDir, { recursive: true });
    let configPath = '';
    if (!isFileBaseB) {
      let yamlText = '';
      try {
        yamlText = buildIbcmdServerConfigYaml({
          dbms: distinctCheck.devBaseDbms,
          dbServer: distinctCheck.devBaseDbServer,
          dbName: distinctCheck.devBaseDbName,
          dbAuthMode: crConn.devBaseDbAuthMode,
          dbUser: crConn.devBaseDbUser,
          dbPwd: crConn.devBaseDbPwd,
        });
      } catch (err) {
        try { rmSync(tmpDataDir, { recursive: true, force: true }); } catch { /* ignore */ }
        return { ok: false, operation: op, profile: resolvedProfile, error: err.message };
      }
      configPath = join(tmpDataDir, 'ibcmd-db.yml');
      await writePrivateTempConfigYaml(configPath, yamlText);
    }

    const runner = ibcmdRunner || trackedExecFileAsync;
    const designerRunner = execRunner || trackedExecFileAsync;
    const PREDEFINED_ERR_RE = /Ссылка на неизвестный предопределенный элемент|unknown predefined/i;
    const importLogs = [];
    const applyLogs = [];
    let retriedPredefinedCount = 0;
    let usedDesignerFallback = false;
    const runOpts = {
      timeout: Math.max(30, Math.min(3600, Number(args.timeoutSec) || 3600)) * 1000,
      windowsHide: true,
      maxBuffer: 16 * 1024 * 1024,
    };

    try {
      for (const grp of applyGroups) {
        const extName = grp.binding.extensionName || '';
        const { importArgs, applyArgs } = buildIbcmdSandboxImportArgs({
          devBasePath: isFileBaseB ? distinctCheck.devBasePath : '',
          configPath,
          workspaceDir: grp.targetDir,
          files: grp.bindingRelativeFiles,
          dataDir: tmpDataDir,
          authMode: crConn.devBaseAuthMode || 'auto',
          user: devBaseUser,
          password: devBasePwd,
          fullImport,
          extensionName: extName,
          threads: args.threads || 3,
        });

        let impRes;
        let groupUsedDesignerFallback = false;
        try {
          impRes = await runner(ibcmdPath, importArgs, runOpts);
        } catch (impErr) {
          const impErrText = String(impErr?.stderr || impErr?.stdout || impErr?.message || impErr);
          const missingExt = extName && /(?:Расширение.*не найдено|Extension.*not found|не существует)/i.test(impErrText);
          if (missingExt) {
            const createArgs = buildIbcmdExtensionCreateArgs({
              devBasePath: isFileBaseB ? distinctCheck.devBasePath : '',
              configPath,
              dataDir: tmpDataDir,
              extensionName: extName,
              authMode: crConn.devBaseAuthMode || 'auto',
              user: devBaseUser,
              password: devBasePwd,
            });
            await runner(ibcmdPath, createArgs, runOpts);
            const fullExtImport = buildIbcmdSandboxImportArgs({
              devBasePath: isFileBaseB ? distinctCheck.devBasePath : '',
              configPath,
              workspaceDir: grp.targetDir,
              files: [],
              dataDir: tmpDataDir,
              authMode: crConn.devBaseAuthMode || 'auto',
              user: devBaseUser,
              password: devBasePwd,
              fullImport: true,
              extensionName: extName,
              threads: args.threads || 3,
            });
            impRes = await runner(ibcmdPath, fullExtImport.importArgs, runOpts);
          } else if (fullImport && PREDEFINED_ERR_RE.test(impErrText)) {
            const prefix = extName ? `[${extName}] ` : '';
            importLogs.push(`${prefix}ibcmd: ошибка предопределённых элементов при полном импорте; выполняем 1 повторный запуск ibcmd...`);
            retriedPredefinedCount += 1;
            try {
              impRes = await runner(ibcmdPath, importArgs, runOpts);
              importLogs.push(`${prefix}ibcmd: повторный запуск импорта завершился успешно.`);
            } catch (retryErr) {
              const retryErrText = String(retryErr?.stderr || retryErr?.stdout || retryErr?.message || retryErr);
              const canFallbackDesigner = PREDEFINED_ERR_RE.test(retryErrText)
                && Boolean(platformExe && (execRunner || existsSync(platformExe)))
                && (isFileBaseB || (distinctCheck.devBaseServer && distinctCheck.devBaseRef));
              if (!canFallbackDesigner) {
                throw retryErr;
              }
              importLogs.push(`${prefix}ibcmd: повторная ошибка предопределённых элементов; переключаемся на fallback 1cv8 DESIGNER /LoadConfigFromFiles${args.apply !== false ? ' /UpdateDBCfg' : ''}...`);
              const cleanAuth = String(crConn.devBaseAuthMode || 'auto').trim().toLowerCase();
              const dAuth = [];
              if (cleanAuth === 'os') dAuth.push('/WA+');
              else if (cleanAuth !== 'none') {
                if (String(devBaseUser || '').trim()) dAuth.push(`/N${String(devBaseUser).trim()}`);
                if (String(devBasePwd || '')) dAuth.push(`/P${String(devBasePwd)}`);
              }
              const dTarget = isFileBaseB
                ? `/F${distinctCheck.devBasePath}`
                : `/S${distinctCheck.devBaseServer}\\${distinctCheck.devBaseRef}`;
              const outLog = join(tmpDataDir, `onec-designer-fallback-${extName || 'main'}.log`);
              const dArgs = [
                'DESIGNER',
                dTarget,
                ...dAuth,
                '/DisableStartupDialogs',
                '/DisableStartupMessages',
                '/LoadConfigFromFiles',
                grp.targetDir,
                ...(extName ? ['-Extension', extName] : []),
                ...(args.apply !== false ? ['/UpdateDBCfg'] : []),
                '/Out',
                outLog,
              ];
              const desRes = await designerRunner(platformExe, dArgs, {
                timeout: Math.max(30, Math.min(3600, Number(args.timeoutSec) || 3600)) * 1000,
                windowsHide: true,
                maxBuffer: 16 * 1024 * 1024,
              });
              let desLogText = '';
              try {
                if (existsSync(outLog)) desLogText = readFileSync(outLog, 'utf8').trim();
              } catch {
                desLogText = '';
              }
              const rawDesOut = [desLogText, String(desRes?.stdout || ''), String(desRes?.stderr || '')].filter(Boolean).join('\n');
              throwIfOnecLoadLogHasError(rawDesOut, '1cv8 DESIGNER fallback');
              const desOut = redactSecretsInText(rawDesOut, 6000).trim();
              importLogs.push(`${prefix}1cv8 DESIGNER fallback завершён успешно${desOut ? `:\n${desOut}` : '.'}`);
              usedDesignerFallback = true;
              groupUsedDesignerFallback = true;
            }
          } else {
            throw impErr;
          }
        }
        const rawImpOut = String(impRes?.stdout || impRes?.stderr || '');
        throwIfOnecLoadLogHasError(rawImpOut, 'ibcmd');
        const impOut = redactSecretsInText(rawImpOut, 6000).trim();
        if (impOut) importLogs.push(extName ? `[${extName}] ${impOut}` : impOut);

        if (args.apply !== false && !groupUsedDesignerFallback) {
          const appRes = await runner(ibcmdPath, applyArgs, runOpts);
          const rawAppOut = String(appRes?.stdout || appRes?.stderr || '');
          throwIfOnecLoadLogHasError(rawAppOut, 'ibcmd');
          const appOut = redactSecretsInText(rawAppOut, 6000).trim();
          if (appOut) applyLogs.push(extName ? `[${extName}] ${appOut}` : appOut);
        }
      }
      const elapsedMs = Date.now() - startedAt;
      return {
        ok: true,
        operation: op,
        profile: resolvedProfile,
        devBaseKind: isFileBaseB ? 'file' : 'server',
        applyEngine: usedDesignerFallback ? 'designer' : 'ibcmd',
        ...(usedDesignerFallback ? { usedDesignerFallback: true, fallbackReason: 'ibcmd_unknown_predefined', platformExe } : {}),
        ...(retriedPredefinedCount > 0 ? { retriedPredefinedCount } : {}),
        devBasePath: isFileBaseB ? distinctCheck.devBasePath : '',
        ...(isFileBaseB ? {} : {
          devBaseDbms: distinctCheck.devBaseDbms,
          devBaseDbServer: distinctCheck.devBaseDbServer,
          devBaseDbName: distinctCheck.devBaseDbName,
          devBaseDbAuthMode: crConn.devBaseDbAuthMode,
        }),
        devBaseAuthMode: crConn.devBaseAuthMode || 'auto',
        targetLabel: distinctCheck.targetLabel,
        ibcmdPath,
        fullImport,
        files: changedFiles,
        appliedBindings: applyGroups.map((g) => ({ id: g.binding.id, extensionName: g.binding.extensionName || '' })),
        elapsedMs,
        importLog: importLogs.join('\n'),
        applyLog: applyLogs.join('\n'),
        summary: usedDesignerFallback
          ? `Загрузка в ${isFileBaseB ? 'файловую' : `серверную (${distinctCheck.targetLabel})`} Базу Б завершена за ${(elapsedMs / 1000).toFixed(1)} с через fallback 1cv8 DESIGNER (/LoadConfigFromFiles${args.apply !== false ? ' /UpdateDBCfg' : ''}) после повторной ошибки ibcmd с предопределёнными элементами.`
          : `Быстрая загрузка в ${isFileBaseB ? 'файловую' : `серверную (${distinctCheck.targetLabel}, СУБД: ${crConn.devBaseDbAuthMode === 'os' ? 'ОС/Windows' : 'SQL'})`} Базу Б (ibcmd) завершена за ${(elapsedMs / 1000).toFixed(1)} с (${resolvedProfile?.name ? `${resolvedProfile.name}, ` : ''}${fullImport ? 'полный импорт' : `${changedFiles.length} файл(ов) --partial`}${applyGroups.length > 1 ? `, привязок: ${applyGroups.length}` : ''}${retriedPredefinedCount > 0 ? `, повтор ibcmd: ${retriedPredefinedCount}` : ''}).`,
      };
    } catch (err) {
      const rawErr = redactSecretsInText(String(err?.stderr || err?.stdout || err?.message || err), 4000).trim();
      const locked = isFileLockErrorText(rawErr);
      const needsFullImport = !fullImport && ONEC_LOAD_ERROR_RX.test(rawErr);
      return {
        ok: false,
        operation: op,
        profile: resolvedProfile,
        devBaseKind: isFileBaseB ? 'file' : 'server',
        applyEngine: 'ibcmd',
        targetLabel: distinctCheck.targetLabel,
        lockedBySession: locked,
        ...(needsFullImport ? { needsFullImport: true } : {}),
        devBasePath: isFileBaseB ? distinctCheck.devBasePath : '',
        files: changedFiles,
        error: locked
          ? `База Б (песочница «${distinctCheck.targetLabel}») заблокирована активным сеансом 1С. Закройте клиент/Конфигуратор 1С на песочнице и повторите apply_dev. Детали: ${rawErr}`
          : (needsFullImport
            ? `Ошибка ibcmd при загрузке в Базу Б (${distinctCheck.targetLabel}): ${rawErr}\nПодсказка: База Б, похоже, пустая или её конфигурация отстала от ХР. Выполните первичную полную загрузку из XML: onec_cr_sandbox_sync({ operation: "apply_dev", fullImport: true }).`
            : `Ошибка ibcmd при загрузке в Базу Б (${distinctCheck.targetLabel}): ${rawErr}`),
      };
    } finally {
      try { rmSync(tmpDataDir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  }

  // --- 3C. PULL_FROM_DEV (База Б -> XML working tree, без автокоммита) ---
  if (op === 'pull_from_dev') {
    if (!workspaceDir || !existsSync(workspaceDir)) {
      return { ok: false, operation: op, profile: resolvedProfile, error: `Локальная XML-папка не найдена: ${workspaceDir || '(не задана)'}.` };
    }
    const distinctCheck = assertDistinctSandboxTarget(crConn);
    if (!distinctCheck.ok) {
      return { ok: false, operation: op, profile: resolvedProfile, ...distinctCheck };
    }
    const isFileBaseB = crConn.devBaseKind !== 'server';
    if (isFileBaseB && !ibcmdRunner && !execRunner && !existsSync(distinctCheck.devBasePath)) {
      return { ok: false, operation: op, profile: resolvedProfile, error: `Каталог файловой Базы Б (песочницы) не найден: ${distinctCheck.devBasePath}` };
    }

    const absWorkspace = resolve(workspaceDir);
    const hasGit = existsSync(join(absWorkspace, '.git'));
    if (hasGit) {
      const repoMatch = checkWorkspaceRepoMatch(absWorkspace);
      if (!repoMatch.ok) {
        return { ok: false, operation: op, profile: resolvedProfile, ...repoMatch };
      }
      if (!args.forceOverwrite) {
        const hasHead = (await runGit(absWorkspace, ['rev-parse', '--verify', 'HEAD'], { gitRunner, allowNonZero: true })).ok;
        if (hasHead) {
          const stRes = await runGit(absWorkspace, ['-c', 'core.quotepath=false', 'status', '--porcelain'], { gitRunner, allowNonZero: true });
          const dirtyLines = stRes.ok ? stRes.stdout.split(/\r?\n/).map((l) => l.trimEnd()).filter(Boolean) : [];
          if (dirtyLines.length > 0) {
            return {
              ok: false,
              operation: op,
              profile: resolvedProfile,
              dirtyWorkspace: true,
              dirtyFiles: dirtyLines.slice(0, 50),
              error: `В XML-папке есть незафиксированные изменения (${dirtyLines.length} файлов). Зафиксируйте их в Git или передайте forceOverwrite: true.`,
            };
          }
        }
      }
    }

    const rawBindings = Array.isArray(crConn.bindings) && crConn.bindings.length > 0
      ? crConn.bindings.filter((b) => b && b.enabled !== false)
      : [{ id: 'cf', kind: 'cf', extensionName: '', subdir: crConn.workspaceLayout === 'multi_root' ? 'src/cf' : '', workspaceDir: '' }];

    const reqBindingId = String(args.bindingId || '').trim().toLowerCase();
    const reqExtName = String(args.extensionName || '').trim().toLowerCase();
    const filteredBindings = (reqBindingId || reqExtName)
      ? rawBindings.filter((b) => {
        const idMatch = !reqBindingId || String(b.id || '').trim().toLowerCase() === reqBindingId;
        const extMatch = !reqExtName || String(b.extensionName || '').trim().toLowerCase() === reqExtName;
        return idMatch && extMatch;
      })
      : rawBindings;
    if (filteredBindings.length === 0) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Не найдено ни одной привязки Хранилища для обратной выгрузки (bindingId / extensionName).' };
    }
    const orderedBindings = [
      ...filteredBindings.filter((b) => b.kind === 'cf'),
      ...filteredBindings.filter((b) => b.kind === 'cfe'),
    ];

    const configuredEngine = isFileBaseB
      ? (crConn.devBaseApplyEngine === 'designer' ? 'designer' : 'ibcmd')
      : resolveServerApplyEngine(crConn);
    const hasIbcmd = Boolean(ibcmdPath && (ibcmdRunner || existsSync(ibcmdPath)));
    const useIbcmd = configuredEngine !== 'designer' && hasIbcmd;
    const engine = useIbcmd ? 'ibcmd' : 'designer';

    if (engine === 'designer' && (!platformExe && !execRunner)) {
      return {
        ok: false,
        operation: op,
        profile: resolvedProfile,
        error: configuredEngine === 'designer'
          ? 'Не найден 1cv8.exe для выгрузки XML из Базы Б через Конфигуратор.'
          : 'Не найден ни ibcmd.exe, ни 1cv8.exe для выгрузки XML из Базы Б.',
      };
    }

    const startedAt = Date.now();
    const targets = [];

    if (engine === 'ibcmd') {
      const tmpDataDir = join(tmpdir(), `onec-ibcmd-pull-${randomUUID().slice(0, 8)}`);
      mkdirSync(tmpDataDir, { recursive: true });
      let configPath = '';
      try {
        if (!isFileBaseB) {
          const yamlText = buildIbcmdServerConfigYaml({
            dbms: distinctCheck.devBaseDbms || crConn.devBaseDbms || 'MSSQLServer',
            dbServer: distinctCheck.devBaseDbServer,
            dbName: distinctCheck.devBaseDbName,
            dbAuthMode: crConn.devBaseDbAuthMode || 'os',
            dbUser: crConn.devBaseDbUser || '',
            dbPwd: crConn.devBaseDbPwd || '',
          });
          configPath = join(tmpDataDir, 'ibcmd-db.yml');
          await writePrivateTempConfigYaml(configPath, yamlText);
        }
        const runner = ibcmdRunner || trackedExecFileAsync;
        const runOpts = {
          timeout: Math.max(30, Math.min(3600, Number(args.timeoutSec) || 3600)) * 1000,
          windowsHide: true,
          maxBuffer: 16 * 1024 * 1024,
        };
        for (const b of orderedBindings) {
          const bSubdir = String(b.subdir || '').trim().replace(/^[/\\]+|[/\\]+$/g, '').replace(/\\/g, '/');
          const bRoot = b.workspaceDir ? resolve(b.workspaceDir) : absWorkspace;
          const targetOutDir = bSubdir ? join(bRoot, bSubdir) : bRoot;
          if (!existsSync(targetOutDir)) mkdirSync(targetOutDir, { recursive: true });
          const bIncremental = existsSync(join(targetOutDir, 'ConfigDumpInfo.xml'));
          onProgress?.({
            stage: 'pull_from_dev',
            stageLabel: `Обратная выгрузка База Б → XML (ibcmd, ${b.extensionName || 'Основная конфигурация'})`,
            bindingId: b.id,
            extensionName: b.extensionName || '',
            outputPath: targetOutDir,
          });
          const ibcmdArgs = [
            'infobase',
            ...buildIbcmdBaseAExportArgs({
              configPath,
              dbPath: isFileBaseB ? resolve(distinctCheck.devBasePath) : '',
              dataDir: tmpDataDir,
              workspaceDir: targetOutDir,
              incremental: bIncremental,
              threads: args.threads || 3,
              extensionName: b.extensionName || '',
              authMode: crConn.devBaseAuthMode || 'auto',
              user: devBaseUser,
              password: devBasePwd,
            }),
          ];
          await runner(ibcmdPath, ibcmdArgs, runOpts);
          targets.push({
            id: b.id,
            kind: b.kind,
            extensionName: b.extensionName || '',
            targetDir: targetOutDir,
            incremental: bIncremental,
          });
        }
      } catch (err) {
        const rawErr = redactSecretsInText(String(err?.stderr || err?.stdout || err?.message || err), 4000).trim();
        const locked = isFileLockErrorText(rawErr);
        return {
          ok: false,
          operation: op,
          profile: resolvedProfile,
          engine: 'ibcmd',
          devBaseKind: isFileBaseB ? 'file' : 'server',
          targetLabel: distinctCheck.targetLabel || '',
          lockedBySession: locked,
          error: locked
            ? `База Б (песочница «${distinctCheck.targetLabel}») заблокирована активным сеансом 1С. Закройте клиент/Конфигуратор 1С на песочнице и повторите pull_from_dev. Детали: ${rawErr}`
            : `Ошибка ibcmd при выгрузке XML из Базы Б (${distinctCheck.targetLabel}): ${rawErr}`,
        };
      } finally {
        try { rmSync(tmpDataDir, { recursive: true, force: true }); } catch { /* ignore */ }
      }
    } else {
      let safeSrv = '';
      let safeRef = '';
      let safeUser = '';
      try {
        if (!isFileBaseB) {
          safeSrv = sanitizeCrTextArg(distinctCheck.devBaseServer, 'devBaseServer');
          safeRef = sanitizeCrTextArg(distinctCheck.devBaseRef, 'devBaseRef');
        }
        safeUser = sanitizeCrTextArg(devBaseUser, 'devBaseUser');
      } catch (err) {
        return { ok: false, operation: op, profile: resolvedProfile, error: err.message };
      }
      const effAuth = crConn.devBaseAuthMode || 'auto';
      const runner = execRunner || trackedExecFileAsync;
      const env = {
        ...process.env,
        ONEC_CR_REPO_PASSWORD: '',
        ONEC_IB_PASSWORD: (effAuth === 'os' || effAuth === 'none') ? '' : devBasePwd,
      };
      for (const b of orderedBindings) {
        const bSubdir = String(b.subdir || '').trim().replace(/^[/\\]+|[/\\]+$/g, '').replace(/\\/g, '/');
        const bRoot = b.workspaceDir ? resolve(b.workspaceDir) : absWorkspace;
        const targetOutDir = bSubdir ? join(bRoot, bSubdir) : bRoot;
        if (!existsSync(targetOutDir)) mkdirSync(targetOutDir, { recursive: true });
        const bIncremental = existsSync(join(targetOutDir, 'ConfigDumpInfo.xml'));
        onProgress?.({
          stage: 'pull_from_dev',
          stageLabel: `Обратная выгрузка База Б → XML (1cv8, ${b.extensionName || 'Основная конфигурация'})`,
          bindingId: b.id,
          extensionName: b.extensionName || '',
          outputPath: targetOutDir,
        });
        const psArgs = [
          '-NoProfile',
          '-ExecutionPolicy', 'Bypass',
          '-File', REPO_OPS_SCRIPT_PATH,
          '-Operation', 'dump-files',
          '-SkipRepo',
          '-PlatformExe', platformExe || exeName,
          ...(isFileBaseB
            ? ['-FilePath', resolve(distinctCheck.devBasePath)]
            : ['-Server', safeSrv, '-Ref', safeRef]),
          '-OutputPath', targetOutDir,
        ];
        if (b.extensionName) psArgs.push('-Extension', b.extensionName);
        if (effAuth && effAuth !== 'auto') psArgs.push('-IbAuthMode', effAuth);
        if (safeUser && effAuth !== 'os' && effAuth !== 'none') psArgs.push('-IbUser', safeUser);
        if (args.dryRun) psArgs.push('-DryRun');
        try {
          await runner('powershell.exe', psArgs, {
            env,
            timeout: Math.max(30, Math.min(3600, Number(args.timeoutSec) || 3600)) * 1000,
            windowsHide: true,
            maxBuffer: 16 * 1024 * 1024,
          });
          targets.push({
            id: b.id,
            kind: b.kind,
            extensionName: b.extensionName || '',
            targetDir: targetOutDir,
            incremental: bIncremental,
          });
        } catch (err) {
          const rawErr = redactSecretsInText(String(err?.stderr || err?.stdout || err?.message || err), 4000).trim();
          const locked = isFileLockErrorText(rawErr);
          return {
            ok: false,
            operation: op,
            profile: resolvedProfile,
            engine: 'designer',
            devBaseKind: isFileBaseB ? 'file' : 'server',
            targetLabel: distinctCheck.targetLabel || '',
            lockedBySession: locked,
            error: locked
              ? `База Б («${distinctCheck.targetLabel}») заблокирована активным сеансом Конфигуратора/обновления. Закройте Конфигуратор на этой базе и повторите pull_from_dev. Детали: ${rawErr}`
              : `Ошибка 1cv8 при выгрузке XML из Базы Б (${distinctCheck.targetLabel}): ${rawErr}`,
          };
        }
      }
    }

    let changedFiles = [];
    let diffStat = '';
    if (hasGit) {
      const stRes = await runGit(absWorkspace, ['-c', 'core.quotepath=false', 'status', '--porcelain'], { gitRunner, allowNonZero: true });
      if (stRes.ok) {
        changedFiles = stRes.stdout
          .split(/\r?\n/)
          .map((l) => l.trimEnd())
          .filter(Boolean)
          .map((l) => {
            let p = l.slice(3).trim();
            if (p.includes(' -> ')) p = p.split(' -> ').pop().trim();
            return p.replace(/^"|"$/g, '').replace(/\\/g, '/');
          });
      }
      const statRes = await runGit(absWorkspace, ['-c', 'core.quotepath=false', 'diff', '--stat'], { gitRunner, allowNonZero: true });
      if (statRes.ok) {
        diffStat = statRes.stdout.trim();
      }
    }

    const elapsedMs = Date.now() - startedAt;
    return {
      ok: true,
      operation: op,
      profile: resolvedProfile,
      engine,
      devBaseKind: isFileBaseB ? 'file' : 'server',
      targetLabel: distinctCheck.targetLabel || '',
      targets,
      changedFiles,
      changedCount: changedFiles.length,
      diffStat,
      elapsedMs,
      summary: changedFiles.length > 0
        ? `Обратная выгрузка База Б → XML (${engine}, ${distinctCheck.targetLabel}) завершена за ${(elapsedMs / 1000).toFixed(1)} с: изменено ${changedFiles.length} файл(ов). Изменения оставлены в working tree (без автокоммита).`
        : `Обратная выгрузка База Б → XML (${engine}, ${distinctCheck.targetLabel}) завершена за ${(elapsedMs / 1000).toFixed(1)} с: отличий от текущего XML не найдено.`,
    };
  }

  // --- 4. PREPARE_CR_PUSH (3-way merge, NEVER auto-commit to CR!) ---
  if (op === 'prepare_cr_push') {
    if (!crRepoEnabled) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Модуль Хранилища конфигураций 1С отключён в настройках.' };
    }
    if (!workspaceDir || !existsSync(join(workspaceDir, '.git'))) {
      return { ok: false, operation: op, profile: resolvedProfile, error: `В локальной XML-папке «${workspaceDir || '(не задана)'}» нет Git-репозитория. Сначала выполните sync_workspace.` };
    }

    const startedAt = Date.now();
    const absWorkspace = resolve(workspaceDir);

    const repoMatch = checkWorkspaceRepoMatch(absWorkspace);
    if (!repoMatch.ok) {
      return { ok: false, operation: op, profile: resolvedProfile, ...repoMatch };
    }
    const meta = repoMatch.meta;
    const effBaseBranch = meta?.baseBranch || baseBranch;
    const syncedCrVersion = Number(meta?.crVersion) || 0;
    const sbState = readCrSandboxState(absWorkspace);

    const activeSlotId = crConn.activeSlot?.id || String(args.slotId || '').trim() || 'default';
    if (
      sbState.baseAOccupiedBySlot
      && sbState.baseAOccupiedBySlot.slotId
      && sbState.baseAOccupiedBySlot.slotId !== activeSlotId
      && !args.forceBaseA
    ) {
      return {
        ok: false,
        operation: op,
        profile: resolvedProfile,
        baseAOccupied: true,
        occupiedBy: sbState.baseAOccupiedBySlot,
        error: `База А сейчас занята задачей из слота «${sbState.baseAOccupiedBySlot.slotId}» (ветка ${sbState.baseAOccupiedBySlot.branch || '?'}). Поместите её изменения в ХР вручную и освободите Базу А (release_base_a), либо передайте forceBaseA: true.`,
      };
    }

    const changedFiles = args.files
      ? normalizeRelativeXmlFiles(args.files)
      : await collectWorkspaceChangedFiles(absWorkspace, effBaseBranch, { gitRunner });

    if (changedFiles.length === 0) {
      return {
        ok: false,
        operation: op,
        profile: resolvedProfile,
        error: `Нет изменённых файлов относительно ветки ${effBaseBranch} — нечего переносить в Хранилище 1С.`,
      };
    }

    const conflictMarkerRx = /^(<{7}\s|={7}\r?$|>{7}\s)/m;
    const brokenConflictFiles = [];
    for (const rel of changedFiles) {
      const full = join(absWorkspace, rel);
      if (existsSync(full)) {
        const txt = readFileSync(full, 'utf8');
        if (conflictMarkerRx.test(txt)) brokenConflictFiles.push(rel);
      }
    }
    if (brokenConflictFiles.length > 0) {
      return {
        ok: false,
        operation: op,
        profile: resolvedProfile,
        error: `Обнаружены маркеры конфликта Git (<<<<<<<) в файлах: ${brokenConflictFiles.join(', ')}. Разрешите конфликты перед переносом в ХР.`,
      };
    }

    if (!args.skipLint && typeof lintRunner === 'function') {
      try {
        const lintRes = await lintRunner({
          root: absWorkspace,
          base: effBaseBranch,
          paths: changedFiles,
        });
        const lintReport = lintRes?.report && typeof lintRes.report === 'object' ? lintRes.report : lintRes;
        const blockingCount = Number(lintReport?.counts?.blocking ?? 0);
        if (lintRes?.ok && lintReport?.status === 'failed' && blockingCount > 0) {
          return {
            ok: false,
            operation: op,
            profile: resolvedProfile,
            lintBlocked: true,
            lintReport,
            lintText: lintRes.text || '',
            files: changedFiles,
            error: `Линтер остановил prepare_cr_push до захвата объектов в ХР: найдено ${blockingCount} новых блокирующих ошибок относительно ${effBaseBranch}. Исправьте ошибки (или передайте skipLint: true).\n${lintRes.text || ''}`,
          };
        }
      } catch { /* non-fatal */ }
    }

    const routed = routeWorkspaceFilesByBinding(changedFiles, crConn, absWorkspace);
    if (routed.groups.length === 0) {
      return {
        ok: false,
        operation: op,
        profile: resolvedProfile,
        unmappedFiles: routed.unroutedFiles,
        error: `Не удалось сопоставить изменённые файлы ни с одной привязкой Хранилища (CF/CFE): ${changedFiles.join(', ')}.`,
      };
    }

    const preparedGroups = [];
    for (const grp of routed.groups) {
      const mapped = mapXmlPathsTo1cObjects(grp.bindingRelativeFiles);
      if (mapped.rootConfigFiles.length > 0 && !args.allowRootConfig) {
        return {
          ok: false,
          operation: op,
          profile: resolvedProfile,
          bindingId: grp.binding.id,
          extensionName: grp.binding.extensionName || '',
          blockedByRootConfig: true,
          rootConfigFiles: mapped.rootConfigFiles,
          objects: mapped.objects,
          error: `В изменениях затронут корневой файл конфигурации (${mapped.rootConfigFiles.join(', ')}) — обычно это добавление/удаление объекта метаданных. Автоматический перенос корня в ХР заблокирован политикой безопасности: перенесите добавление объекта вручную через .cf («Сравнить, объединить») либо повторите с явным подтверждением пользователя allowRootConfig: true.`,
        };
      }
      if (mapped.unmappedFiles.length > 0) {
        return {
          ok: false,
          operation: op,
          profile: resolvedProfile,
          bindingId: grp.binding.id,
          unmappedFiles: mapped.unmappedFiles,
          error: `Не удалось определить объект метаданных 1С для файлов: ${mapped.unmappedFiles.join(', ')}. Уберите лишние файлы из XML-папки или укажите явный список files.`,
        };
      }
      if (mapped.objects.length === 0) {
        return {
          ok: false,
          operation: op,
          profile: resolvedProfile,
          bindingId: grp.binding.id,
          error: 'Не найдено ни одного прикладного объекта метаданных 1С для захвата в Хранилище.',
        };
      }
      preparedGroups.push({ grp, mapped });
    }

    const bindingResults = [];
    const allObjects = [];
    const allDetailedObjects = [];
    const allLoadableFiles = [];
    const curBranchRes = await runGit(absWorkspace, ['rev-parse', '--abbrev-ref', 'HEAD'], { gitRunner, allowNonZero: true });
    const currentBranch = curBranchRes.ok ? curBranchRes.stdout.trim() : '';

    for (const { grp, mapped } of preparedGroups) {
      const b = grp.binding;
      const bSyncedVer = Number(sbState.baseCrVersions?.[b.id]) || syncedCrVersion;
      const bOpArgs = {
        ...args,
        ...(resolvedProfile?.id ? { profileId: resolvedProfile.id } : {}),
        bindingId: b.id,
        extensionName: b.extensionName || '',
      };

      const updRes = await runCrRepoOperation({
        args: { ...bOpArgs, operation: 'update', timeoutSec: Math.max(30, Math.min(3600, Number(args.timeoutSec) || 3600)) },
        state,
        vault,
        detectedPlatforms,
        execRunner,
        sessionCwd,
      });
      if (!updRes.ok) {
        return { ok: false, operation: op, profile: resolvedProfile, bindingId: b.id, extensionName: b.extensionName || '', stage: 'cr_update', error: updRes.error };
      }

      const histRes = await runCrRepoOperation({
        args: {
          ...bOpArgs,
          operation: 'history',
          timeoutSec: 600,
          ...(bSyncedVer > 0 ? { versionFrom: bSyncedVer + 1 } : {}),
        },
        state,
        vault,
        detectedPlatforms,
        execRunner,
        sessionCwd,
      });

      const targetIdSet = new Set(mapped.objects.map(extractObjectTailIdentifier).filter(Boolean));
      let currentCrVersion = bSyncedVer;
      const historyConflicts = [];
      let newRevisions = [];
      if (histRes.ok) {
        const parsedHist = parseCrHistoryReport(histRes.stdout);
        if (parsedHist.latestVersion > currentCrVersion) currentCrVersion = parsedHist.latestVersion;
        newRevisions = bSyncedVer > 0
          ? parsedHist.revisions.filter((r) => r.version > bSyncedVer)
          : [];
        for (const rev of newRevisions) {
          for (const objName of rev.allObjects) {
            const tail = extractObjectTailIdentifier(objName);
            if (tail && targetIdSet.has(tail)) {
              historyConflicts.push({
                version: rev.version,
                user: rev.user,
                object: objName,
                comment: rev.comment,
              });
            }
          }
        }
      }

      onProgress?.({
        stage: 'check_conflicts',
        stageLabel: `Проверка конфликтов с ХР (${b.extensionName || 'Основная конфигурация'})`,
        bindingId: b.id,
        extensionName: b.extensionName || '',
        outputPath: absWorkspace,
      });
      const fileConflicts = [];
      const freshFileContents = new Map();
      const tmpCheckDir = join(tmpdir(), `onec-cr-conflict-check-${randomUUID().slice(0, 8)}`);
      mkdirSync(tmpCheckDir, { recursive: true });
      try {
        const freshDump = await runCrRepoOperation({
          args: {
            ...bOpArgs,
            operation: 'dump-files',
            timeoutSec: 3600,
            outputPath: tmpCheckDir,
            files: mapped.loadableFiles,
          },
          state,
          vault,
          detectedPlatforms,
          execRunner,
          sessionCwd,
        });
        if (freshDump.ok) {
          for (let idxF = 0; idxF < mapped.loadableFiles.length; idxF += 1) {
            const rel = mapped.loadableFiles[idxF];
            const wsRel = grp.files[idxF] || rel;
            const freshPath = join(tmpCheckDir, rel);
            if (!existsSync(freshPath)) continue;
            const freshText = readFileSync(freshPath, 'utf8');
            const baseShow = await runGit(absWorkspace, ['show', `${effBaseBranch}:${wsRel}`], { gitRunner, allowNonZero: true });
            if (!baseShow.ok) continue;
            if (normalizeTextForDiff(freshText) !== normalizeTextForDiff(baseShow.stdout)) {
              fileConflicts.push(wsRel);
              freshFileContents.set(wsRel, freshText);
            }
          }
        }
      } finally {
        try { rmSync(tmpCheckDir, { recursive: true, force: true }); } catch { /* ignore */ }
      }

      if (historyConflicts.length > 0 || fileConflicts.length > 0) {
        let mergedCleanlyRetestRequired = false;
        let conflictDetected = false;
        let mergeConflictFiles = [];
        if (freshFileContents.size > 0 && currentBranch && currentBranch !== effBaseBranch && currentBranch !== 'HEAD') {
          try {
            await runGit(absWorkspace, ['checkout', effBaseBranch], { gitRunner });
            for (const [wsRel, content] of freshFileContents.entries()) {
              const dst = join(absWorkspace, wsRel);
              mkdirSync(join(dst, '..'), { recursive: true });
              writeFileSync(dst, content, 'utf8');
            }
            await runGit(absWorkspace, ['-c', 'core.autocrlf=false', 'add', ...Array.from(freshFileContents.keys())], { gitRunner });
            await runGit(absWorkspace, ['commit', '-m', `sync(3-way): CR v${currentCrVersion || '?'} (${b.id})`], { gitRunner });
            writeCrSandboxState(absWorkspace, { baseCrVersions: { [b.id]: currentCrVersion } });
            await runGit(absWorkspace, ['checkout', currentBranch], { gitRunner });
            const mergeRes = await runGit(absWorkspace, ['merge', '--no-edit', effBaseBranch], { gitRunner, allowNonZero: true });
            if (mergeRes.ok) {
              mergedCleanlyRetestRequired = true;
            } else {
              conflictDetected = true;
              const unmergedRes = await runGit(absWorkspace, ['diff', '--name-only', '--diff-filter=U'], { gitRunner, allowNonZero: true });
              mergeConflictFiles = unmergedRes.ok ? unmergedRes.stdout.split(/\r?\n/).map((x) => x.trim()).filter(Boolean) : fileConflicts;
              await runGit(absWorkspace, ['merge', '--abort'], { gitRunner, allowNonZero: true });
            }
          } catch {
            try { await runGit(absWorkspace, ['checkout', currentBranch], { gitRunner, allowNonZero: true }); } catch { /* ignore */ }
          }
        }

        const conflictSummaryParts = [];
        if (historyConflicts.length > 0) {
          conflictSummaryParts.push(
            `в ХР появились новые версии по тем же объектам: ${historyConflicts.map((c) => `v${c.version} (${c.user || '?'}: ${c.object})`).join('; ')}`,
          );
        }
        if (fileConflicts.length > 0) {
          conflictSummaryParts.push(`файлы изменились в ХР после sync: ${fileConflicts.join(', ')}`);
        }
        return {
          ok: false,
          operation: op,
          profile: resolvedProfile,
          bindingId: b.id,
          extensionName: b.extensionName || '',
          conflict: true,
          conflictDetected,
          mergedCleanlyRetestRequired,
          syncedCrVersion: bSyncedVer,
          currentCrVersion,
          conflictedObjects: historyConflicts,
          conflictedFiles: mergeConflictFiles.length > 0 ? mergeConflictFiles : fileConflicts,
          newRevisions,
          error: mergedCleanlyRetestRequired
            ? `В ХР (${b.extensionName || 'CF'}) ревизия обновилась, но Git автоматически объединил изменения без конфликтов (${fileConflicts.join(', ')}). Перезалейте в Базу Б (apply_dev), перепроверьте работоспособность и повторите prepare_cr_push.`
            : `ОСТАНОВЛЕНО: обнаружен конфликт с параллельными изменениями в Хранилище 1С (${conflictSummaryParts.join('; ')}). Слепая перезапись заблокирована! Обновите локальную ветку (sync_workspace / merge в git), объедините правки и повторите prepare_cr_push.`,
        };
      }

      const includeSubordinate = typeof args.includeSubordinate === 'boolean'
        ? args.includeSubordinate
        : mapped.includeSubordinateRecommended;
      const alreadyLockedSet = new Set((sbState.lockedByUs?.[b.id] || []).map((o) => String(o).toLowerCase()));
      const objectsToLock = mapped.objects.filter((o) => !alreadyLockedSet.has(o.toLowerCase()));

      let lockRes = { ok: true, stdout: 'Объекты уже захвачены ранее (early/check_then_lock).' };
      if (objectsToLock.length > 0) {
        onProgress?.({
          stage: 'lock_objects',
          stageLabel: `Захват объектов в Базе А (${b.extensionName || 'Основная конфигурация'})`,
          bindingId: b.id,
          extensionName: b.extensionName || '',
          outputPath: absWorkspace,
        });
        lockRes = await runCrRepoOperation({
          args: {
            ...bOpArgs,
            operation: 'lock',
            objects: objectsToLock,
            includeSubordinate,
          },
          state,
          vault,
          detectedPlatforms,
          execRunner,
          sessionCwd,
        });
        if (!lockRes.ok) {
          return {
            ok: false,
            operation: op,
            profile: resolvedProfile,
            bindingId: b.id,
            extensionName: b.extensionName || '',
            stage: 'cr_lock',
            objects: mapped.objects,
            includeSubordinate,
            error: `Не удалось захватить объекты в Хранилище 1С (${objectsToLock.join(', ')}): ${lockRes.error}`,
          };
        }
        const mergedLocked = [...new Set([...(sbState.lockedByUs?.[b.id] || []), ...objectsToLock])];
        writeCrSandboxState(absWorkspace, { lockedByUs: { [b.id]: mergedLocked } });
      }

      let loadRes = { ok: true, stdout: '' };
      let diffRes = { ok: true, stdout: '' };
      if (crConn.allowLoadToBaseA) {
        onProgress?.({
          stage: 'load_base_a',
          stageLabel: `Загрузка файлов в Базу А (${b.extensionName || 'Основная конфигурация'})`,
          bindingId: b.id,
          extensionName: b.extensionName || '',
          outputPath: absWorkspace,
        });
        loadRes = await runCrRepoOperation({
          args: {
            ...bOpArgs,
            operation: 'load-files',
            timeoutSec: 3600,
            sourceDir: grp.targetDir,
            files: mapped.loadableFiles,
            allowRootConfig: Boolean(args.allowRootConfig),
            allowLoadToBaseA: true,
            updateDb: Boolean(args.updateDb),
          },
          state,
          vault,
          detectedPlatforms,
          execRunner,
          sessionCwd,
        });
        if (!loadRes.ok) {
          return {
            ok: false,
            operation: op,
            profile: resolvedProfile,
            bindingId: b.id,
            extensionName: b.extensionName || '',
            stage: 'cr_load_files',
            lockedObjects: mapped.objects,
            files: mapped.loadableFiles,
            error: `Объекты захвачены в Базе А, но загрузка файлов завершилась ошибкой: ${loadRes.error}. Проверьте файлы или отмените захват через onec_cr_repo_ops(operation="unlock").`,
          };
        }

        diffRes = await runCrRepoOperation({
          args: {
            ...bOpArgs,
            operation: 'diff',
            ...(currentCrVersion > 0 ? { versionTo: currentCrVersion } : {}),
          },
          state,
          vault,
          detectedPlatforms,
          execRunner,
          sessionCwd,
        });
      }

      allObjects.push(...mapped.objects);
      allDetailedObjects.push(...mapped.detailedObjects);
      allLoadableFiles.push(...grp.files);
      bindingResults.push({
        bindingId: b.id,
        kind: b.kind,
        extensionName: b.extensionName || '',
        repoAddress: updRes.repoAddress,
        syncedCrVersion: bSyncedVer,
        currentCrVersion,
        objects: mapped.objects,
        detailedObjects: mapped.detailedObjects,
        includeSubordinate,
        files: mapped.loadableFiles,
        loadedToBaseA: Boolean(crConn.allowLoadToBaseA),
        lockLog: lockRes.stdout,
        loadLog: crConn.allowLoadToBaseA
          ? (String(loadRes.stdout || '').trim() || `✓ Загружено файлов в Базу А: ${mapped.loadableFiles.length} (1cv8 /LoadConfigFromFiles, код 0).`)
          : 'Загрузка файлов в Базу А отключена по умолчанию (объекты захвачены; перенос правок разработчик выполняет вручную через «Сравнить, объединить с конфигурацией из файла…»).',
        diffOk: diffRes.ok,
        diff: crConn.allowLoadToBaseA ? (diffRes.ok ? diffRes.stdout : (diffRes.error || '')) : '',
      });
    }

    writeCrSandboxState(absWorkspace, {
      baseAOccupiedBySlot: {
        slotId: activeSlotId,
        branch: currentBranch || effBaseBranch,
        preparedAt: new Date().toISOString(),
        bindings: bindingResults.map((r) => ({ bindingId: r.bindingId, extensionName: r.extensionName, objects: r.objects })),
      },
    });

    const primary = bindingResults[0];
    const elapsedMs = Date.now() - startedAt;
    const loadedToBaseA = Boolean(crConn.allowLoadToBaseA);
    return {
      ok: true,
      operation: op,
      profile: resolvedProfile,
      readyForCommit: false,
      autoCommitted: false,
      loadedToBaseA,
      manualTransferRequired: !loadedToBaseA,
      workspaceDir: absWorkspace,
      repoAddress: primary.repoAddress,
      syncedCrVersion: primary.syncedCrVersion,
      currentCrVersion: primary.currentCrVersion,
      objects: allObjects,
      detailedObjects: allDetailedObjects,
      includeSubordinate: primary.includeSubordinate,
      files: allLoadableFiles,
      lockLog: bindingResults.map((r) => (r.extensionName ? `[${r.extensionName}] ${r.lockLog}` : r.lockLog)).join('\n'),
      loadLog: bindingResults.map((r) => (r.extensionName ? `[${r.extensionName}] ${r.loadLog}` : r.loadLog)).join('\n'),
      diffOk: bindingResults.every((r) => r.diffOk),
      diff: bindingResults.map((r) => (r.extensionName ? `=== Расширение ${r.extensionName} ===\n${r.diff}` : r.diff)).join('\n\n'),
      bindingResults,
      elapsedMs,
      nextStep: loadedToBaseA
        ? `Изменения загружены в захваченные объекты Базы А (папка ${absWorkspace}). Проверьте их в Конфигураторе Базы А и поместите в Хранилище 1С вручную (автопомещение агентом отключено). Для отмены захвата: onec_cr_repo_ops({ operation: "unlock"${resolvedProfile?.id ? `, profileId: ${JSON.stringify(resolvedProfile.id)}` : ''}, objects: ${JSON.stringify(primary.objects)}, includeSubordinate: ${primary.includeSubordinate}, force: true, confirmForce: true }).`
        : `Объекты захвачены в Базе А (${allObjects.join(', ')}). Загрузка изменений в Базу А выключена по умолчанию: перенесите правки из ${absWorkspace} (или из Базы Б) в Базу А вручную через «Сравнить, объединить с конфигурацией из файла…» и поместите в Хранилище 1С самостоятельно.`,
    };
  }

  // --- 5. DUMP_CF ---
  if (op === 'dump_cf') {
    const startedAt = Date.now();
    const sourceTarget = String(args.source || 'base_b').trim().toLowerCase() === 'base_a' ? 'base_a' : 'base_b';
    const extName = String(args.extensionName || '').trim();
    const defaultExt = extName ? `${extName}.cfe` : `${resolvedProfile?.id || 'config'}.cf`;
    const baseOutRoot = workspaceDir ? resolve(workspaceDir) : tmpdir();
    const rawOutPath = String(args.outputPath || '').trim() || join(baseOutRoot, 'build', defaultExt);
    const outPath = resolve(rawOutPath);
    mkdirSync(dirname(outPath), { recursive: true });

    if (sourceTarget === 'base_a') {
      const dumpRes = await runCrRepoOperation({
        args: {
          ...args,
          operation: 'dump',
          outputPath: outPath,
          ...(extName ? { extensionName: extName } : {}),
        },
        state,
        vault,
        detectedPlatforms,
        execRunner,
        sessionCwd,
      });
      if (!dumpRes.ok) {
        return { ok: false, operation: op, profile: resolvedProfile, source: sourceTarget, extensionName: extName, error: dumpRes.error };
      }
      const sizeBytes = existsSync(outPath) ? statSync(outPath).size : 0;
      return {
        ok: true,
        operation: op,
        profile: resolvedProfile,
        source: sourceTarget,
        extensionName: extName,
        outputPath: outPath,
        sizeBytes,
        elapsedMs: Date.now() - startedAt,
        summary: `Выгрузка ${extName ? `расширения ${extName} (.cfe)` : 'конфигурации (.cf)'} из Базы А выполнена: ${outPath} (${sizeBytes} Б).`,
      };
    }

    const distinctCheck = assertDistinctSandboxTarget(crConn);
    if (!distinctCheck.ok) {
      return { ok: false, operation: op, profile: resolvedProfile, source: sourceTarget, ...distinctCheck };
    }
    const isFileBaseB = crConn.devBaseKind !== 'server';
    const engine = isFileBaseB ? 'ibcmd' : resolveServerApplyEngine(crConn);
    if (engine === 'ibcmd') {
      if (!ibcmdPath || (!ibcmdRunner && !existsSync(ibcmdPath))) {
        return { ok: false, operation: op, profile: resolvedProfile, error: 'Не найден ibcmd.exe для выгрузки .cf/.cfe из Базы Б.' };
      }
      const tmpDataDir = join(tmpdir(), `onec-ibcmd-save-${randomUUID().slice(0, 8)}`);
      mkdirSync(tmpDataDir, { recursive: true });
      try {
        let cfgPath = '';
        if (!isFileBaseB) {
          const yamlText = buildIbcmdServerConfigYaml({
            dbms: crConn.devBaseDbms || 'MSSQLServer',
            dbServer: distinctCheck.devBaseDbServer,
            dbName: distinctCheck.devBaseDbName,
            dbAuthMode: crConn.devBaseDbAuthMode || 'os',
            dbUser: crConn.devBaseDbUser || '',
            dbPwd: crConn.devBaseDbPwd || '',
          });
          cfgPath = join(tmpDataDir, 'ibcmd-db.yml');
          await writePrivateTempConfigYaml(cfgPath, yamlText);
        }
        const auth = [];
        const cleanAuth = String(crConn.devBaseAuthMode || 'auto').trim().toLowerCase();
        if (cleanAuth !== 'os' && cleanAuth !== 'none') {
          if (String(crConn.devBaseUser || '').trim()) auth.push(`--user=${String(crConn.devBaseUser).trim()}`);
          if (String(crConn.devBasePwd || '')) auth.push(`--password=${String(crConn.devBasePwd)}`);
        }
        const saveArgs = [
          'config',
          'save',
          cfgPath ? `--config=${cfgPath}` : `--db-path=${resolve(distinctCheck.devBasePath)}`,
          `--data=${tmpDataDir}`,
          ...auth,
          ...(extName ? [`--extension=${extName}`] : []),
          outPath,
        ];
        const runner = ibcmdRunner || trackedExecFileAsync;
        await runner(ibcmdPath, saveArgs, { timeout: Math.max(30, Math.min(3600, Number(args.timeoutSec) || 3600)) * 1000, windowsHide: true, maxBuffer: 16 * 1024 * 1024 });
        const sizeBytes = existsSync(outPath) ? statSync(outPath).size : 0;
        return {
          ok: true,
          operation: op,
          profile: resolvedProfile,
          source: sourceTarget,
          engine: 'ibcmd',
          extensionName: extName,
          outputPath: outPath,
          sizeBytes,
          elapsedMs: Date.now() - startedAt,
          summary: `Выгрузка ${extName ? `расширения ${extName} (.cfe)` : 'конфигурации (.cf)'} из Базы Б (ibcmd) выполнена: ${outPath} (${sizeBytes} Б).`,
        };
      } catch (err) {
        return {
          ok: false,
          operation: op,
          profile: resolvedProfile,
          source: sourceTarget,
          extensionName: extName,
          error: `Ошибка выгрузки из Базы Б (ibcmd): ${redactSecretsInText(String(err?.stderr || err?.stdout || err?.message || err), 600)}`,
        };
      } finally {
        try { rmSync(tmpDataDir, { recursive: true, force: true }); } catch { /* ignore */ }
      }
    }

    if (!platformExe && !execRunner) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Не найден 1cv8.exe для выгрузки .cf/.cfe из серверной Базы Б.' };
    }
    const outLog = join(tmpdir(), `onec-dumpcf-${randomUUID().slice(0, 8)}.log`);
    const runner = execRunner || trackedExecFileAsync;
    const dAuth = [];
    const cleanAuth = String(crConn.devBaseAuthMode || 'auto').trim().toLowerCase();
    if (cleanAuth === 'os') dAuth.push('/WA+');
    else if (cleanAuth !== 'none') {
      if (String(crConn.devBaseUser || '').trim()) dAuth.push(`/N${String(crConn.devBaseUser).trim()}`);
      if (String(crConn.devBasePwd || '')) dAuth.push(`/P${String(crConn.devBasePwd)}`);
    }
    const dArgs = [
      'DESIGNER',
      `/S${distinctCheck.devBaseServer}\\${distinctCheck.devBaseRef}`,
      ...dAuth,
      '/DisableStartupDialogs',
      '/DisableStartupMessages',
      '/DumpCfg',
      outPath,
      ...(extName ? ['-Extension', extName] : []),
      '/Out',
      outLog,
    ];
    try {
      await runner(platformExe, dArgs, { timeout: Math.max(30, Math.min(3600, Number(args.timeoutSec) || 3600)) * 1000, windowsHide: true, maxBuffer: 16 * 1024 * 1024 });
      const sizeBytes = existsSync(outPath) ? statSync(outPath).size : 0;
      return {
        ok: true,
        operation: op,
        profile: resolvedProfile,
        source: sourceTarget,
        engine: 'designer',
        extensionName: extName,
        outputPath: outPath,
        sizeBytes,
        elapsedMs: Date.now() - startedAt,
        summary: `Выгрузка ${extName ? `расширения ${extName} (.cfe)` : 'конфигурации (.cf)'} из серверной Базы Б (1cv8) выполнена: ${outPath} (${sizeBytes} Б).`,
      };
    } catch (err) {
      return {
        ok: false,
        operation: op,
        profile: resolvedProfile,
        source: sourceTarget,
        extensionName: extName,
        error: `Ошибка выгрузки из серверной Базы Б (1cv8): ${redactSecretsInText(String(err?.stderr || err?.stdout || err?.message || err), 600)}`,
      };
    } finally {
      try { rmSync(outLog, { force: true }); } catch { /* ignore */ }
    }
  }

  // --- 6. PROBE_CR_AUTH (60s + independent Base A DB auth) ---
  if (op === 'probe_cr_auth') {
    const resolvedIbcmd = String(args.ibcmdPath || crConn.ibcmdPath || resolvePreferredIbcmd(detectedPlatforms) || '').trim();
    const runner = ibcmdRunner || execRunner || trackedExecFileAsync;
    const probeOne = async ({ label, isFile, filePath, dbServer, dbName, dbAuthMode, dbUser, dbPwd, authMode, user, password }) => {
      const t0 = Date.now();
      if (!resolvedIbcmd || (!ibcmdRunner && !execRunner && !existsSync(resolvedIbcmd))) {
        return { ok: false, target: label, ms: 0, error: 'ibcmd.exe не найден' };
      }
      if (!isFile && (!dbServer || !dbName)) {
        return { ok: false, target: label, ms: 0, error: 'Не указаны Сервер СУБД и Имя БД в СУБД' };
      }
      const effDbAuthMode = dbAuthMode || crConn.devBaseDbAuthMode || 'os';
      const effDbUser = dbUser !== undefined ? String(dbUser || '').trim() : String(crConn.devBaseDbUser || '').trim();
      const effDbPwd = dbPwd !== undefined ? String(dbPwd || '') : String(crConn.devBaseDbPwd || '');
      if (!isFile && effDbAuthMode === 'sql' && !effDbUser) {
        return { ok: false, target: label, ms: 0, error: 'Выбрана SQL-авторизация СУБД, но не указан логин СУБД' };
      }
      if (looksLikeProdCrTarget({ ibServer: dbServer, ibRef: dbName, ibFilePath: filePath })) {
        return { ok: false, target: label, ms: 0, error: 'Заблокировано политикой безопасности (похоже на прод)' };
      }
      const tmpData = join(tmpdir(), `onec-ibcmd-probe-${randomUUID().slice(0, 8)}`);
      mkdirSync(tmpData, { recursive: true });
      try {
        let cfgPath = '';
        if (!isFile) {
          const yamlText = buildIbcmdServerConfigYaml({
            dbms: crConn.devBaseDbms || 'MSSQLServer',
            dbServer,
            dbName,
            dbAuthMode: effDbAuthMode,
            dbUser: effDbUser,
            dbPwd: effDbPwd,
          });
          cfgPath = join(tmpData, 'probe.yml');
          await writePrivateTempConfigYaml(cfgPath, yamlText);
        }
        const auth = [];
        const cleanAuth = String(authMode || 'auto').trim().toLowerCase();
        if (cleanAuth !== 'os' && cleanAuth !== 'none') {
          if (String(user || '').trim()) auth.push(`--user=${String(user).trim()}`);
          if (String(password || '')) auth.push(`--password=${String(password)}`);
        }
        const probeArgs = [
          'config',
          'generation-id',
          cfgPath ? `--config=${cfgPath}` : `--db-path=${resolve(filePath)}`,
          `--data=${tmpData}`,
          ...auth,
        ];
        await runner(resolvedIbcmd, probeArgs, { timeout: 60_000, windowsHide: true, maxBuffer: 2 * 1024 * 1024 });
        return { ok: true, target: label, ms: Date.now() - t0 };
      } catch (err) {
        const msg = redactSecretsInText(String(err?.stderr || err?.stdout || err?.message || err), 350).trim();
        const isAuthErr = /(?:аутентиф|пользовател|authentication|user|парол)/i.test(msg);
        return {
          ok: false,
          target: label,
          ms: Date.now() - t0,
          error: msg,
          hint: isAuthErr && !String(user || '').trim()
            ? 'ibcmd не поддерживает /WA+: укажите 1С-логин и пароль для этой базы (или переключите её на Конфигуратор 1cv8).'
            : '',
        };
      } finally {
        try { rmSync(tmpData, { recursive: true, force: true }); } catch { /* ignore */ }
      }
    };

    onProgress?.({
      stage: 'probe_cr_auth',
      stageLabel: 'Проверка подключения ibcmd к Базе А и Базе Б',
    });
    const isFileA = Boolean(crConn.ibFilePath && !crConn.ibServer && !crConn.ibRef);
    const dbSrvA = String(crConn.ibDbServer || crConn.devBaseDbServer || '').trim();
    const dbNameA = String(crConn.ibDbName || crConn.ibRef || '').trim();
    const effBaseADbAuthMode = crConn.effBaseADbAuthMode
      || (crConn.ibDbAuthMode === 'os' ? 'os' : (crConn.ibDbAuthMode === 'sql' ? 'sql' : (crConn.devBaseDbAuthMode || 'os')));
    const effBaseADbUser = crConn.effBaseADbUser !== undefined
      ? String(crConn.effBaseADbUser || '').trim()
      : (crConn.ibDbAuthMode === 'os' ? '' : (crConn.ibDbAuthMode === 'sql' ? String(crConn.ibDbUser || '').trim() : String(crConn.devBaseDbUser || '').trim()));
    const effBaseADbPassword = crConn.effBaseADbPassword !== undefined
      ? String(crConn.effBaseADbPassword || '')
      : (crConn.ibDbAuthMode === 'os' ? '' : (crConn.ibDbAuthMode === 'sql' ? String(crConn.ibDbPwd || '') : String(crConn.devBaseDbPwd || '')));
    const probeAPromise = crConn.ibExportEngine === 'ibcmd'
      ? probeOne({
        label: isFileA ? crConn.ibFilePath : `${dbSrvA}/${dbNameA}`,
        isFile: isFileA,
        filePath: crConn.ibFilePath,
        dbServer: dbSrvA,
        dbName: dbNameA,
        dbAuthMode: effBaseADbAuthMode,
        dbUser: effBaseADbUser,
        dbPwd: effBaseADbPassword,
        authMode: crConn.ibAuthMode,
        user: crConn.ibUser,
        password: crConn.ibPwd,
      })
      : Promise.resolve({ ok: true, skipped: true, reason: 'Для Базы А выбран Конфигуратор 1cv8 (ibcmd не требуется)' });

    const isFileB = crConn.devBaseKind !== 'server';
    const engineB = isFileB ? 'ibcmd' : resolveServerApplyEngine(crConn);
    const probeBPromise = engineB === 'ibcmd'
      ? probeOne({
        label: isFileB ? crConn.devBasePath : `${crConn.devBaseDbServer}/${crConn.devBaseDbName}`,
        isFile: isFileB,
        filePath: crConn.devBasePath,
        dbServer: crConn.devBaseDbServer,
        dbName: crConn.devBaseDbName,
        authMode: crConn.devBaseAuthMode,
        user: crConn.devBaseUser,
        password: crConn.devBasePwd,
      })
      : Promise.resolve({ ok: true, skipped: true, reason: 'Для Базы Б выбран Конфигуратор 1cv8 (ibcmd не требуется)' });

    const [baseA, baseB] = await Promise.all([probeAPromise, probeBPromise]);

    const allOk = baseA.ok && baseB.ok;
    const fmt = (name, r) => r.skipped
      ? `${name}: ⏭ ${r.reason}`
      : (r.ok ? `${name}: ✅ ibcmd OK (${r.target}, ${r.ms} мс)` : `${name}: ❌ ${r.error}${r.hint ? ` — ${r.hint}` : ''}`);
    const summary = `${fmt('База А', baseA)} | ${fmt('База Б', baseB)}`;
    return {
      ok: allOk,
      operation: op,
      profile: resolvedProfile,
      baseA,
      baseB,
      summary,
      ...(allOk ? {} : { error: summary }),
    };
  }

  // --- 7. ACTIVATE_IBCMD_AUTH (Reg-Free comcntr.dll + 1cv8c/1cv8 fallback + Win32 OnecGuiWinProbe) ---
  if (op === 'activate_ibcmd_auth') {
    const target = ['base_a', 'base_b', 'both'].includes(String(args.target || 'both').toLowerCase())
      ? String(args.target || 'both').toLowerCase()
      : 'both';
    const userName = String(args.userName || 'ibcmd_dsh').trim() || 'ibcmd_dsh';
    const password = String(args.password || '') || `${randomBytes(14).toString('base64url')}!A1`;
    const epfPath = args.epfPath
      ? resolve(String(args.epfPath))
      : resolve(dirname(fileURLToPath(import.meta.url)), 'vendor', 'onec-ibcmd-auth-setup.epf');
    const binDirCheck = platformExe ? dirname(platformExe) : '';
    const hasComcntr = process.platform === 'win32' && binDirCheck && existsSync(join(binDirCheck, 'comcntr.dll'));
    if (!execRunner && !hasComcntr && !existsSync(epfPath)) {
      return { ok: false, operation: op, profile: resolvedProfile, error: `Не найдены ни comcntr.dll, ни обработка активации: ${epfPath}` };
    }
    if (!platformExe && !execRunner) {
      return { ok: false, operation: op, profile: resolvedProfile, error: 'Не найден 1cv8.exe для активации пользователя ibcmd.' };
    }

    const runGuiApp = (file, guiArgs = [], opts = {}) => {
      const timeoutMs = Math.max(0, Number(opts.timeout) || 0);
      const runSignal = opts.signal || signal || null;
      const runOnSpawnPid = typeof opts.onSpawnPid === 'function' ? opts.onSpawnPid : onSpawnPid;
      if (process.platform === 'win32') {
        return new Promise((resolvePromise, rejectPromise) => {
          if (runSignal?.aborted) {
            const e = new Error('Операция остановлена пользователем.');
            e.code = 'ABORT_ERR';
            rejectPromise(e);
            return;
          }
          const psEsc = (s) => `'${String(s || '').replace(/'/g, "''")}'`;
          const jsonArgs = JSON.stringify(guiArgs.map((a) => String(a ?? '')));
          const psScript = [
            '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
            `$exe = ${psEsc(file)}`,
            `$arr = ConvertFrom-Json -InputObject ${psEsc(jsonArgs)}`,
            '$argList = ($arr | ForEach-Object { if ($_ -match \'[\\s"]\') { \'"\' + ($_ -replace \'"\', \'\\"\') + \'"\' } else { $_ } }) -join \' \'',
            'if (-not ("OnecGuiWinProbe" -as [type])) {',
            '  try { Add-Type -TypeDefinition @"',
            'using System;',
            'using System.Collections.Generic;',
            'using System.Runtime.InteropServices;',
            'using System.Text;',
            'public static class OnecGuiWinProbe {',
            '  private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);',
            '  [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);',
            '  [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);',
            '  [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);',
            '  [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hWnd);',
            '  public static string[] GetVisibleWindowTitles(int pid) {',
            '    var res = new List<string>();',
            '    EnumWindows((hWnd, lParam) => {',
            '      if (!IsWindowVisible(hWnd)) return true;',
            '      uint wPid = 0; GetWindowThreadProcessId(hWnd, out wPid);',
            '      if ((int)wPid != pid) return true;',
            '      var sb = new StringBuilder(512);',
            '      if (GetWindowText(hWnd, sb, sb.Capacity) > 0) { var t = sb.ToString().Trim(); if (t.Length > 0) res.Add(t); }',
            '      return true;',
            '    }, IntPtr.Zero);',
            '    return res.ToArray();',
            '  }',
            '}',
            '"@ -ErrorAction SilentlyContinue } catch { }',
            '}',
            '$p = Start-Process -FilePath $exe -ArgumentList $argList -WindowStyle Normal -PassThru',
            '$null = $p.Handle',
            '$hasProbe = $null -ne ("OnecGuiWinProbe" -as [type])',
            '$loginRx = \'(Авторизация доступа к информационной базе|Идентификация пользователя|Доступ к информационной базе|Аутентификация)\'',
            '$sw = [System.Diagnostics.Stopwatch]::StartNew()',
            '$modalSince = $null',
            '$modalTitle = \'\'',
            'while (-not $p.HasExited) {',
            '  if ($p.WaitForExit(1000)) { break }',
            ...(timeoutMs > 0 ? [
              `  if ($sw.ElapsedMilliseconds -ge ${timeoutMs}) {`,
              `    $timeoutSec = [int][Math]::Round(${timeoutMs} / 1000)`,
              '    $visTitles = @()',
              '    if ($hasProbe) { try { $visTitles = @([OnecGuiWinProbe]::GetVisibleWindowTitles([int]$p.Id)) } catch { $visTitles = @() } }',
              '    $joinedTitles = ($visTitles | Where-Object { $_ } | Select-Object -Unique) -join \'; \'',
              '    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue',
              '    if ($joinedTitles -imatch \'Предупреждение безопасности\') {',
              '      [Console]::Out.WriteLine("Превышен таймаут $timeoutSec с при запуске $exe. Открыто окно «$joinedTitles» — подтвердите «Да» в окне «Предупреждение безопасности 1С».")',
              '    } elseif ($joinedTitles) {',
              '      [Console]::Out.WriteLine("Превышен таймаут $timeoutSec с при запуске $exe. Открытые окна 1С на момент таймаута: «$joinedTitles».")',
              '    } else {',
              '      [Console]::Out.WriteLine("Превышен таймаут $timeoutSec с при запуске $exe. Окно 1С так и не появилось за $timeoutSec с.")',
              '    }',
              '    exit 124',
              '  }',
            ] : []),
            '  if (-not $hasProbe) { continue }',
            '  $matched = \'\'',
            '  try {',
            '    foreach ($wt in [OnecGuiWinProbe]::GetVisibleWindowTitles([int]$p.Id)) {',
            '      if ($wt -imatch $loginRx) { $matched = $wt; break }',
            '    }',
            '  } catch { }',
            '  if ($matched) {',
            '    if ($null -eq $modalSince) { $modalSince = [DateTime]::UtcNow }',
            '    $modalTitle = $matched',
            '    if (([DateTime]::UtcNow - $modalSince).TotalSeconds -ge 8) {',
            '      Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue',
            '      [Console]::Out.WriteLine("Обнаружено зависание 1cv8.exe на модальном окне входа «$modalTitle» (>= 8 с). Процесс принудительно завершён.")',
            '      exit 125',
            '    }',
            '  } else {',
            '    $modalSince = $null',
            '    $modalTitle = \'\'',
            '  }',
            '}',
            '$p.WaitForExit()',
            'exit $p.ExitCode',
          ].join('\n');
          const b64 = Buffer.from(psScript, 'utf16le').toString('base64');
          const child = spawn('powershell', ['-NoProfile', '-EncodedCommand', b64], {
            cwd: opts.cwd || undefined,
            env: opts.env || process.env,
            windowsHide: true,
            stdio: ['ignore', 'pipe', 'pipe'],
          });
          if (child?.pid && typeof runOnSpawnPid === 'function') {
            try { runOnSpawnPid(child.pid); } catch { /* ignore */ }
          }
          const outChunks = [];
          const errChunks = [];
          child.stdout?.on('data', (c) => outChunks.push(c));
          child.stderr?.on('data', (c) => errChunks.push(c));
          let settled = false;
          const onAbort = () => {
            if (settled) return;
            settled = true;
            if (child?.pid) {
              killTrackedProcess(child.pid, /1cv8|powershell|pwsh/i);
            } else {
              try { child.kill('SIGKILL'); } catch { /* ignore */ }
            }
            const e = new Error('Операция остановлена пользователем.');
            e.code = 'ABORT_ERR';
            rejectPromise(e);
          };
          if (runSignal) runSignal.addEventListener('abort', onAbort, { once: true });
          const detachAbort = () => {
            if (runSignal) {
              try { runSignal.removeEventListener('abort', onAbort); } catch { /* ignore */ }
            }
          };
          child.once('error', (err) => {
            if (settled) return;
            settled = true;
            detachAbort();
            rejectPromise(err);
          });
          child.once('close', (code) => {
            if (settled) return;
            settled = true;
            detachAbort();
            const stdout = decodeWindowsCliBuffer(Buffer.concat(outChunks)).trim();
            const stderr = decodeWindowsCliBuffer(Buffer.concat(errChunks)).trim();
            if (code === 0) resolvePromise({ stdout, stderr });
            else if (code === 124) rejectPromise(new Error(stdout || `Превышен таймаут ${Math.round(timeoutMs / 1000)} с при запуске ${file}`));
            else if (code === 125) rejectPromise(new Error(stdout || stderr || 'Обнаружено зависание 1cv8.exe на окне авторизации (>= 8 с).'));
            else rejectPromise(new Error(stdout || stderr || `Процесс ${file} завершился с кодом ${code ?? '?'}`));
          });
        });
      }
      return new Promise((resolvePromise, rejectPromise) => {
        if (runSignal?.aborted) {
          const e = new Error('Операция остановлена пользователем.');
          e.code = 'ABORT_ERR';
          rejectPromise(e);
          return;
        }
        const child = spawn(file, guiArgs, {
          cwd: opts.cwd || undefined,
          env: opts.env || process.env,
          windowsHide: opts.windowsHide === true,
          stdio: 'ignore',
        });
        if (child?.pid && typeof runOnSpawnPid === 'function') {
          try { runOnSpawnPid(child.pid); } catch { /* ignore */ }
        }
        let settled = false;
        let timer = null;
        const cleanup = () => {
          if (timer) { clearTimeout(timer); timer = null; }
          if (runSignal) {
            try { runSignal.removeEventListener('abort', onAbort); } catch { /* ignore */ }
          }
        };
        const onAbort = () => {
          if (settled) return;
          settled = true;
          cleanup();
          try { child.kill('SIGKILL'); } catch { /* ignore */ }
          const e = new Error('Операция остановлена пользователем.');
          e.code = 'ABORT_ERR';
          rejectPromise(e);
        };
        if (runSignal) runSignal.addEventListener('abort', onAbort, { once: true });
        if (timeoutMs > 0) {
          timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            cleanup();
            try { child.kill('SIGKILL'); } catch { /* ignore */ }
            rejectPromise(new Error(`Превышен таймаут ${Math.round(timeoutMs / 1000)} с при запуске ${file}`));
          }, timeoutMs);
        }
        child.once('error', (err) => {
          if (settled) return;
          settled = true;
          cleanup();
          rejectPromise(err);
        });
        child.once('exit', (code) => {
          if (settled) return;
          settled = true;
          cleanup();
          if (code === 0) resolvePromise({ stdout: '', stderr: '' });
          else rejectPromise(new Error(`Процесс ${file} завершился с кодом ${code ?? '?'}`));
        });
      });
    };
    const runner = execRunner || runGuiApp;

    const readPeMachine = (filePath) => {
      let fd = null;
      try {
        fd = openSync(filePath, 'r');
        const dosHdr = Buffer.alloc(64);
        if (readSync(fd, dosHdr, 0, 64, 0) < 64) return 0;
        if (dosHdr.readUInt16LE(0) !== 0x5A4D) return 0;
        const eLfanew = dosHdr.readUInt32LE(0x3C);
        if (eLfanew < 64 || eLfanew > 0x100000) return 0;
        const peHdr = Buffer.alloc(6);
        if (readSync(fd, peHdr, 0, 6, eLfanew) < 6) return 0;
        if (peHdr.readUInt32LE(0) !== 0x00004550) return 0;
        return peHdr.readUInt16LE(4);
      } catch {
        return 0;
      } finally {
        if (fd !== null) {
          try { closeSync(fd); } catch { /* ignore */ }
        }
      }
    };

    const resolvePowerShellForPeMachine = (machine) => {
      const sysRoot = process.env.SystemRoot || 'C:\\Windows';
      if (machine === 0x8664) {
        const isWow64 = process.arch === 'ia32' || Boolean(process.env.PROCESSOR_ARCHITEW6432);
        if (isWow64) {
          const sysnativePs = join(sysRoot, 'Sysnative', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
          if (existsSync(sysnativePs)) return sysnativePs;
        }
        return 'powershell.exe';
      }
      if (machine === 0x014c) {
        const wow64Ps = join(sysRoot, 'SysWOW64', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
        return existsSync(wow64Ps) ? wow64Ps : '';
      }
      return '';
    };

    const runComcntrSetup = (binDir, comDllPath, cfgFile, opts = {}) => {
      const timeoutMs = Math.max(1000, Number(opts.timeout) || 180_000);
      const runSignal = opts.signal || signal || null;
      const runOnSpawnPid = typeof opts.onSpawnPid === 'function' ? opts.onSpawnPid : onSpawnPid;
      const machine = readPeMachine(comDllPath);
      const psExe = resolvePowerShellForPeMachine(machine);
      if (!psExe) {
        return Promise.reject(new Error(`Неподдерживаемая архитектура comcntr.dll (PE Machine=0x${machine.toString(16)})`));
      }
      return new Promise((resolvePromise, rejectPromise) => {
        if (runSignal?.aborted) {
          const e = new Error('Операция остановлена пользователем.');
          e.code = 'ABORT_ERR';
          rejectPromise(e);
          return;
        }
        const psEsc = (s) => `'${String(s || '').replace(/'/g, "''")}'`;
        const psScript = [
          '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
          '$ErrorActionPreference = \'Stop\'',
          `$cfg = Get-Content -LiteralPath ${psEsc(cfgFile)} -Raw -Encoding UTF8 | ConvertFrom-Json`,
          'if (-not ("OnecRegFreeCom" -as [type])) {',
          '  Add-Type -TypeDefinition @"',
          'using System;',
          'using System.Reflection;',
          'using System.Runtime.InteropServices;',
          'public static class OnecRegFreeCom {',
          '  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]',
          '  private static extern bool SetDllDirectory(string lpPathName);',
          '  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]',
          '  private static extern IntPtr LoadLibraryEx(string lpFileName, IntPtr hFile, uint dwFlags);',
          '  [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]',
          '  private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);',
          '  [UnmanagedFunctionPointer(CallingConvention.StdCall)]',
          '  private delegate int DllGetClassObjectDelegate(ref Guid rclsid, ref Guid riid, [MarshalAs(UnmanagedType.Interface)] out object ppv);',
          '  [ComImport, Guid("00000001-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]',
          '  private interface IClassFactory {',
          '    [PreserveSig] int CreateInstance([MarshalAs(UnmanagedType.IUnknown)] object pUnkOuter, ref Guid riid, [MarshalAs(UnmanagedType.IUnknown)] out object ppvObject);',
          '    [PreserveSig] int LockServer([MarshalAs(UnmanagedType.Bool)] bool fLock);',
          '  }',
          '  private static object GetProp(object obj, string name) { return obj.GetType().InvokeMember(name, BindingFlags.GetProperty, null, obj, null); }',
          '  private static void SetProp(object obj, string name, object val) { obj.GetType().InvokeMember(name, BindingFlags.SetProperty, null, obj, new object[] { val }); }',
          '  private static object Invoke(object obj, string name, params object[] args) { return obj.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, obj, args); }',
          '  private static void ReleaseCom(object obj) { if (obj != null && Marshal.IsComObject(obj)) { try { Marshal.FinalReleaseComObject(obj); } catch { } } }',
          '  public static bool SetupIbcmdUser(string binDir, string comDllPath, string connStr, string userName, string password) {',
          '    SetDllDirectory(binDir);',
          '    IntPtr hMod = LoadLibraryEx(comDllPath, IntPtr.Zero, 0x00000008);',
          '    if (hMod == IntPtr.Zero) throw new Exception("LoadLibraryEx failed for comcntr.dll (Win32=" + Marshal.GetLastWin32Error() + ")");',
          '    IntPtr proc = GetProcAddress(hMod, "DllGetClassObject");',
          '    if (proc == IntPtr.Zero) throw new Exception("GetProcAddress(DllGetClassObject) failed (Win32=" + Marshal.GetLastWin32Error() + ")");',
          '    var fn = (DllGetClassObjectDelegate)Marshal.GetDelegateForFunctionPointer(proc, typeof(DllGetClassObjectDelegate));',
          '    Guid clsid = new Guid("181E893D-73A4-4722-B61D-D604B3D67D47");',
          '    Guid iidFactory = new Guid("00000001-0000-0000-C000-000000000046");',
          '    Guid iidUnknown = new Guid("00000000-0000-0000-C000-000000000046");',
          '    object factoryObj = null, connectorObj = null, conn = null, usersMgr = null, user = null, userRoles = null, meta = null, metaRoles = null, curUser = null, curRoles = null;',
          '    try {',
          '      int hr = fn(ref clsid, ref iidFactory, out factoryObj);',
          '      if (hr < 0 || factoryObj == null) throw new COMException("DllGetClassObject failed", hr);',
          '      var factory = (IClassFactory)factoryObj;',
          '      hr = factory.CreateInstance(null, ref iidUnknown, out connectorObj);',
          '      if (hr < 0 || connectorObj == null) throw new COMException("IClassFactory.CreateInstance failed", hr);',
          '      conn = Invoke(connectorObj, "Connect", connStr);',
          '      if (conn == null) throw new Exception("COMConnector.Connect returned null");',
          '      usersMgr = GetProp(conn, "ПользователиИнформационнойБазы");',
          '      if (usersMgr == null) throw new Exception("Не удалось получить ПользователиИнформационнойБазы");',
          '      user = Invoke(usersMgr, "НайтиПоИмени", userName);',
          '      bool created = false;',
          '      if (user == null) { user = Invoke(usersMgr, "СоздатьПользователя"); SetProp(user, "Имя", userName); created = true; }',
          '      SetProp(user, "АутентификацияСтандартная", true);',
          '      SetProp(user, "Пароль", password);',
          '      SetProp(user, "ПоказыватьВСпискеВыбора", false);',
          '      SetProp(user, "ЗапрещеноИзменятьПароль", true);',
          '      userRoles = GetProp(user, "Роли");',
          '      bool roleAssigned = false;',
          '      try {',
          '        meta = GetProp(conn, "Метаданные");',
          '        if (meta != null) {',
          '          metaRoles = GetProp(meta, "Роли");',
          '          if (metaRoles != null) {',
          '            foreach (string rName in new string[] { "ПолныеПрава", "АдминистраторСистемы" }) {',
          '              object rObj = null;',
          '              try {',
          '                rObj = Invoke(metaRoles, "Найти", rName);',
          '                if (rObj != null) {',
          '                  if (!Convert.ToBoolean(Invoke(userRoles, "Содержит", rObj))) Invoke(userRoles, "Добавить", rObj);',
          '                  roleAssigned = true;',
          '                }',
          '              } finally { ReleaseCom(rObj); }',
          '            }',
          '          }',
          '        }',
          '      } catch { }',
          '      if (!roleAssigned) {',
          '        try {',
          '          curUser = Invoke(usersMgr, "ТекущийПользователь");',
          '          if (curUser != null) {',
          '            curRoles = GetProp(curUser, "Роли");',
          '            if (curRoles != null) {',
          '              int cnt = Convert.ToInt32(Invoke(curRoles, "Количество"));',
          '              for (int i = 0; i < cnt; i++) {',
          '                object rObj = null;',
          '                try {',
          '                  rObj = Invoke(curRoles, "Получить", i);',
          '                  if (rObj != null) {',
          '                    if (!Convert.ToBoolean(Invoke(userRoles, "Содержит", rObj))) Invoke(userRoles, "Добавить", rObj);',
          '                    roleAssigned = true;',
          '                  }',
          '                } finally { ReleaseCom(rObj); }',
          '              }',
          '            }',
          '          }',
          '        } catch { }',
          '      }',
          '      Invoke(user, "Записать");',
          '      return created;',
          '    } finally {',
          '      ReleaseCom(curRoles); ReleaseCom(curUser); ReleaseCom(metaRoles); ReleaseCom(meta);',
          '      ReleaseCom(userRoles); ReleaseCom(user); ReleaseCom(usersMgr); ReleaseCom(conn);',
          '      ReleaseCom(connectorObj); ReleaseCom(factoryObj);',
          '    }',
          '  }',
          '}',
          '"@',
          '}',
          `$created = [OnecRegFreeCom]::SetupIbcmdUser(${psEsc(binDir)}, ${psEsc(comDllPath)}, [string]$cfg.connStr, [string]$cfg.userName, [string]$cfg.password)`,
          '[GC]::Collect()',
          '[GC]::WaitForPendingFinalizers()',
          '$resJson = (@{ ok = $true; userName = [string]$cfg.userName; created = [bool]$created; method = \'comcntr\' } | ConvertTo-Json -Compress)',
          '[System.IO.File]::WriteAllText([string]$cfg.resultFile, $resJson, (New-Object System.Text.UTF8Encoding($false)))',
          'exit 0',
        ].join('\n');
        const b64 = Buffer.from(psScript, 'utf16le').toString('base64');
        const child = spawn(psExe, ['-NoProfile', '-EncodedCommand', b64], {
          cwd: binDir,
          env: process.env,
          windowsHide: true,
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        if (child?.pid && typeof runOnSpawnPid === 'function') {
          try { runOnSpawnPid(child.pid); } catch { /* ignore */ }
        }
        const outChunks = [];
        const errChunks = [];
        child.stdout?.on('data', (c) => outChunks.push(c));
        child.stderr?.on('data', (c) => errChunks.push(c));
        let settled = false;
        let timer = null;
        const detachAbort = () => {
          if (timer) { clearTimeout(timer); timer = null; }
          if (runSignal) {
            try { runSignal.removeEventListener('abort', onAbort); } catch { /* ignore */ }
          }
        };
        const onAbort = () => {
          if (settled) return;
          settled = true;
          if (timer) { clearTimeout(timer); timer = null; }
          if (child?.pid) {
            killTrackedProcess(child.pid, /powershell|pwsh/i);
          } else {
            try { child.kill('SIGKILL'); } catch { /* ignore */ }
          }
          const e = new Error('Операция остановлена пользователем.');
          e.code = 'ABORT_ERR';
          rejectPromise(e);
        };
        if (runSignal) runSignal.addEventListener('abort', onAbort, { once: true });
        timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          detachAbort();
          if (child?.pid) {
            killTrackedProcess(child.pid, /powershell|pwsh/i);
          } else {
            try { child.kill('SIGKILL'); } catch { /* ignore */ }
          }
          rejectPromise(new Error(`Превышен таймаут ${Math.round(timeoutMs / 1000)} с при настройке пользователя через comcntr.dll`));
        }, timeoutMs);
        child.once('error', (err) => {
          if (settled) return;
          settled = true;
          detachAbort();
          rejectPromise(err);
        });
        child.once('close', (code) => {
          if (settled) return;
          settled = true;
          detachAbort();
          const stdout = decodeWindowsCliBuffer(Buffer.concat(outChunks)).trim();
          const stderr = decodeWindowsCliBuffer(Buffer.concat(errChunks)).trim();
          if (code === 0) resolvePromise({ stdout, stderr });
          else rejectPromise(new Error(stderr || stdout || `comcntr.dll завершился с кодом ${code ?? '?'}`));
        });
      });
    };

    const runTarget = async (label, { isFile, filePath, server, ref, curAuthMode, curUser, curPwd }) => {
      if (!isFile && (!server || !ref)) {
        return { ok: false, skipped: true, reason: 'База не настроена' };
      }
      if (isFile && !filePath) {
        return { ok: false, skipped: true, reason: 'Путь к файловой базе не указан' };
      }
      if (looksLikeProdCrTarget({ ibServer: server, ibRef: ref, ibFilePath: filePath })) {
        return { ok: false, error: 'Заблокировано политикой безопасности (похоже на продовую базу).' };
      }
      const tmpDir = join(tmpdir(), `onec-ibcmd-act-${randomUUID().slice(0, 8)}`);
      mkdirSync(tmpDir, { recursive: true });
      const cfgFile = join(tmpDir, 'cfg.json');
      const resultFile = join(tmpDir, 'res.json');
      try {
        const effAuth = String(curAuthMode || 'os').toLowerCase();
        const esc1cVal = (v) => String(v || '').replace(/"/g, '""');
        const connParts = isFile
          ? [`File="${esc1cVal(resolve(filePath))}";`]
          : [`Srvr="${esc1cVal(server)}";`, `Ref="${esc1cVal(ref)}";`];
        if (effAuth === '1c' && curUser) {
          connParts.push(`Usr="${esc1cVal(curUser)}";`);
          if (curPwd) connParts.push(`Pwd="${esc1cVal(curPwd)}";`);
        }
        const connStr = connParts.join('');
        await writeLockedFile(cfgFile, JSON.stringify({ userName, password, resultFile, connStr }), 'utf8');
        await lockFileToCurrentUser(cfgFile);

        let comTried = false;
        let comSucceeded = false;
        const binDir = platformExe ? dirname(platformExe) : '';
        const comDllPath = (process.platform === 'win32' && !execRunner && binDir)
          ? join(binDir, 'comcntr.dll')
          : '';
        if (comDllPath && existsSync(comDllPath)) {
          comTried = true;
          try {
            await runComcntrSetup(binDir, comDllPath, cfgFile, {
              timeout: 180_000,
              ...(signal ? { signal } : {}),
              ...(typeof onSpawnPid === 'function' ? { onSpawnPid } : {}),
            });
            if (existsSync(resultFile)) {
              const parsedCom = JSON.parse(readFileSync(resultFile, 'utf8').replace(/^\uFEFF/, ''));
              if (parsedCom?.ok) {
                comSucceeded = true;
                return {
                  ok: true,
                  target: label,
                  userName: parsedCom.userName || userName,
                  created: Boolean(parsedCom.created),
                  method: parsedCom.method || 'comcntr',
                };
              }
            }
          } catch (comErr) {
            if (comErr?.code === 'ABORT_ERR' || signal?.aborted) throw comErr;
            // Fallback to 1cv8c.exe -> 1cv8.exe /Execute EPF
          }
        }

        if (!comTried || !comSucceeded) {
          if (!execRunner && !existsSync(epfPath)) {
            return { ok: false, target: label, error: `comcntr.dll не сработал, а fallback-обработка не найдена: ${epfPath}` };
          }
          const connArgs = isFile ? ['/F', resolve(filePath)] : ['/S', `${server}\\${ref}`];
          const authArgs = [];
          if (effAuth === '1c' && curUser) {
            authArgs.push(`/N${curUser}`);
            if (curPwd) authArgs.push(`/P${curPwd}`);
          } else if (!isFile || effAuth !== 'none') {
            authArgs.push('/WA+');
          }
          const thinCandidate = process.platform === 'win32' && platformExe
            ? join(dirname(platformExe), '1cv8c.exe')
            : '';
          const targetExe = (thinCandidate && existsSync(thinCandidate)) ? thinCandidate : platformExe;
          const isThinClient = Boolean(thinCandidate && targetExe === thinCandidate);
          const commonArgs = [
            ...connArgs,
            ...authArgs,
            '/DisableStartupDialogs',
            '/DisableStartupMessages',
            '/Execute',
            epfPath,
            '/C',
            cfgFile,
          ];
          const runArgs = isThinClient
            ? commonArgs
            : ['ENTERPRISE', '/RunModeManagedApplication', ...commonArgs];
          await runner(targetExe, runArgs, {
            timeout: 180_000,
            windowsHide: false,
            ...(signal ? { signal } : {}),
            ...(typeof onSpawnPid === 'function' ? { onSpawnPid } : {}),
          });
        }
        if (!existsSync(resultFile)) {
          return { ok: false, target: label, error: 'Обработка завершилась без файла результата (возможно, не удалось войти по /WA+, нет прав администратора, или не подтверждено «Да» в окне «Предупреждение безопасности 1С»).' };
        }
        const parsed = JSON.parse(readFileSync(resultFile, 'utf8').replace(/^\uFEFF/, ''));
        return parsed?.ok
          ? { ok: true, target: label, userName: parsed.userName || userName, created: Boolean(parsed.created) }
          : { ok: false, target: label, error: parsed?.error || 'Неизвестная ошибка обработки.' };
      } catch (err) {
        const msg = redactSecretsInText(String(err?.stderr || err?.stdout || err?.message || err), 400);
        return { ok: false, target: label, error: msg };
      } finally {
        try { rmSync(tmpDir, { recursive: true, force: true }); } catch { /* ignore */ }
      }
    };

    const isFileA = Boolean(crConn.ibFilePath && !crConn.ibServer && !crConn.ibRef);
    const isFileB = crConn.devBaseKind !== 'server';
    const wantA = target === 'both' || target === 'base_a';
    const wantB = target === 'both' || target === 'base_b';
    const labelA = isFileA ? crConn.ibFilePath : `${crConn.ibServer}\\${crConn.ibRef}`;
    const labelB = isFileB ? crConn.devBasePath : `${crConn.devBaseServer}\\${crConn.devBaseRef}`;
    let resA = { ok: true, skipped: true };
    if (wantA) {
      if (signal?.aborted) {
        return { ok: false, cancelled: true, operation: op, profile: resolvedProfile, error: 'Операция остановлена пользователем.' };
      }
      onProgress?.({ stage: 'activate_base_a', stageLabel: `Активация ibcmd: База А (${labelA})` });
      resA = await runTarget(labelA, {
        isFile: isFileA,
        filePath: crConn.ibFilePath,
        server: crConn.ibServer,
        ref: crConn.ibRef,
        curAuthMode: crConn.ibAuthMode,
        curUser: crConn.ibUser,
        curPwd: crConn.ibPwd,
      });
    }
    let resB = { ok: true, skipped: true };
    if (wantB) {
      if (signal?.aborted) {
        return { ok: false, cancelled: true, operation: op, profile: resolvedProfile, baseA: resA, error: 'Операция остановлена пользователем.' };
      }
      onProgress?.({ stage: 'activate_base_b', stageLabel: `Активация ibcmd: База Б (${labelB})` });
      resB = await runTarget(labelB, {
        isFile: isFileB,
        filePath: crConn.devBasePath,
        server: crConn.devBaseServer,
        ref: crConn.devBaseRef,
        curAuthMode: crConn.devBaseAuthMode,
        curUser: crConn.devBaseUser,
        curPwd: crConn.devBasePwd,
      });
    }

    const okA = !wantA || resA.ok;
    const okB = !wantB || resB.ok;
    const anyOk = (wantA && resA.ok) || (wantB && resB.ok);
    const parts = [];
    if (wantA) parts.push(`База А: ${resA.ok ? `✅ пользователь ${userName} настроен` : `❌ ${resA.error || resA.reason}`}`);
    if (wantB) parts.push(`База Б: ${resB.ok ? `✅ пользователь ${userName} настроен` : `❌ ${resB.error || resB.reason}`}`);
    return {
      ok: okA && okB,
      partialOk: anyOk,
      operation: op,
      profile: resolvedProfile,
      target,
      userName,
      baseA: resA,
      baseB: resB,
      ...(anyOk ? { _secretPassword: password } : {}),
      summary: parts.join(' | '),
    };
  }

  return { ok: false, error: `Необработанная операция: ${op}` };
}
