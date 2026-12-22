// Clean-room MIT compact Stub-CF (`delta.cf` + `merge-settings.xml`) and native `.cfe` builder
// for 1C configurations and extensions via `ibcmd` without requiring a full multi-GB reference DB.
import { execFile, execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  copyFileSync,
  createReadStream,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { promisify } from 'node:util';
import { inspectBuildOutput, snapshotBuildOutput } from './build-output-check.js';
import { extractGitHeadFiles, openGitHeadReader } from './git-head-reader.js';

const execFileAsync = promisify(execFile);

export const MD_TYPE_MAP = Object.freeze({
  Catalog: { dir: 'Catalogs', tag: 'Catalog' },
  Document: { dir: 'Documents', tag: 'Document' },
  Enum: { dir: 'Enums', tag: 'Enum' },
  DefinedType: { dir: 'DefinedTypes', tag: 'DefinedType' },
  CommonModule: { dir: 'CommonModules', tag: 'CommonModule' },
  CommonPicture: { dir: 'CommonPictures', tag: 'CommonPicture' },
  CommonForm: { dir: 'CommonForms', tag: 'CommonForm' },
  CommonTemplate: { dir: 'CommonTemplates', tag: 'CommonTemplate' },
  CommonCommand: { dir: 'CommonCommands', tag: 'CommonCommand' },
  CommonAttribute: { dir: 'CommonAttributes', tag: 'CommonAttribute' },
  CommandGroup: { dir: 'CommandGroups', tag: 'CommandGroup' },
  Constant: { dir: 'Constants', tag: 'Constant' },
  DataProcessor: { dir: 'DataProcessors', tag: 'DataProcessor' },
  Report: { dir: 'Reports', tag: 'Report' },
  InformationRegister: { dir: 'InformationRegisters', tag: 'InformationRegister' },
  AccumulationRegister: { dir: 'AccumulationRegisters', tag: 'AccumulationRegister' },
  AccountingRegister: { dir: 'AccountingRegisters', tag: 'AccountingRegister' },
  CalculationRegister: { dir: 'CalculationRegisters', tag: 'CalculationRegister' },
  ChartOfCharacteristicTypes: { dir: 'ChartsOfCharacteristicTypes', tag: 'ChartOfCharacteristicTypes' },
  ChartOfAccounts: { dir: 'ChartsOfAccounts', tag: 'ChartOfAccounts' },
  ChartOfCalculationTypes: { dir: 'ChartsOfCalculationTypes', tag: 'ChartOfCalculationTypes' },
  ExchangePlan: { dir: 'ExchangePlans', tag: 'ExchangePlan' },
  BusinessProcess: { dir: 'BusinessProcesses', tag: 'BusinessProcess' },
  Task: { dir: 'Tasks', tag: 'Task' },
  DocumentJournal: { dir: 'DocumentJournals', tag: 'DocumentJournal' },
  FilterCriterion: { dir: 'FilterCriteria', tag: 'FilterCriterion' },
  FunctionalOption: { dir: 'FunctionalOptions', tag: 'FunctionalOption' },
  FunctionalOptionsParameter: { dir: 'FunctionalOptionsParameters', tag: 'FunctionalOptionsParameter' },
  Role: { dir: 'Roles', tag: 'Role' },
  SessionParameter: { dir: 'SessionParameters', tag: 'SessionParameter' },
  StyleItem: { dir: 'StyleItems', tag: 'StyleItem' },
  Style: { dir: 'Styles', tag: 'Style' },
  Subsystem: { dir: 'Subsystems', tag: 'Subsystem' },
  Language: { dir: 'Languages', tag: 'Language' },
  XDTOPackage: { dir: 'XDTOPackages', tag: 'XDTOPackage' },
  WebService: { dir: 'WebServices', tag: 'WebService' },
  HTTPService: { dir: 'HTTPServices', tag: 'HTTPService' },
  EventSubscription: { dir: 'EventSubscriptions', tag: 'EventSubscription' },
  ScheduledJob: { dir: 'ScheduledJobs', tag: 'ScheduledJob' },
  SettingsStorage: { dir: 'SettingsStorages', tag: 'SettingsStorage' },
});

const DIR_TO_MD_TYPE = Object.freeze(
  Object.fromEntries(Object.entries(MD_TYPE_MAP).map(([type, info]) => [info.dir, type])),
);

const CFG_PREFIX_MAP = Object.freeze({
  CatalogRef: 'Catalog',
  CatalogObject: 'Catalog',
  CatalogManager: 'Catalog',
  CatalogSelection: 'Catalog',
  CatalogList: 'Catalog',
  DocumentRef: 'Document',
  DocumentObject: 'Document',
  DocumentManager: 'Document',
  DocumentSelection: 'Document',
  DocumentList: 'Document',
  EnumRef: 'Enum',
  EnumManager: 'Enum',
  EnumList: 'Enum',
  DefinedType: 'DefinedType',
  ChartOfCharacteristicTypesRef: 'ChartOfCharacteristicTypes',
  ChartOfCharacteristicTypesObject: 'ChartOfCharacteristicTypes',
  ChartOfAccountsRef: 'ChartOfAccounts',
  ChartOfCalculationTypesRef: 'ChartOfCalculationTypes',
  ExchangePlanRef: 'ExchangePlan',
  ExchangePlanObject: 'ExchangePlan',
  BusinessProcessRef: 'BusinessProcess',
  BusinessProcessObject: 'BusinessProcess',
  BusinessProcessRoutePointRef: 'BusinessProcess',
  TaskRef: 'Task',
  TaskObject: 'Task',
  DataProcessorObject: 'DataProcessor',
  ReportObject: 'Report',
  InformationRegisterRecordSet: 'InformationRegister',
  InformationRegisterRecord: 'InformationRegister',
  InformationRegisterRecordKey: 'InformationRegister',
  InformationRegisterRecordManager: 'InformationRegister',
  AccumulationRegisterRecordSet: 'AccumulationRegister',
});

const CONFIG_CHILD_ORDER = Object.freeze([
  'Language', 'Subsystem', 'StyleItem', 'Style', 'CommonPicture', 'SessionParameter',
  'Role', 'CommonTemplate', 'FilterCriterion', 'CommonModule', 'CommonAttribute',
  'ExchangePlan', 'XDTOPackage', 'WebService', 'HTTPService', 'EventSubscription',
  'ScheduledJob', 'SettingsStorage', 'FunctionalOption', 'FunctionalOptionsParameter',
  'DefinedType', 'CommonCommand', 'CommandGroup', 'Constant', 'CommonForm',
  'Catalog', 'Document', 'DocumentJournal', 'Enum', 'Report', 'DataProcessor',
  'InformationRegister', 'AccumulationRegister', 'ChartOfCharacteristicTypes',
  'ChartOfAccounts', 'AccountingRegister', 'ChartOfCalculationTypes',
  'CalculationRegister', 'BusinessProcess', 'Task',
]);

const NO_CHILD_OBJECTS = new Set([
  'DefinedType', 'CommonModule', 'Constant', 'SessionParameter', 'CommonAttribute',
  'FunctionalOption', 'FunctionalOptionsParameter', 'Role', 'CommonCommand',
  'CommonForm', 'CommonTemplate', 'EventSubscription', 'ScheduledJob',
  'XDTOPackage', 'FilterCriterion',
]);

const VERBATIM_STUB_TYPES = new Set(['Language', 'StyleItem', 'CommonPicture', 'CommandGroup', 'Enum']);

const TYPE_ALT = Object.keys(MD_TYPE_MAP).join('|');
const CFG_RE = /cfg:([A-Za-z]+)\.([\p{L}\p{N}_]+)/gu;
const CFG_ANY_RE = /cfg:([A-Za-z]+)\.([^<\s"'/]+)/g;
const MD_RE = new RegExp(`(?:>|"|:|style:|v8ui:|xr:)(${TYPE_ALT})\\.([\\p{L}\\p{N}_]+)`, 'gu');
const STYLE_SHORT_RE = /style:([\p{L}\p{N}_]+)/gu;
const CHILD_FIELD_RE = new RegExp(
  `(?:>|"|:|xr:)(${TYPE_ALT})\\.([\\p{L}\\p{N}_]+)\\.(Attribute|Dimension|Resource|TabularSection)\\.([\\p{L}\\p{N}_]+)(?:\\.Attribute\\.([\\p{L}\\p{N}_]+))?`,
  'gu',
);
const SAFE_MD_NAME_RE = /^[\p{L}\p{N}_]+$/u;

const SELF_REF_ATTRS = new Set(['Ref', 'Ссылка']);
const PARENT_REF_ATTRS = new Set(['Parent', 'Родитель']);
const OWNER_REF_ATTRS = new Set(['Owner', 'Владелец']);
const STANDARD_TERMINAL_ATTRS = new Set([
  'Code', 'Код',
  'Description', 'Наименование',
  'DeletionMark', 'ПометкаУдаления',
  'IsFolder', 'ЭтоГруппа',
  'Predefined', 'Предопределенный',
  'PredefinedDataName', 'ИмяПредопределенныхДанных',
  'Number', 'Номер',
  'Date', 'Дата',
  'Posted', 'Проведен',
  'LineNumber', 'НомерСтроки',
  'Active', 'Активность',
  'Period', 'Период',
  'RecordType', 'ВидДвижения',
  'Recorder', 'Регистратор',
  'ValueType', 'ТипЗначения',
  'Executed', 'Выполнена',
  'Completed', 'Завершена',
  'Started', 'Стартован',
  'HeadTask', 'ВедущаяЗадача',
  'BusinessProcess', 'БизнесПроцесс',
  'RoutePoint', 'ТочкаМаршрута',
  'ThisNode', 'ЭтотУзел',
  'SentNo', 'НомерОтправленного',
  'ReceivedNo', 'НомерПринятого',
  'Order', 'Порядок',
  'OffBalance', 'Забалансовый',
  'Type', 'Вид',
  'ActionPeriod', 'ПериодДействия',
  'ActionPeriodStart', 'НачалоПериодаДействия',
  'ActionPeriodEnd', 'КонецПериодаДействия',
  'RegistrationPeriod', 'ПериодРегистрации',
  'BasePeriodStart', 'БазовыйПериодНачало',
  'BasePeriodEnd', 'БазовыйПериодКонец',
  'CalculationType', 'ВидРасчета',
  'ReversingEntry', 'Сторно',
  'Account', 'Счет',
  'AccountDr', 'СчетДт',
  'AccountCr', 'СчетКт',
  'Sum', 'Сумма',
]);

const DEFAULT_MAX_DATAPATH_DEPTH = 4;

function safeStr(value) {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return '';
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  try {
    return typeof value.toString === 'function' ? String(value) : '';
  } catch {
    return '';
  }
}

function parseObjectRef(objRef) {
  const ref = safeStr(objRef).trim();
  const idx = ref.indexOf('.');
  if (idx <= 0) return null;
  const type = ref.slice(0, idx);
  const name = ref.slice(idx + 1);
  if (!Object.hasOwn(MD_TYPE_MAP, type)) return null;
  if (!name || !SAFE_MD_NAME_RE.test(name)) return null;
  return { type, name, ref: `${type}.${name}`, meta: MD_TYPE_MAP[type] };
}

function readUtf8StripBom(filePath) {
  return readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
}

function sha256File(filePath) {
  return new Promise((resolvePromise, rejectPromise) => {
    const hash = createHash('sha256');
    const stream = createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolvePromise(hash.digest('hex')));
    stream.on('error', rejectPromise);
  });
}

function copyDirSafe(srcDir, dstDir) {
  mkdirSync(dstDir, { recursive: true });
  for (const ent of readdirSync(srcDir, { withFileTypes: true })) {
    const srcPath = join(srcDir, ent.name);
    const dstPath = join(dstDir, ent.name);
    if (ent.isDirectory()) {
      copyDirSafe(srcPath, dstPath);
    } else if (ent.isFile()) {
      copyFileSync(srcPath, dstPath);
    }
  }
}

function collectXmlFiles(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, ent.name);
    if (ent.isDirectory()) collectXmlFiles(full, out);
    else if (ent.isFile() && ent.name.toLowerCase().endsWith('.xml')) out.push(full);
  }
  return out;
}

function safeRmDir(dirPath) {
  if (!dirPath || !existsSync(dirPath)) return;
  try {
    rmSync(dirPath, { recursive: true, force: true, maxRetries: 4, retryDelay: 200 });
  } catch {
    // non-fatal temp cleanup failure
  }
}

function parseExtensionConfigMetaFromXml(xml) {
  const src = safeStr(xml);
  if (!src) return null;
  const isExt = /<ConfigurationExtensionPurpose>/.test(src) || /<ObjectBelonging>Adopted<\/ObjectBelonging>/.test(src) || /<xr:State>Extended<\/xr:State>/.test(src);
  const nameMatch = src.match(/<Name>([^<]+)<\/Name>/);
  const prefixMatch = src.match(/<NamePrefix>([^<]*)<\/NamePrefix>/);
  return {
    isExtension: isExt,
    name: nameMatch ? nameMatch[1].trim() : '',
    namePrefix: prefixMatch ? prefixMatch[1].trim() : '',
  };
}

function parseExtensionConfigMeta(configXmlPath) {
  if (!configXmlPath || !existsSync(configXmlPath)) return null;
  try {
    return parseExtensionConfigMetaFromXml(readUtf8StripBom(configXmlPath));
  } catch {
    return null;
  }
}

function sameFsPath(a, b) {
  const na = resolve(safeStr(a)).replace(/[\\/]+$/, '');
  const nb = resolve(safeStr(b)).replace(/[\\/]+$/, '');
  return process.platform === 'win32' ? na.toLowerCase() === nb.toLowerCase() : na === nb;
}

function runGitSyncText(repoDir, args, timeoutMs = 10_000) {
  try {
    return execFileSync('git', ['-c', 'core.quotepath=false', '-C', repoDir, ...args], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: timeoutMs,
      maxBuffer: 32 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return null;
  }
}

/**
 * Resolves a verified base clone for a sparse git worktree:
 * accepts `fallbackRepoDir` ONLY if it shares `--git-common-dir`, has the exact same `HEAD` SHA,
 * and has a clean working tree. Otherwise returns `''` so base files come strictly from `git HEAD`.
 */
export function resolveFallbackRepoDir(repoDir, explicitFallback = '') {
  const absRepo = safeStr(repoDir).trim() ? resolve(safeStr(repoDir).trim()) : '';
  if (!absRepo || !existsSync(absRepo)) return '';

  const repoCommonRaw = runGitSyncText(absRepo, ['rev-parse', '--git-common-dir']);
  const repoHead = runGitSyncText(absRepo, ['rev-parse', 'HEAD'])?.trim() || '';
  const repoCommon = repoCommonRaw ? resolve(absRepo, repoCommonRaw.trim()) : '';

  const isVerifiedFallback = (candidateDir) => {
    if (!candidateDir || !existsSync(candidateDir) || sameFsPath(candidateDir, absRepo)) return false;
    if (!repoCommon || !repoHead) return false;
    const candCommonRaw = runGitSyncText(candidateDir, ['rev-parse', '--git-common-dir']);
    if (!candCommonRaw) return false;
    const candCommon = resolve(candidateDir, candCommonRaw.trim());
    if (!sameFsPath(candCommon, repoCommon)) return false;
    const candHead = runGitSyncText(candidateDir, ['rev-parse', 'HEAD'])?.trim() || '';
    if (!candHead || candHead !== repoHead) return false;
    const candStatus = runGitSyncText(candidateDir, ['status', '--porcelain=v1', '-z']);
    if (candStatus === null || candStatus.length > 0) return false;
    // Reject sparse-checkout fallback repos because tracked HEAD files may be absent on disk.
    const candSparse = runGitSyncText(candidateDir, ['config', '--bool', 'core.sparseCheckout'])?.trim();
    if (candSparse === 'true') return false;
    return true;
  };

  const explicit = safeStr(explicitFallback).trim();
  if (explicit) {
    const absExplicit = resolve(explicit);
    if (isVerifiedFallback(absExplicit)) return absExplicit;
  }

  if (repoCommon && basename(repoCommon).toLowerCase() === '.git') {
    const mainDir = dirname(repoCommon);
    if (isVerifiedFallback(mainDir)) return mainDir;
  }
  return '';
}

export function readGitHeadBuffer(repoDir, relGitPath) {
  if (!repoDir || !relGitPath) return null;
  const norm = safeStr(relGitPath).replace(/\\/g, '/').replace(/^\/+/, '');
  if (!norm) return null;
  try {
    return execFileSync('git', ['-c', 'core.quotepath=false', '-C', repoDir, 'show', `HEAD:${norm}`], {
      windowsHide: true,
      timeout: 15_000,
      maxBuffer: 64 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return null;
  }
}

export function readGitHeadFile(repoDir, relGitPath) {
  const buf = readGitHeadBuffer(repoDir, relGitPath);
  return buf ? buf.toString('utf8') : null;
}

export function listGitHeadTree(repoDir, relGitPrefix = '') {
  if (!repoDir) return null;
  const norm = safeStr(relGitPrefix).replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  const args = ['ls-tree', '-r', '--name-only', 'HEAD'];
  if (norm) args.push('--', norm);
  const out = runGitSyncText(repoDir, args, 15_000);
  if (out === null) return null;
  return out.split(/\r?\n/).filter(Boolean);
}

export function detectWorkingTreeDeletedFiles(repoDir) {
  if (!repoDir || !existsSync(repoDir)) return [];
  const raw = runGitSyncText(repoDir, ['status', '--porcelain=v1', '-z', '--untracked-files=no']);
  if (!raw) return [];
  const deleted = [];
  const tokens = raw.split('\0');
  for (let i = 0; i < tokens.length; i += 1) {
    const entry = tokens[i];
    if (!entry || entry.length < 4) continue;
    const code = entry.slice(0, 2);
    const filePath = entry.slice(3);
    if (code.includes('R') || code.includes('C')) {
      const origPath = tokens[i + 1] || '';
      i += 1;
      if (code.includes('R') && origPath) deleted.push(origPath.replace(/\\/g, '/'));
    } else if (code.includes('D') && filePath) {
      deleted.push(filePath.replace(/\\/g, '/'));
    }
  }
  return [...new Set(deleted)];
}

export async function materializeGitPrefixToDir(gitRepoDir, gitPrefix, dstDir) {
  const files = listGitHeadTree(gitRepoDir, gitPrefix);
  if (!Array.isArray(files)) {
    throw new Error(`Не удалось перечислить файлы git HEAD (${gitPrefix || '.'}) в ${gitRepoDir}`);
  }
  const normPrefix = safeStr(gitPrefix).replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  const items = [];
  for (const gitPath of files) {
    const rel = normPrefix
      ? (gitPath.toLowerCase().startsWith(`${normPrefix.toLowerCase()}/`) ? gitPath.slice(normPrefix.length + 1) : '')
      : gitPath;
    if (rel) items.push({ gitPath, dst: join(dstDir, rel) });
  }
  const written = await extractGitHeadFiles(gitRepoDir, items);
  if (written !== items.length) {
    throw new Error(`Не удалось извлечь все файлы git HEAD (${gitPrefix || '.'}): извлечено ${written} из ${items.length}`);
  }
  return written;
}

export function applyDeletionsUnderPrefix(dstDir, relPrefix, deletedFiles = []) {
  if (!dstDir || !Array.isArray(deletedFiles) || deletedFiles.length === 0) return;
  const normPrefix = safeStr(relPrefix).replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  const prefixWithSlash = normPrefix ? `${normPrefix.toLowerCase()}/` : '';
  for (const rawDel of deletedFiles) {
    if (typeof rawDel !== 'string') continue;
    const normDel = rawDel.replace(/\\/g, '/').replace(/^\/+/, '');
    if (!normDel) continue;
    let relInside = normDel;
    if (prefixWithSlash) {
      if (!normDel.toLowerCase().startsWith(prefixWithSlash)) continue;
      relInside = normDel.slice(prefixWithSlash.length);
    }
    if (!relInside || relInside.startsWith('..')) continue;
    const target = join(dstDir, relInside);
    if (existsSync(target)) {
      try { rmSync(target, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  }
}

function isRegularFile(filePath) {
  try {
    return statSync(filePath).isFile();
  } catch {
    return false;
  }
}

/**
 * Materializes a complete tree overlay for extensions/objects in sparse worktrees:
 * 1) base from verified clean same-HEAD fallback or async `git cat-file --batch` of `HEAD`;
 * 2) overlays working-tree edits from `repoDir`;
 * 3) removes files listed in `deletedFiles`;
 * 4) verifies tree completeness against `git HEAD`.
 */
export async function materializeTreeOverlay({
  repoDir,
  relPrefix = '',
  dstDir,
  fallbackRepoDir = '',
  deletedFiles = [],
} = {}) {
  const absRepo = resolve(safeStr(repoDir));
  const normPrefix = safeStr(relPrefix).replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  const localSrc = normPrefix ? join(absRepo, normPrefix) : absRepo;
  const verifiedFb = resolveFallbackRepoDir(absRepo, fallbackRepoDir);
  const fbSrc = verifiedFb ? (normPrefix ? join(verifiedFb, normPrefix) : verifiedFb) : '';

  mkdirSync(dstDir, { recursive: true });
  const isGitRepo = Boolean(runGitSyncText(absRepo, ['rev-parse', 'HEAD'])?.trim());
  const headFiles = isGitRepo ? listGitHeadTree(absRepo, normPrefix) : [];
  if (isGitRepo && headFiles === null) {
    return { ok: false, complete: false, baseCount: 0, headFilesCount: -1 };
  }
  let baseCount = 0;

  if (fbSrc && existsSync(fbSrc) && statSync(fbSrc).isDirectory()) {
    copyDirSafe(fbSrc, dstDir);
    baseCount = headFiles.length || 1;
    // Backfill any tracked HEAD files missing from a sparse/partial fallback directory.
    if (headFiles.length > 0) {
      const preDelKeys = new Set(
        (Array.isArray(deletedFiles) ? deletedFiles : [])
          .filter((f) => typeof f === 'string')
          .map((f) => {
            const n = f.replace(/\\/g, '/').replace(/^\/+/, '');
            return process.platform === 'win32' ? n.toLowerCase() : n;
          }),
      );
      const preSlash = normPrefix ? `${normPrefix.toLowerCase()}/` : '';
      const missingItems = [];
      for (const gp of headFiles) {
        const key = process.platform === 'win32' ? gp.toLowerCase() : gp;
        if (preDelKeys.has(key)) continue;
        const rel = preSlash
          ? (gp.toLowerCase().startsWith(preSlash) ? gp.slice(preSlash.length) : '')
          : gp;
        if (rel && !isRegularFile(join(dstDir, rel))) {
          missingItems.push({ gitPath: gp, dst: join(dstDir, rel) });
        }
      }
      if (missingItems.length > 0) {
        await extractGitHeadFiles(absRepo, missingItems);
      }
    }
  } else if (headFiles.length > 0) {
    baseCount = await materializeGitPrefixToDir(absRepo, normPrefix, dstDir);
  }

  if (existsSync(localSrc) && statSync(localSrc).isDirectory()) {
    copyDirSafe(localSrc, dstDir);
  }

  applyDeletionsUnderPrefix(dstDir, normPrefix, deletedFiles);

  const deletedKeys = new Set(
    (Array.isArray(deletedFiles) ? deletedFiles : [])
      .filter((f) => typeof f === 'string')
      .map((f) => {
        const n = f.replace(/\\/g, '/').replace(/^\/+/, '');
        return process.platform === 'win32' ? n.toLowerCase() : n;
      }),
  );
  const prefixWithSlash = normPrefix ? `${normPrefix.toLowerCase()}/` : '';
  let complete = isRegularFile(join(dstDir, 'Configuration.xml'));
  if (complete && headFiles.length > 0) {
    for (const gp of headFiles) {
      const key = process.platform === 'win32' ? gp.toLowerCase() : gp;
      if (deletedKeys.has(key)) continue;
      const rel = prefixWithSlash
        ? (gp.toLowerCase().startsWith(prefixWithSlash) ? gp.slice(prefixWithSlash.length) : '')
        : gp;
      if (rel && !isRegularFile(join(dstDir, rel))) {
        complete = false;
        break;
      }
    }
  }
  return { ok: complete, complete, baseCount, headFilesCount: headFiles.length };
}

function extractTargetObjectRefFromRelPath(relPathWithinConfigRoot) {
  const norm = safeStr(relPathWithinConfigRoot).replace(/\\/g, '/').replace(/^\/+/, '');
  const parts = norm.split('/').filter(Boolean);
  if (parts.length < 2) return null;
  if (!Object.hasOwn(DIR_TO_MD_TYPE, parts[0])) return null;
  const mdType = DIR_TO_MD_TYPE[parts[0]];
  const objName = parts[1].replace(/\.xml$/i, '');
  if (!objName || objName === 'Ext' || !SAFE_MD_NAME_RE.test(objName)) return null;
  return `${mdType}.${objName}`;
}

/**
 * Auto-detect changed scopes in a 1C XML repository:
 * - `extensions/<extDir>/...` -> extensions (`.cfe`)
 * - `src/...` (or root with `Configuration.xml`) -> main configuration (`Stub-CF`)
 */
export function detectChangedScopes(repoDir, changedFiles = [], options = {}) {
  const absRepo = resolve(safeStr(repoDir));
  const opts = options && typeof options === 'object' ? options : {};
  const fileList = Array.isArray(changedFiles) ? changedFiles : [];
  const extMap = new Map();
  const mainFiles = [];
  const mainObjects = new Set();

  let fallbackRepoCached;
  const getFallbackRepo = () => {
    if (fallbackRepoCached === undefined) {
      fallbackRepoCached = resolveFallbackRepoDir(absRepo, opts.fallbackRepoDir || opts.baseRepoDir || '');
    }
    return fallbackRepoCached;
  };

  const rootCfgPath = join(absRepo, 'Configuration.xml');
  const srcCfgPath = join(absRepo, 'src', 'Configuration.xml');
  let rootMeta = parseExtensionConfigMeta(rootCfgPath);
  let standaloneFallbackRoot = '';
  let standaloneGitRepoDir = '';

  let mainSrcRoot = '';
  let mainFallbackSrcRoot = '';
  let mainGitRepoDir = '';
  let mainGitSrcPrefix = '';

  const isGitRepo = Boolean(runGitSyncText(absRepo, ['rev-parse', 'HEAD'])?.trim());

  if (existsSync(srcCfgPath)) {
    mainSrcRoot = join(absRepo, 'src');
    if (isGitRepo) {
      mainGitRepoDir = absRepo;
      mainGitSrcPrefix = 'src';
    }
  } else if (existsSync(rootCfgPath) && !rootMeta?.isExtension) {
    mainSrcRoot = absRepo;
    if (isGitRepo) {
      mainGitRepoDir = absRepo;
      mainGitSrcPrefix = '';
    }
  } else if (!rootMeta?.isExtension) {
    const fb = getFallbackRepo();
    if (fb && existsSync(join(fb, 'src', 'Configuration.xml'))) {
      mainSrcRoot = join(absRepo, 'src');
      mainFallbackSrcRoot = join(fb, 'src');
      if (isGitRepo) {
        mainGitRepoDir = absRepo;
        mainGitSrcPrefix = 'src';
      }
    } else if (fb && existsSync(join(fb, 'Configuration.xml'))) {
      const fbRootMeta = parseExtensionConfigMeta(join(fb, 'Configuration.xml'));
      if (fbRootMeta?.isExtension) {
        rootMeta = fbRootMeta;
        standaloneFallbackRoot = fb;
        if (isGitRepo) standaloneGitRepoDir = absRepo;
      } else {
        mainSrcRoot = absRepo;
        mainFallbackSrcRoot = fb;
        if (isGitRepo) {
          mainGitRepoDir = absRepo;
          mainGitSrcPrefix = '';
        }
      }
    } else {
      const headSrcCfg = readGitHeadFile(absRepo, 'src/Configuration.xml');
      if (headSrcCfg !== null) {
        mainSrcRoot = join(absRepo, 'src');
        mainGitRepoDir = absRepo;
        mainGitSrcPrefix = 'src';
      } else {
        const headRootCfg = readGitHeadFile(absRepo, 'Configuration.xml');
        if (headRootCfg !== null) {
          const headMeta = parseExtensionConfigMetaFromXml(headRootCfg);
          if (headMeta?.isExtension) {
            rootMeta = headMeta;
            standaloneGitRepoDir = absRepo;
          } else {
            mainSrcRoot = absRepo;
            mainGitRepoDir = absRepo;
            mainGitSrcPrefix = '';
          }
        }
      }
    }
  }

  for (const rawFile of fileList) {
    const norm = safeStr(rawFile).replace(/\\/g, '/').replace(/^\/+/, '');
    if (!norm) continue;

    // 1. Check `extensions/<extDir>/...` layout
    const extMatch = norm.match(/^extensions\/([^/]+)\/(.+)$/i);
    if (extMatch) {
      const extDirName = extMatch[1];
      const relInside = extMatch[2];
      const known = extMap.get(extDirName);
      if (known) {
        known.files.push(norm);
        const knownRef = extractTargetObjectRefFromRelPath(relInside.replace(/^src\//i, ''));
        if (knownRef) known.objects.add(knownRef);
        continue;
      }
      const directExtDir = join(absRepo, 'extensions', extDirName);
      const nestedExtDir = join(directExtDir, 'src');
      let extRoot = directExtDir;
      let hasConfigXml = false;
      let meta = null;
      let fallbackRootDir = '';
      let gitRepoDir = '';
      let gitExtPrefix = '';

      if (existsSync(join(directExtDir, 'Configuration.xml'))) {
        extRoot = directExtDir;
        hasConfigXml = true;
        meta = parseExtensionConfigMeta(join(directExtDir, 'Configuration.xml'));
        if (isGitRepo) {
          gitRepoDir = absRepo;
          gitExtPrefix = `extensions/${extDirName}`;
          const fb = getFallbackRepo();
          if (fb && existsSync(join(fb, 'extensions', extDirName, 'Configuration.xml'))) {
            fallbackRootDir = join(fb, 'extensions', extDirName);
          }
        }
      } else if (existsSync(join(nestedExtDir, 'Configuration.xml'))) {
        extRoot = nestedExtDir;
        hasConfigXml = true;
        meta = parseExtensionConfigMeta(join(nestedExtDir, 'Configuration.xml'));
        if (isGitRepo) {
          gitRepoDir = absRepo;
          gitExtPrefix = `extensions/${extDirName}/src`;
          const fb = getFallbackRepo();
          if (fb && existsSync(join(fb, 'extensions', extDirName, 'src', 'Configuration.xml'))) {
            fallbackRootDir = join(fb, 'extensions', extDirName, 'src');
          }
        }
      } else {
        const fb = getFallbackRepo();
        const fbDirect = fb ? join(fb, 'extensions', extDirName) : '';
        const fbNested = fb ? join(fbDirect, 'src') : '';
        if (fbDirect && existsSync(join(fbDirect, 'Configuration.xml'))) {
          extRoot = directExtDir;
          fallbackRootDir = fbDirect;
          if (isGitRepo) {
            gitRepoDir = absRepo;
            gitExtPrefix = `extensions/${extDirName}`;
          }
          hasConfigXml = true;
          meta = parseExtensionConfigMeta(join(fbDirect, 'Configuration.xml'));
        } else if (fbNested && existsSync(join(fbNested, 'Configuration.xml'))) {
          extRoot = nestedExtDir;
          fallbackRootDir = fbNested;
          if (isGitRepo) {
            gitRepoDir = absRepo;
            gitExtPrefix = `extensions/${extDirName}/src`;
          }
          hasConfigXml = true;
          meta = parseExtensionConfigMeta(join(fbNested, 'Configuration.xml'));
        } else {
          const headDirectXml = readGitHeadFile(absRepo, `extensions/${extDirName}/Configuration.xml`);
          if (headDirectXml !== null) {
            extRoot = directExtDir;
            gitRepoDir = absRepo;
            gitExtPrefix = `extensions/${extDirName}`;
            hasConfigXml = true;
            meta = parseExtensionConfigMetaFromXml(headDirectXml);
          } else {
            const headNestedXml = readGitHeadFile(absRepo, `extensions/${extDirName}/src/Configuration.xml`);
            if (headNestedXml !== null) {
              extRoot = nestedExtDir;
              gitRepoDir = absRepo;
              gitExtPrefix = `extensions/${extDirName}/src`;
              hasConfigXml = true;
              meta = parseExtensionConfigMetaFromXml(headNestedXml);
            }
          }
        }
      }

      if (!extMap.has(extDirName)) {
        extMap.set(extDirName, {
          dirName: extDirName,
          rootDir: extRoot,
          ...(fallbackRootDir ? { fallbackRootDir } : {}),
          ...(gitRepoDir ? { gitRepoDir, gitExtPrefix } : {}),
          name: meta?.name || extDirName.replace(/[^A-Za-zА-Яа-яЁё0-9_]/g, '_'),
          namePrefix: meta?.namePrefix || `${extDirName.replace(/[^A-Za-zА-Яа-яЁё0-9_]/g, '_')}_`,
          hasConfigurationXml: hasConfigXml,
          files: [],
          objects: new Set(),
        });
      }
      const entry = extMap.get(extDirName);
      entry.files.push(norm);
      const relForObj = relInside.replace(/^src\//i, '');
      const objRef = extractTargetObjectRefFromRelPath(relForObj);
      if (objRef) entry.objects.add(objRef);
      continue;
    }

    // 2. Standalone extension repo
    if (rootMeta?.isExtension) {
      const extDirName = rootMeta.name || 'Extension';
      if (!extMap.has(extDirName)) {
        extMap.set(extDirName, {
          dirName: extDirName,
          rootDir: absRepo,
          ...(standaloneFallbackRoot ? { fallbackRootDir: standaloneFallbackRoot } : {}),
          ...(standaloneGitRepoDir ? { gitRepoDir: standaloneGitRepoDir, gitExtPrefix: '' } : {}),
          name: rootMeta.name || extDirName,
          namePrefix: rootMeta.namePrefix || `${extDirName}_`,
          hasConfigurationXml: true,
          files: [],
          objects: new Set(),
        });
      }
      const entry = extMap.get(extDirName);
      entry.files.push(norm);
      const objRef = extractTargetObjectRefFromRelPath(norm);
      if (objRef) entry.objects.add(objRef);
      continue;
    }

    // 3. Main configuration (`src/...` or root)
    if (mainSrcRoot) {
      const prefix = mainSrcRoot === absRepo ? '' : 'src/';
      if (!prefix || norm.toLowerCase().startsWith(prefix)) {
        const relInside = prefix ? norm.slice(prefix.length) : norm;
        mainFiles.push(norm);
        const objRef = extractTargetObjectRefFromRelPath(relInside);
        if (objRef) mainObjects.add(objRef);
      }
    }
  }

  return {
    mainConfig: mainFiles.length > 0 && mainSrcRoot
      ? {
          srcRoot: mainSrcRoot,
          ...(mainFallbackSrcRoot ? { fallbackSrcRoot: mainFallbackSrcRoot } : {}),
          ...(mainGitRepoDir ? { gitRepoDir: mainGitRepoDir, gitSrcPrefix: mainGitSrcPrefix } : {}),
          files: mainFiles,
          objects: [...mainObjects].sort(),
        }
      : null,
    extensions: [...extMap.values()].map((e) => ({
      ...e,
      objects: [...e.objects].sort(),
    })),
  };
}

function createEmptyChildReqsEntry() {
  return {
    Attribute: new Set(),
    Dimension: new Set(),
    Resource: new Set(),
    TabularSection: new Map(),
  };
}

function mergeChildReqs(targetMap, sourceMap) {
  if (!sourceMap) return;
  for (const [key, entry] of sourceMap.entries()) {
    if (!targetMap.has(key)) targetMap.set(key, createEmptyChildReqsEntry());
    const dst = targetMap.get(key);
    for (const k of ['Attribute', 'Dimension', 'Resource']) {
      for (const v of entry[k]) dst[k].add(v);
    }
    for (const [tsName, attrs] of entry.TabularSection.entries()) {
      if (!dst.TabularSection.has(tsName)) dst.TabularSection.set(tsName, new Set());
      for (const a of attrs) dst.TabularSection.get(tsName).add(a);
    }
  }
}

function addChildReq(childReqsMap, objRef, kind, fieldName, tsAttrName = '') {
  if (!objRef || !fieldName) return;
  if (!childReqsMap.has(objRef)) childReqsMap.set(objRef, createEmptyChildReqsEntry());
  const entry = childReqsMap.get(objRef);
  if (kind === 'TabularSection') {
    if (!entry.TabularSection.has(fieldName)) entry.TabularSection.set(fieldName, new Set());
    if (tsAttrName) entry.TabularSection.get(fieldName).add(tsAttrName);
  } else if (entry[kind]) {
    entry[kind].add(fieldName);
  }
}

export function extractRefsFromXml(xmlText) {
  const text = safeStr(xmlText);
  const refs = new Set();
  const childReqs = new Map();
  if (!text) return { refs, childReqs };

  let m;
  CFG_RE.lastIndex = 0;
  while ((m = CFG_RE.exec(text)) !== null) {
    const mapped = Object.hasOwn(CFG_PREFIX_MAP, m[1]) ? CFG_PREFIX_MAP[m[1]] : '';
    if (mapped) refs.add(`${mapped}.${m[2]}`);
  }

  MD_RE.lastIndex = 0;
  while ((m = MD_RE.exec(text)) !== null) {
    refs.add(`${m[1]}.${m[2]}`);
  }

  STYLE_SHORT_RE.lastIndex = 0;
  while ((m = STYLE_SHORT_RE.exec(text)) !== null) {
    refs.add(`StyleItem.${m[1]}`);
  }

  CHILD_FIELD_RE.lastIndex = 0;
  while ((m = CHILD_FIELD_RE.exec(text)) !== null) {
    const [, type, name, childKind, childName, subAttr] = m;
    const key = `${type}.${name}`;
    refs.add(key);
    addChildReq(childReqs, key, childKind, childName, subAttr || '');
  }

  return { refs, childReqs };
}

function extractTypeBlock(blockXml) {
  const src = safeStr(blockXml);
  if (!src) return '';
  const propsMatch = src.match(/<Properties>([\s\S]*?)<\/Properties>/);
  const scope = propsMatch ? propsMatch[1] : src;
  const typeMatch = scope.match(/<Type>([\s\S]*?)<\/Type>/);
  return typeMatch ? typeMatch[0] : '';
}

function extractCfgRefsFromTypeXml(typeXml) {
  const src = safeStr(typeXml);
  const out = [];
  const seen = new Set();
  if (!src) return out;
  CFG_RE.lastIndex = 0;
  let m;
  while ((m = CFG_RE.exec(src)) !== null) {
    const mapped = Object.hasOwn(CFG_PREFIX_MAP, m[1]) ? CFG_PREFIX_MAP[m[1]] : '';
    if (mapped) {
      const ref = `${mapped}.${m[2]}`;
      if (!seen.has(ref)) {
        seen.add(ref);
        out.push(ref);
      }
    }
  }
  return out;
}

const gitCacheMisses = new Map();

function resolveObjectXmlPath(absSrc, objRef, fallbackSrcRoot = '') {
  const parsed = parseObjectRef(objRef);
  if (!parsed) return '';
  if (absSrc) {
    const p1 = join(absSrc, parsed.meta.dir, `${parsed.name}.xml`);
    if (existsSync(p1)) return p1;
  }
  if (fallbackSrcRoot) {
    const p2 = join(fallbackSrcRoot, parsed.meta.dir, `${parsed.name}.xml`);
    if (existsSync(p2)) return p2;
    gitCacheMisses.get(fallbackSrcRoot)?.add(`${parsed.meta.dir}/${parsed.name}.xml`);
  }
  return '';
}

function objectXmlExists(absSrc, objRef, fallbackSrcRoot = '') {
  return Boolean(resolveObjectXmlPath(absSrc, objRef, fallbackSrcRoot));
}

function sanitizeTypeXmlForStub(typeXml, absSrc = '', fallbackSrcRoot = '') {
  const fallback = '<Type><v8:Type>xs:string</v8:Type></Type>';
  const raw = safeStr(typeXml).trim();
  if (!raw || !/<v8:(?:Type|TypeSet)\b[^>]*>/.test(raw)) return fallback;
  if (absSrc || fallbackSrcRoot) {
    CFG_ANY_RE.lastIndex = 0;
    let m;
    let allResolved = true;
    while ((m = CFG_ANY_RE.exec(raw)) !== null) {
      const prefix = m[1];
      const rawName = m[2];
      if (!Object.hasOwn(CFG_PREFIX_MAP, prefix)) continue;
      const mapped = CFG_PREFIX_MAP[prefix];
      if (!SAFE_MD_NAME_RE.test(rawName)) {
        allResolved = false;
        continue;
      }
      if (!objectXmlExists(absSrc, `${mapped}.${rawName}`, fallbackSrcRoot)) {
        allResolved = false;
      }
    }
    if (!allResolved) return fallback;
  }
  return raw;
}

function parseFormAttributes(xmlText) {
  const text = safeStr(xmlText);
  const attrs = new Map();
  const additionalColumns = new Map();
  if (!text) return { attrs, additionalColumns };

  const attrsBlockMatch = text.match(/<Attributes>([\s\S]*?)<\/Attributes>/);
  if (attrsBlockMatch) {
    const attrsXml = attrsBlockMatch[1];
    const openRe = /<Attribute\s+[^>]*name="([^"]+)"[^>]*>/g;
    const closeTag = '</Attribute>';
    let m;
    while ((m = openRe.exec(attrsXml)) !== null) {
      const attrName = m[1].trim();
      const afterOpen = openRe.lastIndex;
      const endIdx = attrsXml.indexOf(closeTag, afterOpen);
      if (endIdx < 0) break;
      const body = attrsXml.slice(afterOpen, endIdx);
      const isMain = /<MainAttribute>\s*true\s*<\/MainAttribute>/i.test(body);
      const columnsBlockMatch = body.match(/<Columns>([\s\S]*?)<\/Columns>/);
      const bodyWithoutCols = columnsBlockMatch ? body.replace(columnsBlockMatch[0], '') : body;
      const typeMatch = bodyWithoutCols.match(/<Type>([\s\S]*?)<\/Type>/);
      const refs = extractCfgRefsFromTypeXml(typeMatch ? typeMatch[0] : '');

      const mainTableMatch = bodyWithoutCols.match(/<MainTable>([^<]+)<\/MainTable>/);
      if (mainTableMatch) {
        const mt = mainTableMatch[1].trim();
        const mtParts = mt.split('.');
        if (mtParts.length >= 2) {
          const parsedMt = parseObjectRef(`${mtParts[0]}.${mtParts[1]}`);
          if (parsedMt && !refs.includes(parsedMt.ref)) refs.push(parsedMt.ref);
        }
      }

      const columns = new Map();
      if (columnsBlockMatch) {
        const colRe = /<Column\s+[^>]*name="([^"]+)"[^>]*>([\s\S]*?)<\/Column>/g;
        let cm;
        while ((cm = colRe.exec(columnsBlockMatch[1])) !== null) {
          const colName = cm[1].trim();
          const colTypeMatch = cm[2].match(/<Type>([\s\S]*?)<\/Type>/);
          columns.set(colName, extractCfgRefsFromTypeXml(colTypeMatch ? colTypeMatch[0] : ''));
        }
      }

      attrs.set(attrName, { name: attrName, isMain, refs, columns });
      openRe.lastIndex = endIdx + closeTag.length;
    }

    const addColsRe = /<AdditionalColumns\s+[^>]*table="([^"]+)"[^>]*>([\s\S]*?)<\/AdditionalColumns>/g;
    let am;
    while ((am = addColsRe.exec(attrsXml)) !== null) {
      const tablePath = am[1].trim();
      const cols = additionalColumns.get(tablePath) || new Map();
      const colRe = /<Column\s+[^>]*name="([^"]+)"[^>]*>([\s\S]*?)<\/Column>/g;
      let cm;
      while ((cm = colRe.exec(am[2])) !== null) {
        const colName = cm[1].trim();
        const colTypeMatch = cm[2].match(/<Type>([\s\S]*?)<\/Type>/);
        cols.set(colName, extractCfgRefsFromTypeXml(colTypeMatch ? colTypeMatch[0] : ''));
      }
      additionalColumns.set(tablePath, cols);
    }
  }

  return { attrs, additionalColumns };
}

export function parseFormDataPaths(xmlText) {
  const text = safeStr(xmlText);
  if (!text || !text.includes('<DataPath>')) return [];
  const seen = new Set();
  const out = [];
  const re = /<DataPath>([^<]+)<\/DataPath>/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const raw = m[1].trim();
    if (!raw || seen.has(raw) || /[/~:\s]/.test(raw)) continue;
    const segments = raw.split('.').map((s) => s.trim()).filter(Boolean);
    if (segments.length < 2) continue;
    if (/^\d/.test(segments[0])) continue;
    seen.add(raw);
    out.push({ raw, segments });
  }
  return out;
}

function inspectMetadataObject(absSrc, objRef, cache, fallbackSrcRoot = '') {
  const parsedRef = parseObjectRef(objRef);
  if ((!absSrc && !fallbackSrcRoot) || !parsedRef) {
    const rawKey = safeStr(objRef);
    if (cache && rawKey) cache.set(rawKey, null);
    return null;
  }
  const { ref, type, name } = parsedRef;
  if (cache && cache.has(ref)) return cache.get(ref);
  const xmlPath = resolveObjectXmlPath(absSrc, ref, fallbackSrcRoot);
  if (!xmlPath) {
    if (cache) cache.set(ref, null);
    return null;
  }

  let xml;
  try {
    xml = readUtf8StripBom(xmlPath);
  } catch {
    if (cache) cache.set(ref, null);
    return null;
  }

  const topXml = stripTabularSections(xml);
  const attributes = new Map();
  for (const kind of ['Dimension', 'Resource', 'Attribute']) {
    const indexed = indexDirectChildBlocks(topXml, kind);
    for (const [fname, entry] of indexed.entries()) {
      const typeXml = extractTypeBlock(entry.body);
      attributes.set(fname, {
        kind,
        uuid: entry.uuid,
        typeXml,
        refs: extractCfgRefsFromTypeXml(typeXml),
      });
    }
  }

  const tabularSections = new Map();
  const tsIndexed = indexDirectChildBlocks(xml, 'TabularSection');
  for (const [tsName, tsEntry] of tsIndexed.entries()) {
    const tsAttrs = new Map();
    const attrIdx = indexDirectChildBlocks(tsEntry.body, 'Attribute');
    for (const [aname, aentry] of attrIdx.entries()) {
      const typeXml = extractTypeBlock(aentry.body);
      tsAttrs.set(aname, {
        uuid: aentry.uuid,
        typeXml,
        refs: extractCfgRefsFromTypeXml(typeXml),
      });
    }
    tabularSections.set(tsName, {
      uuid: tsEntry.uuid,
      internalInfo: tsEntry.internalInfo,
      attributes: tsAttrs,
    });
  }

  const owners = [];
  const ownersMatch = topXml.match(/<Owners>([\s\S]*?)<\/Owners>/);
  if (ownersMatch) {
    MD_RE.lastIndex = 0;
    let om;
    while ((om = MD_RE.exec(ownersMatch[1])) !== null) {
      const ownerRef = `${om[1]}.${om[2]}`;
      if (!owners.includes(ownerRef)) owners.push(ownerRef);
    }
  }

  let definedTypeXml = '';
  let definedTypeRefs = [];
  if (type === 'DefinedType') {
    definedTypeXml = extractTypeBlock(topXml);
    definedTypeRefs = extractCfgRefsFromTypeXml(definedTypeXml);
  }

  const parsed = {
    ref,
    type,
    name,
    attributes,
    tabularSections,
    owners,
    definedTypeXml,
    definedTypeRefs,
  };
  if (cache) cache.set(ref, parsed);
  return parsed;
}

function expandCandidateObjectRefs(absSrc, rawRefs, metaCache, typedDefinedTypes, refsOut, visitedDt = new Set(), fallbackSrcRoot = '') {
  const expanded = [];
  const seen = new Set();
  for (const r of rawRefs || []) {
    if (!r) continue;
    if (r.startsWith('DefinedType.')) {
      if (objectXmlExists(absSrc, r, fallbackSrcRoot)) {
        refsOut.add(r);
        typedDefinedTypes.add(r);
      }
      if (visitedDt.has(r)) continue;
      visitedDt.add(r);
      const dtMeta = inspectMetadataObject(absSrc, r, metaCache, fallbackSrcRoot);
      if (dtMeta && dtMeta.definedTypeRefs.length > 0) {
        const nested = expandCandidateObjectRefs(absSrc, dtMeta.definedTypeRefs, metaCache, typedDefinedTypes, refsOut, visitedDt, fallbackSrcRoot);
        for (const nr of nested) {
          if (!seen.has(nr)) {
            seen.add(nr);
            expanded.push(nr);
          }
        }
      }
      continue;
    }
    if (!seen.has(r)) {
      seen.add(r);
      expanded.push(r);
    }
  }
  return expanded;
}

/**
 * Resolve composite `<DataPath>` entries from `Form.xml` against real metadata XML in `srcRoot`
 * to collect all transitive dependent objects and child fields needed for valid stub generation.
 */
export function resolveFormDataPaths(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const srcRootStr = safeStr(opts.srcRoot).trim();
  const formXml = safeStr(opts.formXmlText);
  const ownerObjectRef = safeStr(opts.ownerObjectRef).trim();
  const rawMaxDepth = typeof opts.maxDepth === 'number'
    ? opts.maxDepth
    : (typeof opts.maxDepth === 'string' && opts.maxDepth.trim() !== '' ? Number(opts.maxDepth) : NaN);
  const maxDepth = Number.isFinite(rawMaxDepth) && rawMaxDepth >= 1
    ? Math.min(Math.floor(rawMaxDepth), 16)
    : DEFAULT_MAX_DATAPATH_DEPTH;

  const refs = new Set();
  const childReqs = new Map();
  const typedDefinedTypes = new Set();
  const ownersRequired = new Set();
  const hierarchicalRequired = new Set();
  const diagnostics = [];

  if (!srcRootStr || !formXml) {
    return { refs, childReqs, typedDefinedTypes, ownersRequired, hierarchicalRequired, diagnostics };
  }

  const absSrc = resolve(srcRootStr);
  const absFallbackSrc = safeStr(opts.fallbackSrcRoot).trim() ? resolve(safeStr(opts.fallbackSrcRoot).trim()) : '';
  const metaCache = opts.metaCache instanceof Map ? opts.metaCache : new Map();
  const { attrs: formAttrs, additionalColumns } = parseFormAttributes(formXml);
  const dataPaths = parseFormDataPaths(formXml);
  const parsedOwner = parseObjectRef(ownerObjectRef);
  const safeOwnerRef = parsedOwner ? parsedOwner.ref : '';

  for (const { raw, segments } of dataPaths) {
    let states = [];
    const rootSeg = segments[0];
    const formAttr = formAttrs.get(rootSeg);
    if (formAttr) {
      const rootObjects = expandCandidateObjectRefs(absSrc, formAttr.refs, metaCache, typedDefinedTypes, refs, new Set(), absFallbackSrc);
      for (const objRef of rootObjects) {
        if (objectXmlExists(absSrc, objRef, absFallbackSrc)) refs.add(objRef);
        states.push({ kind: 'object', objRef, depth: 0 });
      }
      if (formAttr.columns && formAttr.columns.size > 0) {
        states.push({ kind: 'table', columns: formAttr.columns, depth: 0 });
      }
    }
    if (states.length === 0 && safeOwnerRef && (rootSeg === 'Объект' || rootSeg === 'Object' || formAttr?.isMain)) {
      states.push({ kind: 'object', objRef: safeOwnerRef, depth: 0 });
    }
    if (states.length === 0) continue;

    for (let i = 1; i < segments.length && states.length > 0; i++) {
      const seg = segments[i];
      const isLast = i === segments.length - 1;
      const prefixPath = segments.slice(0, i).join('.');
      const nextStates = [];

      for (const st of states) {
        if (st.kind === 'table') {
          const colRefs = st.columns.get(seg);
          if (!colRefs) continue;
          const expanded = expandCandidateObjectRefs(absSrc, colRefs, metaCache, typedDefinedTypes, refs, new Set(), absFallbackSrc);
          for (const nextObj of expanded) {
            if (objectXmlExists(absSrc, nextObj, absFallbackSrc)) refs.add(nextObj);
            if (!isLast) {
              if (st.depth >= maxDepth) {
                diagnostics.push({ path: raw, reason: 'max_depth_exceeded', at: nextObj, maxDepth });
              } else {
                nextStates.push({ kind: 'object', objRef: nextObj, depth: st.depth + 1 });
              }
            }
          }
          continue;
        }

        if (st.kind === 'ts') {
          const tsAttr = st.tsMeta.attributes.get(seg);
          if (tsAttr) {
            addChildReq(childReqs, st.ownerObjRef, 'TabularSection', st.tsName, seg);
            const expanded = expandCandidateObjectRefs(absSrc, tsAttr.refs, metaCache, typedDefinedTypes, refs, new Set(), absFallbackSrc);
            for (const tr of tsAttr.refs) {
              if (objectXmlExists(absSrc, tr, absFallbackSrc)) refs.add(tr);
            }
            for (const nextObj of expanded) {
              if (objectXmlExists(absSrc, nextObj, absFallbackSrc)) refs.add(nextObj);
              if (!isLast) {
                if (st.depth >= maxDepth) {
                  diagnostics.push({ path: raw, reason: 'max_depth_exceeded', at: nextObj, maxDepth });
                } else {
                  nextStates.push({ kind: 'object', objRef: nextObj, depth: st.depth + 1 });
                }
              }
            }
            continue;
          }
          const addCols = additionalColumns.get(prefixPath);
          if (addCols && addCols.has(seg)) {
            const expanded = expandCandidateObjectRefs(absSrc, addCols.get(seg), metaCache, typedDefinedTypes, refs, new Set(), absFallbackSrc);
            for (const nextObj of expanded) {
              if (objectXmlExists(absSrc, nextObj, absFallbackSrc)) refs.add(nextObj);
              if (!isLast) {
                if (st.depth >= maxDepth) {
                  diagnostics.push({ path: raw, reason: 'max_depth_exceeded', at: nextObj, maxDepth });
                } else {
                  nextStates.push({ kind: 'object', objRef: nextObj, depth: st.depth + 1 });
                }
              }
            }
            continue;
          }
          if (!STANDARD_TERMINAL_ATTRS.has(seg)) {
            diagnostics.push({ path: raw, reason: 'unresolved_segment', at: `${st.ownerObjRef}.TabularSection.${st.tsName}`, segment: seg });
          }
          continue;
        }

        if (SELF_REF_ATTRS.has(seg)) {
          if (!isLast) nextStates.push(st);
          continue;
        }
        if (PARENT_REF_ATTRS.has(seg)) {
          hierarchicalRequired.add(st.objRef);
          if (!isLast) nextStates.push(st);
          continue;
        }
        const meta = inspectMetadataObject(absSrc, st.objRef, metaCache, absFallbackSrc);
        if (!meta) continue;

        if (OWNER_REF_ATTRS.has(seg)) {
          ownersRequired.add(st.objRef);
          for (const ownerRef of meta.owners) {
            if (objectXmlExists(absSrc, ownerRef, absFallbackSrc)) refs.add(ownerRef);
            if (!isLast) {
              if (st.depth >= maxDepth) {
                diagnostics.push({ path: raw, reason: 'max_depth_exceeded', at: ownerRef, maxDepth });
              } else {
                nextStates.push({ kind: 'object', objRef: ownerRef, depth: st.depth + 1 });
              }
            }
          }
          continue;
        }

        const tsMeta = meta.tabularSections.get(seg);
        if (tsMeta) {
          addChildReq(childReqs, st.objRef, 'TabularSection', seg);
          if (!isLast) {
            nextStates.push({ kind: 'ts', ownerObjRef: st.objRef, tsName: seg, tsMeta, depth: st.depth });
          }
          continue;
        }

        const attr = meta.attributes.get(seg);
        if (attr) {
          addChildReq(childReqs, st.objRef, attr.kind, seg);
          const expanded = expandCandidateObjectRefs(absSrc, attr.refs, metaCache, typedDefinedTypes, refs, new Set(), absFallbackSrc);
          for (const tr of attr.refs) {
            if (objectXmlExists(absSrc, tr, absFallbackSrc)) refs.add(tr);
          }
          for (const nextObj of expanded) {
            if (objectXmlExists(absSrc, nextObj, absFallbackSrc)) refs.add(nextObj);
            if (!isLast) {
              if (st.depth >= maxDepth) {
                diagnostics.push({ path: raw, reason: 'max_depth_exceeded', at: nextObj, maxDepth });
              } else {
                nextStates.push({ kind: 'object', objRef: nextObj, depth: st.depth + 1 });
              }
            }
          }
          continue;
        }

        if (STANDARD_TERMINAL_ATTRS.has(seg)) {
          continue;
        }

        diagnostics.push({ path: raw, reason: 'unresolved_segment', at: st.objRef, segment: seg });
      }

      states = nextStates;
    }
  }

  return { refs, childReqs, typedDefinedTypes, ownersRequired, hierarchicalRequired, diagnostics };
}

function indexDirectChildBlocks(xmlBody, tag) {
  const map = new Map();
  const openRe = new RegExp(`<${tag}\\s+uuid="([^"]+)">`, 'g');
  const closeTag = `</${tag}>`;
  let m;
  while ((m = openRe.exec(xmlBody)) !== null) {
    const afterOpen = openRe.lastIndex;
    const endIdx = xmlBody.indexOf(closeTag, afterOpen);
    if (endIdx < 0) break;
    const block = xmlBody.slice(afterOpen, endIdx);
    const propsMatch = block.match(/<Properties>([\s\S]*?)<\/Properties>/);
    const nameMatch = (propsMatch ? propsMatch[1] : block).match(/<Name>([^<]+)<\/Name>/);
    if (nameMatch) {
      const name = nameMatch[1].trim();
      const iiMatch = block.match(/<InternalInfo>([\s\S]*?)<\/InternalInfo>/);
      map.set(name, {
        uuid: m[1],
        internalInfo: iiMatch ? iiMatch[0] : '',
        body: block,
      });
    }
    openRe.lastIndex = endIdx + closeTag.length;
  }
  return map;
}

function stripTabularSections(xmlBody) {
  return xmlBody.replace(/<TabularSection\s+uuid="[^"]+">[\s\S]*?<\/TabularSection>/g, '');
}

function buildStubChildObjectsXml(srcXmlText, reqs, absSrc = '', fallbackSrcRoot = '') {
  if (!reqs) return '\t\t<ChildObjects/>\n';
  const blocks = [];
  const topXml = stripTabularSections(srcXmlText);

  for (const kind of ['Dimension', 'Resource', 'Attribute']) {
    const names = [...(reqs[kind] || [])].sort();
    if (names.length === 0) continue;
    const indexed = indexDirectChildBlocks(topXml, kind);
    for (const fname of names) {
      const srcEntry = indexed.get(fname);
      const u = srcEntry?.uuid || randomUUID();
      const typeXml = sanitizeTypeXmlForStub(extractTypeBlock(srcEntry?.body || ''), absSrc, fallbackSrcRoot);
      blocks.push(
        `\t\t\t<${kind} uuid="${u}">\n` +
        `\t\t\t\t<Properties>\n` +
        `\t\t\t\t\t<Name>${fname}</Name>\n` +
        `\t\t\t\t\t<Synonym/>\n` +
        `\t\t\t\t\t<Comment>[ONEC_STUB]</Comment>\n` +
        `\t\t\t\t\t${typeXml}\n` +
        `\t\t\t\t</Properties>\n` +
        `\t\t\t</${kind}>`,
      );
    }
  }

  const tsEntries = [...(reqs.TabularSection?.entries() || [])].sort(([a], [b]) => a.localeCompare(b));
  const tsIndex = tsEntries.length > 0 ? indexDirectChildBlocks(srcXmlText, 'TabularSection') : new Map();
  for (const [tsName, attrs] of tsEntries) {
    const tsEntry = tsIndex.get(tsName);
    const uTs = tsEntry?.uuid || randomUUID();
    const iiTs = tsEntry?.internalInfo ? `\n\t\t\t\t${tsEntry.internalInfo}` : '';
    const tsAttrIndex = tsEntry?.body ? indexDirectChildBlocks(tsEntry.body, 'Attribute') : new Map();
    const attrBlocks = [...attrs].sort().map((aname) => {
      const aEntry = tsAttrIndex.get(aname);
      const uA = aEntry?.uuid || randomUUID();
      const typeXml = sanitizeTypeXmlForStub(extractTypeBlock(aEntry?.body || ''), absSrc, fallbackSrcRoot);
      return (
        `\t\t\t\t\t<Attribute uuid="${uA}">\n` +
        `\t\t\t\t\t\t<Properties>\n` +
        `\t\t\t\t\t\t\t<Name>${aname}</Name>\n` +
        `\t\t\t\t\t\t\t<Synonym/>\n` +
        `\t\t\t\t\t\t\t<Comment>[ONEC_STUB]</Comment>\n` +
        `\t\t\t\t\t\t\t${typeXml}\n` +
        `\t\t\t\t\t\t</Properties>\n` +
        `\t\t\t\t\t</Attribute>`
      );
    });
    const inner = attrBlocks.length > 0
      ? `\n\t\t\t\t<ChildObjects>\n${attrBlocks.join('\n')}\n\t\t\t\t</ChildObjects>\n`
      : '\n\t\t\t\t<ChildObjects/>\n';
    blocks.push(
      `\t\t\t<TabularSection uuid="${uTs}">${iiTs}\n` +
      `\t\t\t\t<Properties>\n` +
      `\t\t\t\t\t<Name>${tsName}</Name>\n` +
      `\t\t\t\t\t<Synonym/>\n` +
      `\t\t\t\t\t<Comment>[ONEC_STUB]</Comment>\n` +
      `\t\t\t\t</Properties>${inner}` +
      `\t\t\t</TabularSection>`,
    );
  }

  if (blocks.length === 0) return '\t\t<ChildObjects/>\n';
  return `\t\t<ChildObjects>\n${blocks.join('\n')}\n\t\t</ChildObjects>\n`;
}

const STUB_FORM_PROP_TAGS = [
  'DefaultObjectForm',
  'DefaultFolderForm',
  'DefaultListForm',
  'DefaultChoiceForm',
  'DefaultFolderChoiceForm',
  'DefaultRecordForm',
  'AuxiliaryObjectForm',
  'AuxiliaryFolderForm',
  'AuxiliaryListForm',
  'AuxiliaryChoiceForm',
  'AuxiliaryFolderChoiceForm',
  'AuxiliaryRecordForm',
  'DefaultForm',
  'AuxiliaryForm',
  'MainForm',
];
const STUB_FORM_PROP_RE = new RegExp(`<(${STUB_FORM_PROP_TAGS.join('|')})>[^<]*</\\1>`, 'g');

export function sanitizeVerbatimStubXml(xml) {
  let out = safeStr(xml);
  out = out.replace(STUB_FORM_PROP_RE, '<$1/>');
  out = out.replace(/<ChildObjects>([\s\S]*?)<\/ChildObjects>/g, (_full, inner) => {
    const cleaned = inner
      // Self-closing tags MUST be stripped before paired tags so `<Form/>...<Form>B</Form>` never eats `<EnumValue>`.
      .replace(/[ \t]*<Form\b[^>]*\/>[ \t]*\r?\n?/g, '')
      .replace(/[ \t]*<Form\b[^>]*>[\s\S]*?<\/Form>[ \t]*\r?\n?/g, '')
      .replace(/[ \t]*<Template\b[^>]*\/>[ \t]*\r?\n?/g, '')
      .replace(/[ \t]*<Template\b[^>]*>[\s\S]*?<\/Template>[ \t]*\r?\n?/g, '')
      .replace(/[ \t]*<Command\b[^>]*\/>[ \t]*\r?\n?/g, '')
      .replace(/[ \t]*<Command\b[^>]*>[\s\S]*?<\/Command>[ \t]*\r?\n?/g, '');
    return cleaned.trim() ? `<ChildObjects>${cleaned}</ChildObjects>` : '<ChildObjects/>';
  });
  return out;
}

function makeStubObjectXml(objType, name, srcXmlPath, childReqs, options = {}) {
  const xml = readUtf8StripBom(srcXmlPath);
  const { tag } = MD_TYPE_MAP[objType];
  if (VERBATIM_STUB_TYPES.has(objType)) return sanitizeVerbatimStubXml(xml);

  const headerMatch = xml.match(/^[\s\S]*?<MetaDataObject[^>]*>/);
  const tagOpenMatch = xml.match(new RegExp(`<${tag}\\s+uuid="[^"]+">`));
  const internalInfoMatch = xml.match(/<InternalInfo>[\s\S]*?<\/InternalInfo>/);
  if (!headerMatch || !tagOpenMatch) {
    throw new Error(`Не удалось разобрать XML-заголовок заглушки ${objType}.${name}`);
  }

  const absSrc = safeStr(options?.absSrc);
  const absFallbackSrc = safeStr(options?.fallbackSrcRoot);
  const props = [
    `\t\t\t<Name>${name}</Name>`,
    `\t\t\t<Synonym/>`,
    `\t\t\t<Comment>[ONEC_STUB_DO_NOT_MERGE]</Comment>`,
  ];
  if (objType === 'DefinedType' && options?.preserveType) {
    const typeXml = sanitizeTypeXmlForStub(extractTypeBlock(xml), absSrc, absFallbackSrc);
    props.push(`\t\t\t${typeXml}`);
  } else if (['DefinedType', 'Constant', 'SessionParameter', 'CommonAttribute'].includes(objType)) {
    props.push('\t\t\t<Type>\n\t\t\t\t<v8:Type>xs:string</v8:Type>\n\t\t\t</Type>');
  } else if (objType === 'FunctionalOptionsParameter') {
    props.push('\t\t\t<Use/>');
  } else if (objType === 'CommonModule') {
    props.push(
      '\t\t\t<Global>false</Global>',
      '\t\t\t<ClientManagedApplication>false</ClientManagedApplication>',
      '\t\t\t<Server>true</Server>',
      '\t\t\t<ExternalConnection>false</ExternalConnection>',
      '\t\t\t<ClientOrdinaryApplication>false</ClientOrdinaryApplication>',
      '\t\t\t<ServerCall>false</ServerCall>',
      '\t\t\t<Privileged>false</Privileged>',
      '\t\t\t<ReturnValuesReuse>DontUse</ReturnValuesReuse>',
    );
  } else if (objType === 'InformationRegister') {
    props.push(
      '\t\t\t<InformationRegisterPeriodicity>Nonperiodical</InformationRegisterPeriodicity>',
      '\t\t\t<WriteMode>Independent</WriteMode>',
    );
  } else if (objType === 'AccumulationRegister') {
    props.push('\t\t\t<RegisterType>Balance</RegisterType>');
  } else if (objType === 'ChartOfCharacteristicTypes') {
    props.push(
      '\t\t\t<CharacteristicExtValues/>',
      '\t\t\t<Type>\n\t\t\t\t<v8:Type>xs:string</v8:Type>\n\t\t\t</Type>',
    );
  }

  if (options?.preserveHierarchical && ['Catalog', 'ChartOfCharacteristicTypes', 'ChartOfAccounts'].includes(objType)) {
    props.push('\t\t\t<Hierarchical>true</Hierarchical>');
  }
  if (options?.preserveOwners && objType === 'Catalog') {
    const ownersMatch = stripTabularSections(xml).match(/<Owners>[\s\S]*?<\/Owners>/);
    if (ownersMatch) props.push(`\t\t\t${ownersMatch[0]}`);
  }

  const internalInfo = internalInfoMatch ? `\t\t${internalInfoMatch[0]}\n` : '';
  const childBlock = NO_CHILD_OBJECTS.has(objType) ? '' : buildStubChildObjectsXml(xml, childReqs, absSrc, absFallbackSrc);
  return `${headerMatch[0]}\n\t${tagOpenMatch[0]}\n${internalInfo}\t\t<Properties>\n${props.join('\n')}\n\t\t</Properties>\n${childBlock}\t</${tag}>\n</MetaDataObject>\n`;
}

function buildMinimalConfigurationXml(srcConfigXmlPath, includedRefs, languageNames) {
  const xml = readUtf8StripBom(srcConfigXmlPath);
  const headMatch = xml.match(/^[\s\S]*?<Configuration[^>]*>[\s\S]*?(?:<InternalInfo>[\s\S]*?<\/InternalInfo>|<InternalInfo\s*\/>)/);
  if (!headMatch) throw new Error(`Не удалось разобрать Configuration.xml: ${srcConfigXmlPath}`);
  const compatMatch = xml.match(/<CompatibilityMode>[^<]+<\/CompatibilityMode>/);
  const extCompatMatch = xml.match(/<ConfigurationExtensionCompatibilityMode>[^<]+<\/ConfigurationExtensionCompatibilityMode>/);
  const nameMatch = xml.match(/<Name>[^<]+<\/Name>/);
  const versionMatch = xml.match(/<Version>[^<]*<\/Version>/);
  const defaultLang = languageNames.includes('Русский') ? 'Language.Русский' : (languageNames[0] ? `Language.${languageNames[0]}` : '');

  const byType = new Map();
  for (const ref of includedRefs) {
    const idx = ref.indexOf('.');
    const type = ref.slice(0, idx);
    const name = ref.slice(idx + 1);
    if (!byType.has(type)) byType.set(type, new Set());
    byType.get(type).add(name);
  }

  const childLines = [];
  for (const type of CONFIG_CHILD_ORDER) {
    const names = byType.get(type);
    if (!names) continue;
    for (const name of [...names].sort()) {
      childLines.push(`\t\t\t<${type}>${name}</${type}>`);
    }
  }

  return `${headMatch[0]}
\t\t<Properties>
\t\t\t${nameMatch ? nameMatch[0] : '<Name>Конфигурация</Name>'}
\t\t\t<Synonym>
\t\t\t\t<v8:item>
\t\t\t\t\t<v8:lang>ru</v8:lang>
\t\t\t\t\t<v8:content>Open-1C Stub-CF Delta</v8:content>
\t\t\t\t</v8:item>
\t\t\t</Synonym>
\t\t\t<Comment>[ONEC_STUB_CF_DELTA]</Comment>
\t\t\t<NamePrefix/>
\t\t\t${extCompatMatch ? extCompatMatch[0] : '<ConfigurationExtensionCompatibilityMode>Version8_3_27</ConfigurationExtensionCompatibilityMode>'}
\t\t\t<DefaultRunMode>ManagedApplication</DefaultRunMode>
\t\t\t<UsePurposes>
\t\t\t\t<v8:Value xsi:type="app:ApplicationUsePurpose">PlatformApplication</v8:Value>
\t\t\t</UsePurposes>
\t\t\t<ScriptVariant>Russian</ScriptVariant>
\t\t\t<DefaultRoles/>
\t\t\t<Vendor/>
\t\t\t${versionMatch ? versionMatch[0] : '<Version/>'}
\t\t\t${defaultLang ? `<DefaultLanguage>${defaultLang}</DefaultLanguage>` : '<DefaultLanguage/>'}
\t\t\t${compatMatch ? compatMatch[0] : '<CompatibilityMode>Version8_3_27</CompatibilityMode>'}
\t\t</Properties>
\t\t<ChildObjects>
${childLines.join('\n')}
\t\t</ChildObjects>
\t</Configuration>
</MetaDataObject>
`;
}

/**
 * Generate a 1C Designer merge settings XML (`http://v8.1c.ru/8.3/config/merge/settings` v1.2).
 * Root, languages, and all stubs receive `DoNotMerge`; target objects receive `GetFromSecondConfiguration`.
 */
export function buildMergeSettingsXml(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const targets = Array.isArray(opts.targets) ? opts.targets.map(safeStr).filter(Boolean) : [];
  const stubs = Array.isArray(opts.stubs) ? opts.stubs.map(safeStr).filter(Boolean) : [];
  const languages = Array.isArray(opts.languages) ? opts.languages.map(safeStr).filter(Boolean) : ['Русский', 'Английский'];
  const platformVersion = opts.platformVersion;
  const pv = (safeStr(platformVersion) || '8.3.27').match(/^\d+\.\d+\.\d+/)?.[0] || '8.3.27';
  const lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<Settings xmlns="http://v8.1c.ru/8.3/config/merge/settings" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" version="1.2" platformVersion="${pv}">`,
    '\t<Parameters>',
    '\t\t<ConfigurationsRelation>ConfigurationsNotRelated</ConfigurationsRelation>',
    '\t\t<AllowMainConfigurationObjectDeletion>false</AllowMainConfigurationObjectDeletion>',
    '\t\t<CopyObjectsMode>false</CopyObjectsMode>',
    '\t</Parameters>',
    '\t<Objects>',
    '\t\t<Object fullName="Configuration">',
    '\t\t\t<MergeRule>DoNotMerge</MergeRule>',
    '\t\t</Object>',
  ];
  for (const lang of [...new Set(languages)].sort()) {
    lines.push(
      `\t\t<Object fullName="Language.${lang}">`,
      '\t\t\t<MergeRule>DoNotMerge</MergeRule>',
      '\t\t</Object>',
    );
  }
  for (const ref of [...new Set(stubs)].sort()) {
    lines.push(
      `\t\t<Object fullName="${ref}">`,
      '\t\t\t<MergeRule>DoNotMerge</MergeRule>',
      '\t\t</Object>',
    );
  }
  for (const ref of [...new Set(targets)].sort()) {
    lines.push(
      `\t\t<Object fullName="${ref}">`,
      '\t\t\t<MergeRule>GetFromSecondConfiguration</MergeRule>',
      '\t\t</Object>',
    );
  }
  lines.push('\t</Objects>', '</Settings>', '');
  return lines.join('\n');
}

async function execIbcmd(ibcmdExe, args, { ibcmdRunner, timeoutMs = 180_000 } = {}) {
  if (typeof ibcmdRunner === 'function') {
    return ibcmdRunner(ibcmdExe, args, { timeoutMs });
  }
  try {
    const { stdout, stderr } = await execFileAsync(ibcmdExe, args, {
      timeout: timeoutMs,
      windowsHide: true,
      maxBuffer: 32 * 1024 * 1024,
    });
    return { ok: true, stdout: String(stdout || ''), stderr: String(stderr || '') };
  } catch (err) {
    return {
      ok: false,
      code: err?.code,
      stdout: String(err?.stdout || ''),
      stderr: String(err?.stderr || err?.message || err),
    };
  }
}

/**
 * Build a compact `delta.cf` + `merge-settings.xml` containing target objects and minimal dependency stubs.
 */
export async function buildStubCf(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const {
    srcRoot = '',
    fallbackSrcRoot = '',
    gitRepoDir = '',
    gitSrcPrefix = '',
    deletedFiles = null,
    targetObjects = [],
    outDir = '',
    taskId = '',
    ibcmdExe = '',
    ibcmdRunner = null,
    platformVersion = '8.3.27',
    timeoutMs = 180_000,
  } = opts;
  const t0 = Date.now();
  const absSrc = resolve(safeStr(srcRoot));
  let absFallbackSrc = safeStr(fallbackSrcRoot).trim() ? resolve(safeStr(fallbackSrcRoot).trim()) : '';
  const absGitRepo = safeStr(gitRepoDir).trim() ? resolve(safeStr(gitRepoDir).trim()) : '';
  const cleanGitPrefix = safeStr(gitSrcPrefix).replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  const resolvedDeleted = Array.isArray(deletedFiles)
    ? deletedFiles.filter((f) => typeof f === 'string')
    : (absGitRepo ? detectWorkingTreeDeletedFiles(absGitRepo) : []);
  const deletedKeySet = new Set(
    resolvedDeleted.map((f) => {
      const norm = f.replace(/\\/g, '/').replace(/^\/+/, '');
      return process.platform === 'win32' ? norm.toLowerCase() : norm;
    }),
  );
  const isDeletedRel = (relPath) => {
    const norm = safeStr(relPath).replace(/\\/g, '/').replace(/^\/+/, '');
    const withPrefix = cleanGitPrefix ? `${cleanGitPrefix}/${norm}` : norm;
    const k1 = process.platform === 'win32' ? norm.toLowerCase() : norm;
    const k2 = process.platform === 'win32' ? withPrefix.toLowerCase() : withPrefix;
    return deletedKeySet.has(k1) || deletedKeySet.has(k2);
  };

  if (!existsSync(join(absSrc, 'Configuration.xml')) && !absFallbackSrc) {
    const isSrcSubdir = basename(absSrc).toLowerCase() === 'src';
    const guessRepo = isSrcSubdir ? dirname(absSrc) : absSrc;
    const fbRepo = resolveFallbackRepoDir(guessRepo);
    if (fbRepo) {
      const candidate = isSrcSubdir ? join(fbRepo, 'src') : fbRepo;
      if (existsSync(join(candidate, 'Configuration.xml'))) {
        absFallbackSrc = candidate;
      }
    }
  }

  const outDirStr = safeStr(outDir).trim();
  if (!outDirStr) {
    return { ok: false, code: 'OUT_DIR_REQUIRED', error: 'Не указан каталог вывода outDir для сборки Stub-CF.' };
  }

  const workDir = join(tmpdir(), `onec-stub-cf-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`);
  const xmlDir = join(workDir, 'xml');
  const dbDir = join(workDir, 'ib');
  const ibcmdDataDir = join(workDir, 'ibcmd-data');
  const gitCacheDir = join(workDir, '_git_src');
  mkdirSync(xmlDir, { recursive: true });
  mkdirSync(ibcmdDataDir, { recursive: true });
  mkdirSync(outDirStr, { recursive: true });

  const headReader = absGitRepo ? openGitHeadReader(absGitRepo) : null;
  const missingInHead = new Set();
  const resolveSrcFile = async (relPath) => {
    const normRel = safeStr(relPath).replace(/\\/g, '/').replace(/^\/+/, '');
    if (!normRel || isDeletedRel(normRel)) return '';
    const p1 = join(absSrc, normRel);
    if (existsSync(p1)) return p1;
    if (absFallbackSrc) {
      const p2 = join(absFallbackSrc, normRel);
      if (existsSync(p2)) return p2;
    }
    if (absGitRepo && headReader) {
      const cached = join(gitCacheDir, normRel);
      if (existsSync(cached)) return cached;
      if (missingInHead.has(normRel)) return '';
      const gitPath = cleanGitPrefix ? `${cleanGitPrefix}/${normRel}` : normRel;
      const buf = await headReader.read(gitPath);
      if (buf !== null) {
        mkdirSync(dirname(cached), { recursive: true });
        writeFileSync(cached, buf);
        return cached;
      }
      missingInHead.add(normRel);
    }
    return '';
  };

  try {
    const srcConfigXml = await resolveSrcFile('Configuration.xml');
    if (!srcConfigXml) {
      return { ok: false, code: 'CONFIG_XML_NOT_FOUND', error: `Configuration.xml не найден в ${absSrc}` };
    }

    const effectiveFallback = absFallbackSrc || (absGitRepo ? gitCacheDir : '');
    const rawTargets = Array.isArray(targetObjects) ? targetObjects.map(safeStr).filter(Boolean) : [];
    const refExists = async (ref) => {
      const parsed = parseObjectRef(ref);
      return Boolean(parsed && await resolveSrcFile(`${parsed.meta.dir}/${parsed.name}.xml`));
    };
    const validTargets = [];
    for (const ref of [...new Set(rawTargets)].sort()) {
      if (await refExists(ref)) validTargets.push(ref);
    }

    if (validTargets.length === 0) {
      return { ok: false, code: 'NO_VALID_TARGETS', error: 'Нет изменённых объектов метаданных 1С для сборки Stub-CF.' };
    }

    const langSet = new Set();
    const scanLangDir = (d) => {
      if (!d || !existsSync(d)) return;
      for (const ent of readdirSync(d, { withFileTypes: true })) {
        if (ent.isFile() && ent.name.toLowerCase().endsWith('.xml')) {
          langSet.add(ent.name.replace(/\.xml$/i, ''));
        }
      }
    };
    scanLangDir(join(absSrc, 'Languages'));
    if (absFallbackSrc) scanLangDir(join(absFallbackSrc, 'Languages'));
    if (langSet.size === 0 && absGitRepo) {
      const gitLangPrefix = cleanGitPrefix ? `${cleanGitPrefix}/Languages` : 'Languages';
      for (const gp of listGitHeadTree(absGitRepo, gitLangPrefix) || []) {
        const b = basename(gp);
        if (b.toLowerCase().endsWith('.xml')) langSet.add(b.replace(/\.xml$/i, ''));
      }
    }
    const languages = [...langSet].sort();
    const included = new Set([...languages.map((l) => `Language.${l}`), ...validTargets]);
    const stubs = new Set();

    const scannedXmls = [];
    for (const ref of validTargets) {
      const idx = ref.indexOf('.');
      const type = ref.slice(0, idx);
      const name = ref.slice(idx + 1);
      const { dir } = MD_TYPE_MAP[type];
      const srcXml = await resolveSrcFile(`${dir}/${name}.xml`);
      if (!srcXml) continue;
      const dstXml = join(xmlDir, dir, `${name}.xml`);
      mkdirSync(dirname(dstXml), { recursive: true });
      copyFileSync(srcXml, dstXml);
      scannedXmls.push(dstXml);

      const dstSub = join(xmlDir, dir, name);
      const subRelPrefix = cleanGitPrefix ? `${cleanGitPrefix}/${dir}/${name}` : `${dir}/${name}`;
      let hasSub = false;
      if (absFallbackSrc) {
        const fbSub = join(absFallbackSrc, dir, name);
        if (existsSync(fbSub) && statSync(fbSub).isDirectory()) {
          copyDirSafe(fbSub, dstSub);
          hasSub = true;
        }
      } else if (absGitRepo) {
        if (await materializeGitPrefixToDir(absGitRepo, subRelPrefix, dstSub) > 0) {
          hasSub = true;
        }
      }
      const srcSub = join(absSrc, dir, name);
      if (existsSync(srcSub) && statSync(srcSub).isDirectory()) {
        copyDirSafe(srcSub, dstSub);
        hasSub = true;
      }
      if (hasSub) {
        applyDeletionsUnderPrefix(dstSub, subRelPrefix, resolvedDeleted);
        if (cleanGitPrefix) applyDeletionsUnderPrefix(dstSub, `${dir}/${name}`, resolvedDeleted);
        collectXmlFiles(dstSub, scannedXmls);
      }
    }

    const discovered = new Set();
    const allChildReqs = new Map();
    const typedDefinedTypes = new Set();
    const ownersRequired = new Set();
    const hierarchicalRequired = new Set();
    const metaCache = new Map();

    // Re-runs synchronous analysis passes when missing sparse-worktree objects are fetched lazily from HEAD (capped at 32 passes).
    const withHeadObjects = async (analyze) => {
      if (absFallbackSrc || !absGitRepo) return analyze();
      const misses = new Set();
      gitCacheMisses.set(gitCacheDir, misses);
      try {
        const MAX_PASSES = 32;
        let lastResult;
        for (let pass = 0; pass < MAX_PASSES; pass += 1) {
          misses.clear();
          lastResult = analyze();
          if (misses.size === 0) return lastResult;
          let loaded = 0;
          for (const rel of [...misses]) {
            if (await resolveSrcFile(rel)) loaded += 1;
          }
          if (loaded === 0) return lastResult;
          for (const [key, value] of metaCache) {
            if (value === null) metaCache.delete(key);
          }
        }
        // Final analysis pass after the last fetch so every newly fetched HEAD object is reflected.
        misses.clear();
        lastResult = analyze();
        let remainingLoadable = 0;
        for (const rel of [...misses]) {
          if (await resolveSrcFile(rel)) remainingLoadable += 1;
        }
        if (remainingLoadable > 0) {
          throw new Error(`Превышен лимит дозагрузки метаданных из git HEAD (${MAX_PASSES} проходов) — часть зависимостей не разрешена.`);
        }
        return lastResult;
      } finally {
        gitCacheMisses.delete(gitCacheDir);
      }
    };

    for (const file of scannedXmls) {
      const txt = readUtf8StripBom(file);
      const { refs, childReqs } = extractRefsFromXml(txt);
      for (const ref of refs) {
        if (included.has(ref)) continue;
        if (await refExists(ref)) discovered.add(ref);
      }
      mergeChildReqs(allChildReqs, childReqs);

      if (txt.includes('<DataPath>')) {
        const relFromXmlDir = relative(xmlDir, file);
        const ownerObjectRef = extractTargetObjectRefFromRelPath(relFromXmlDir) || '';
        const dpRes = await withHeadObjects(() => resolveFormDataPaths({
          srcRoot: absSrc,
          fallbackSrcRoot: effectiveFallback,
          formXmlText: txt,
          ownerObjectRef,
          metaCache,
        }));
        for (const ref of dpRes.refs) {
          if (included.has(ref)) continue;
          if (await refExists(ref)) discovered.add(ref);
        }
        mergeChildReqs(allChildReqs, dpRes.childReqs);
        for (const dt of dpRes.typedDefinedTypes) typedDefinedTypes.add(dt);
        for (const ow of dpRes.ownersRequired) ownersRequired.add(ow);
        for (const hr of dpRes.hierarchicalRequired) hierarchicalRequired.add(hr);
      }
    }

    const stubQueue = [...discovered].sort();
    const queuedStubs = new Set(stubQueue);
    for (let qi = 0; qi < stubQueue.length; qi++) {
      const ref = stubQueue[qi];
      if (included.has(ref) || stubs.has(ref)) continue;
      const parsed = parseObjectRef(ref);
      if (!parsed) continue;
      const { type, name, meta } = parsed;
      const { dir } = meta;
      const srcXml = await resolveSrcFile(`${dir}/${name}.xml`);
      if (!srcXml) continue;
      const dstXml = join(xmlDir, dir, `${name}.xml`);
      mkdirSync(dirname(dstXml), { recursive: true });
      const stubXml = await withHeadObjects(() => makeStubObjectXml(type, name, srcXml, allChildReqs.get(ref), {
        absSrc,
        fallbackSrcRoot: effectiveFallback,
        preserveType: typedDefinedTypes.has(ref),
        preserveOwners: ownersRequired.has(ref),
        preserveHierarchical: hierarchicalRequired.has(ref),
      }));
      writeFileSync(dstXml, stubXml, 'utf8');

      const { refs: transitiveRefs } = extractRefsFromXml(stubXml);
      for (const depRef of [...transitiveRefs].sort()) {
        if (depRef === ref || included.has(depRef) || stubs.has(depRef) || queuedStubs.has(depRef)) continue;
        if (await refExists(depRef)) {
          queuedStubs.add(depRef);
          stubQueue.push(depRef);
        }
      }

      if (type === 'CommonPicture') {
        const dstSub = join(xmlDir, dir, name);
        const picGitPrefix = cleanGitPrefix ? `${cleanGitPrefix}/${dir}/${name}` : `${dir}/${name}`;
        if (absFallbackSrc) {
          const fbSub = join(absFallbackSrc, dir, name);
          if (existsSync(fbSub) && statSync(fbSub).isDirectory()) copyDirSafe(fbSub, dstSub);
        } else if (absGitRepo) {
          await materializeGitPrefixToDir(absGitRepo, picGitPrefix, dstSub);
        }
        const srcSub = join(absSrc, dir, name);
        if (existsSync(srcSub) && statSync(srcSub).isDirectory()) {
          copyDirSafe(srcSub, dstSub);
        }
        applyDeletionsUnderPrefix(dstSub, picGitPrefix, resolvedDeleted);
      } else {
        const srcPredef = await resolveSrcFile(`${dir}/${name}/Ext/Predefined.xml`);
        if (srcPredef) {
          const dstPredef = join(xmlDir, dir, name, 'Ext', 'Predefined.xml');
          mkdirSync(dirname(dstPredef), { recursive: true });
          copyFileSync(srcPredef, dstPredef);
        }
      }
      included.add(ref);
      stubs.add(ref);
    }

    for (const lang of languages) {
      const srcLang = await resolveSrcFile(`Languages/${lang}.xml`);
      if (!srcLang) continue;
      const dstLang = join(xmlDir, 'Languages', `${lang}.xml`);
      mkdirSync(dirname(dstLang), { recursive: true });
      copyFileSync(srcLang, dstLang);
    }

    writeFileSync(
      join(xmlDir, 'Configuration.xml'),
      buildMinimalConfigurationXml(srcConfigXml, included, languages),
      'utf8',
    );

    const safePrefix = safeStr(taskId).trim().replace(/[^A-Za-z0-9._-]+/g, '_');
    const cfFileName = safePrefix ? `${safePrefix}-delta.cf` : 'delta.cf';
    const mergeFileName = safePrefix ? `${safePrefix}-merge-settings.xml` : 'merge-settings.xml';
    const cfPath = join(outDirStr, cfFileName);
    const createRes = await execIbcmd(ibcmdExe, ['infobase', 'create', `--db-path=${dbDir}`, `--data=${ibcmdDataDir}`], { ibcmdRunner, timeoutMs });
    if (!createRes.ok) {
      return { ok: false, code: 'IBCMD_CREATE_FAILED', durationMs: Date.now() - t0, error: (createRes.stderr || createRes.stdout).trim().slice(0, 600) };
    }
    const importRes = await execIbcmd(ibcmdExe, ['config', 'import', `--db-path=${dbDir}`, `--data=${ibcmdDataDir}`, xmlDir], { ibcmdRunner, timeoutMs });
    if (!importRes.ok) {
      return { ok: false, code: 'IBCMD_IMPORT_FAILED', durationMs: Date.now() - t0, error: (importRes.stderr || importRes.stdout).trim().slice(0, 600) };
    }
    const cfBefore = snapshotBuildOutput(cfPath);
    const saveRes = await execIbcmd(ibcmdExe, ['config', 'save', `--db-path=${dbDir}`, `--data=${ibcmdDataDir}`, cfPath], { ibcmdRunner, timeoutMs });
    const cfCheck = saveRes.ok ? inspectBuildOutput(cfPath, cfBefore) : { ok: false, error: '' };
    if (!saveRes.ok || !cfCheck.ok) {
      return {
        ok: false,
        code: 'IBCMD_SAVE_FAILED',
        durationMs: Date.now() - t0,
        error: (saveRes.stderr || saveRes.stdout || cfCheck.error || `${cfFileName} не создан`).trim().slice(0, 600),
      };
    }

    const mergeSettingsPath = join(outDirStr, mergeFileName);
    writeFileSync(
      mergeSettingsPath,
      buildMergeSettingsXml({ targets: validTargets, stubs: [...stubs], languages, platformVersion }),
      'utf8',
    );

    return {
      ok: true,
      kind: 'stub_cf',
      cfPath,
      mergeSettingsPath,
      cfSizeBytes: cfCheck.sizeBytes,
      sha256: await sha256File(cfPath),
      targets: validTargets,
      stubs: [...stubs].sort(),
      stubsCount: stubs.size,
      durationMs: Date.now() - t0,
    };
  } catch (err) {
    return { ok: false, code: 'STUB_CF_FAILED', durationMs: Date.now() - t0, error: safeStr(err?.message || String(err)).slice(0, 600) };
  } finally {
    await headReader?.close?.();
    safeRmDir(workDir);
  }
}

/**
 * Compile a binary `.cfe` for a 1C configuration extension using an ephemeral file infobase via `ibcmd`.
 */
export async function buildExtensionCfe({
  extRoot,
  fallbackExtRoot = '',
  gitRepoDir = '',
  gitExtPrefix = '',
  deletedFiles = null,
  extName,
  namePrefix,
  outDir,
  ibcmdExe = '',
  ibcmdRunner = null,
  timeoutMs = 180_000,
} = {}) {
  const t0 = Date.now();
  const absExt = resolve(String(extRoot || ''));
  const absFallbackExt = safeStr(fallbackExtRoot).trim() ? resolve(safeStr(fallbackExtRoot).trim()) : '';
  const absGitRepo = safeStr(gitRepoDir).trim() ? resolve(safeStr(gitRepoDir).trim()) : '';
  const cleanGitExtPrefix = safeStr(gitExtPrefix).replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  const resolvedDeleted = Array.isArray(deletedFiles)
    ? deletedFiles.filter((f) => typeof f === 'string')
    : (absGitRepo ? detectWorkingTreeDeletedFiles(absGitRepo) : []);

  const hasDirectCfg = existsSync(join(absExt, 'Configuration.xml'));
  const hasFallbackCfg = Boolean(absFallbackExt && existsSync(join(absFallbackExt, 'Configuration.xml')));
  const headCfgXml = (!hasDirectCfg && !hasFallbackCfg && absGitRepo)
    ? readGitHeadFile(absGitRepo, cleanGitExtPrefix ? `${cleanGitExtPrefix}/Configuration.xml` : 'Configuration.xml')
    : null;

  if (!hasDirectCfg && !hasFallbackCfg && headCfgXml === null) {
    return { ok: false, code: 'EXT_CONFIG_XML_NOT_FOUND', error: `Configuration.xml расширения не найден в ${absExt}` };
  }

  const meta = hasDirectCfg
    ? parseExtensionConfigMeta(join(absExt, 'Configuration.xml'))
    : (hasFallbackCfg
      ? parseExtensionConfigMeta(join(absFallbackExt, 'Configuration.xml'))
      : parseExtensionConfigMetaFromXml(headCfgXml));
  const resolvedName = String(extName || meta?.name || '').trim();
  const resolvedPrefix = String(namePrefix || meta?.namePrefix || `${resolvedName}_`).trim();
  if (!resolvedName) {
    return { ok: false, code: 'EXT_NAME_MISSING', error: `Не удалось определить имя расширения в ${absExt}` };
  }

  const workDir = join(tmpdir(), `onec-cfe-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`);
  const dbDir = join(workDir, 'ib');
  const ibcmdDataDir = join(workDir, 'ibcmd-data');
  mkdirSync(workDir, { recursive: true });
  mkdirSync(ibcmdDataDir, { recursive: true });
  mkdirSync(outDir, { recursive: true });

  try {
    let importExtDir = absExt;
    const needsOverlayStaging = !hasDirectCfg
      || Boolean(absFallbackExt && !sameFsPath(absFallbackExt, absExt))
      || Boolean(absGitRepo);
    if (needsOverlayStaging) {
      const stagedExtDir = join(workDir, 'ext-src');
      mkdirSync(stagedExtDir, { recursive: true });
      const headFiles = absGitRepo ? listGitHeadTree(absGitRepo, cleanGitExtPrefix) : null;
      if (absGitRepo && !Array.isArray(headFiles)) {
        throw new Error(`Не удалось перечислить файлы git HEAD (${cleanGitExtPrefix || '.'}) в ${absGitRepo}`);
      }
      const delKeys = new Set(
        resolvedDeleted.map((f) => {
          const n = f.replace(/\\/g, '/').replace(/^\/+/, '');
          return process.platform === 'win32' ? n.toLowerCase() : n;
        }),
      );
      const prefixSlash = cleanGitExtPrefix ? `${cleanGitExtPrefix.toLowerCase()}/` : '';
      const collectMissingHeadItems = () => {
        if (!Array.isArray(headFiles)) return [];
        const missing = [];
        for (const gp of headFiles) {
          const key = process.platform === 'win32' ? gp.toLowerCase() : gp;
          if (delKeys.has(key)) continue;
          const rel = prefixSlash
            ? (gp.toLowerCase().startsWith(prefixSlash) ? gp.slice(prefixSlash.length) : '')
            : gp;
          if (rel && !isRegularFile(join(stagedExtDir, rel))) {
            missing.push({ gitPath: gp, rel, dst: join(stagedExtDir, rel) });
          }
        }
        return missing;
      };
      if (hasFallbackCfg) {
        copyDirSafe(absFallbackExt, stagedExtDir);
        // Backfill any tracked HEAD files missing from a sparse/partial fallback directory.
        const missingItems = collectMissingHeadItems();
        if (missingItems.length > 0) {
          await extractGitHeadFiles(absGitRepo, missingItems);
        }
      } else if (absGitRepo) {
        await materializeGitPrefixToDir(absGitRepo, cleanGitExtPrefix, stagedExtDir);
      }
      if (existsSync(absExt) && statSync(absExt).isDirectory()) {
        copyDirSafe(absExt, stagedExtDir);
      }
      applyDeletionsUnderPrefix(stagedExtDir, cleanGitExtPrefix, resolvedDeleted);
      // Verify final staged tree completeness against HEAD minus intentional deletions before invoking ibcmd.
      if (absGitRepo) {
        const missingFinal = collectMissingHeadItems();
        if (missingFinal.length > 0) {
          return {
            ok: false,
            code: 'EXT_INCOMPLETE_STAGING',
            extensionName: resolvedName,
            durationMs: Date.now() - t0,
            error: `Неполная сборка исходников расширения «${resolvedName}»: отсутствуют файлы из git HEAD (${missingFinal.length}): ${missingFinal.slice(0, 5).map((m) => m.rel).join(', ')}`,
          };
        }
      }
      importExtDir = stagedExtDir;
    }

    const safeFileName = resolvedName.replace(/[<>:"/\\|?*]+/g, '_');
    const cfePath = join(outDir, `${safeFileName}.cfe`);

    const createRes = await execIbcmd(ibcmdExe, ['infobase', 'create', `--db-path=${dbDir}`, `--data=${ibcmdDataDir}`], { ibcmdRunner, timeoutMs });
    if (!createRes.ok) {
      return { ok: false, code: 'IBCMD_CREATE_FAILED', extensionName: resolvedName, durationMs: Date.now() - t0, error: (createRes.stderr || createRes.stdout).trim().slice(0, 600) };
    }
    const extCreateRes = await execIbcmd(
      ibcmdExe,
      ['extension', 'create', `--db-path=${dbDir}`, `--data=${ibcmdDataDir}`, `--name=${resolvedName}`, `--name-prefix=${resolvedPrefix}`],
      { ibcmdRunner, timeoutMs },
    );
    if (!extCreateRes.ok) {
      return { ok: false, code: 'IBCMD_EXT_CREATE_FAILED', extensionName: resolvedName, durationMs: Date.now() - t0, error: (extCreateRes.stderr || extCreateRes.stdout).trim().slice(0, 600) };
    }
    const importRes = await execIbcmd(
      ibcmdExe,
      ['config', 'import', `--db-path=${dbDir}`, `--data=${ibcmdDataDir}`, `--extension=${resolvedName}`, importExtDir],
      { ibcmdRunner, timeoutMs },
    );
    if (!importRes.ok) {
      return { ok: false, code: 'IBCMD_EXT_IMPORT_FAILED', extensionName: resolvedName, durationMs: Date.now() - t0, error: (importRes.stderr || importRes.stdout).trim().slice(0, 600) };
    }
    const cfeBefore = snapshotBuildOutput(cfePath);
    const saveRes = await execIbcmd(
      ibcmdExe,
      ['config', 'save', `--db-path=${dbDir}`, `--data=${ibcmdDataDir}`, `--extension=${resolvedName}`, cfePath],
      { ibcmdRunner, timeoutMs },
    );
    const cfeCheck = saveRes.ok ? inspectBuildOutput(cfePath, cfeBefore) : { ok: false, error: '' };
    if (!saveRes.ok || !cfeCheck.ok) {
      return {
        ok: false,
        code: 'IBCMD_EXT_SAVE_FAILED',
        extensionName: resolvedName,
        durationMs: Date.now() - t0,
        error: (saveRes.stderr || saveRes.stdout || cfeCheck.error || `${safeFileName}.cfe не создан`).trim().slice(0, 600),
      };
    }

    return {
      ok: true,
      kind: 'cfe',
      extensionName: resolvedName,
      cfePath,
      cfeSizeBytes: cfeCheck.sizeBytes,
      sha256: await sha256File(cfePath),
      durationMs: Date.now() - t0,
    };
  } catch (err) {
    return { ok: false, code: 'CFE_BUILD_FAILED', extensionName: resolvedName, durationMs: Date.now() - t0, error: safeStr(err?.message || String(err)).slice(0, 600) };
  } finally {
    safeRmDir(workDir);
  }
}

/**
 * Orchestrate binary artifacts (`delta.cf` + `merge-settings.xml` and/or `.cfe`) for a git build package.
 * Non-fatal on `ibcmd` failure: emits warnings and falls back cleanly to `xml-delta/` + `changes.patch`.
 */
export async function buildBinaryArtifactsForGitBuild({
  repoDir,
  fallbackRepoDir = '',
  baseRepoDir = '',
  changedFiles = [],
  deletedFiles = null,
  artifactDir,
  buildDir = '',
  taskId = '',
  ibcmdExe = '',
  ibcmdRunner = null,
  buildStubCfEnabled = true,
  platformVersion = '8.3.27',
} = {}) {
  if (buildStubCfEnabled === false) {
    return { attempted: false, skippedReason: 'disabled_by_setting', artifacts: [], warnings: [], scopes: null };
  }

  const resolvedDeleted = Array.isArray(deletedFiles)
    ? deletedFiles.filter((f) => typeof f === 'string')
    : detectWorkingTreeDeletedFiles(repoDir);

  const scopes = detectChangedScopes(repoDir, changedFiles, {
    fallbackRepoDir: fallbackRepoDir || baseRepoDir || '',
  });
  const hasMainTargets = Boolean(scopes.mainConfig && scopes.mainConfig.objects.length > 0);
  const hasExtensions = scopes.extensions.some((e) => e.hasConfigurationXml);

  if (!hasMainTargets && !hasExtensions) {
    const fileCount = Array.isArray(changedFiles) ? changedFiles.length : 0;
    const missingExtCfg = scopes.extensions.filter((e) => !e.hasConfigurationXml).map((e) => e.dirName);
    const reasonDetail = missingExtCfg.length > 0
      ? `для расширений (${missingExtCfg.join(', ')}) не найден Configuration.xml`
      : (!scopes.mainConfig
        ? 'Configuration.xml основной конфигурации и расширений не обнаружен или изменённые файлы не относятся к объектам метаданных 1С'
        : 'среди изменённых файлов нет объектов метаданных 1С (Catalogs/Documents/CommonModules и др.)');
    return {
      attempted: false,
      skippedReason: 'no_1c_metadata_targets',
      artifacts: [],
      warnings: [`Сборка delta.cf/.cfe пропущена (no_1c_metadata_targets, изменённых файлов: ${fileCount}): ${reasonDetail}. Сохранён xml-delta/ + changes.patch.`],
      scopes,
    };
  }

  const hasIbcmd = Boolean(typeof ibcmdRunner === 'function' || (ibcmdExe && existsSync(ibcmdExe)));
  if (!hasIbcmd) {
    return {
      attempted: false,
      skippedReason: 'ibcmd_not_found',
      artifacts: [],
      warnings: ['ibcmd.exe не найден — сборка delta.cf/.cfe пропущена, сохранён xml-delta/ + changes.patch.'],
      scopes,
    };
  }

  const relRoot = buildDir || dirname(artifactDir);
  const artifacts = [];
  const warnings = [];

  if (hasMainTargets) {
    const res = await buildStubCf({
      srcRoot: scopes.mainConfig.srcRoot,
      fallbackSrcRoot: scopes.mainConfig.fallbackSrcRoot || '',
      gitRepoDir: scopes.mainConfig.gitRepoDir || '',
      gitSrcPrefix: scopes.mainConfig.gitSrcPrefix || '',
      deletedFiles: resolvedDeleted,
      targetObjects: scopes.mainConfig.objects,
      outDir: artifactDir,
      taskId,
      ibcmdExe,
      ibcmdRunner,
      platformVersion,
    });
    if (res.ok) {
      artifacts.push({
        kind: 'stub_cf',
        file: relative(relRoot, res.cfPath).replace(/\\/g, '/'),
        mergeSettingsFile: relative(relRoot, res.mergeSettingsPath).replace(/\\/g, '/'),
        sizeBytes: res.cfSizeBytes,
        sha256: res.sha256,
        targets: res.targets,
        stubsCount: res.stubsCount,
        durationMs: res.durationMs,
      });
    } else {
      warnings.push(`Stub-CF fallback (сохранён xml-delta/ + changes.patch): ${res.code} — ${res.error}`);
    }
  }

  for (const ext of scopes.extensions) {
    if (!ext.hasConfigurationXml) {
      warnings.push(`Расширение "${ext.dirName}": Configuration.xml не найден, сборка .cfe пропущена.`);
      continue;
    }
    const res = await buildExtensionCfe({
      extRoot: ext.rootDir,
      fallbackExtRoot: ext.fallbackRootDir || '',
      gitRepoDir: ext.gitRepoDir || '',
      gitExtPrefix: ext.gitExtPrefix || '',
      deletedFiles: resolvedDeleted,
      extName: ext.name,
      namePrefix: ext.namePrefix,
      outDir: artifactDir,
      ibcmdExe,
      ibcmdRunner,
    });
    if (res.ok) {
      artifacts.push({
        kind: 'cfe',
        extensionName: res.extensionName,
        file: relative(relRoot, res.cfePath).replace(/\\/g, '/'),
        sizeBytes: res.cfeSizeBytes,
        sha256: res.sha256,
        targets: ext.objects,
        durationMs: res.durationMs,
      });
    } else {
      warnings.push(`CFE fallback для "${ext.name}" (сохранён xml-delta/ + changes.patch): ${res.code} — ${res.error}`);
    }
  }

  return { attempted: true, skippedReason: '', artifacts, warnings, scopes };
}
