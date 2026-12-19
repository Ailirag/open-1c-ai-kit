// Clean-room MIT 1C runtime guards, BSL validation & Universal Dynamic Rule Injector for DeepSeek Harness.
import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  closeSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  opendirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, extname, isAbsolute, join, parse as parsePath, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { inflateRawSync, inflateSync } from 'node:zlib';
import {
  computeBslChangeScope,
  filterDiagnosticsByScope,
  isSyntaxFatalDiagnostic,
  reconstructProspectiveBslContent as reconstructProspectiveBslContentPure,
} from './bsl-change-scope.js';
import { createLlmStreamOptionsScope } from './llm-stream-options.js';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const BUNDLED_RULES_DIR = resolve(__dirname, '..', '..', 'kit', 'rules');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);
const BOM_GUARD_EXTENSIONS = new Set(['.bsl', '.os', '.xml', '.mdo']);
const BSL_EXTENSIONS = new Set(['.bsl', '.os']);
const WRITE_TOOL_NAMES = new Set(['write', 'edit', 'patch', 'create_file', 'write_file', 'edit_file', 'replace_file_content']);
const READ_TOOL_NAMES = new Set(['read', 'read_file', 'view_file']);
const SHELL_TOOL_NAMES = new Set(['pwsh', 'powershell', 'bash', 'sh', 'shell', 'exec', 'run_command']);
const GLOB_TOOL_NAMES = new Set(['glob', 'find_files', 'find_by_name']);

const METADATA_TOP_DIRS = [
  'Catalogs',
  'Documents',
  'CommonModules',
  'InformationRegisters',
  'AccumulationRegisters',
  'DataProcessors',
  'Reports',
  'Enums',
  'Subsystems',
  'Roles',
  'CommonForms',
];

export const COMPACTION_1C_DIRECTIVE = [
  'КРИТИЧЕСКИ ВАЖНО (1С): при сжатии контекста ДОСЛОВНО сохраняй:',
  '- полные имена объектов метаданных 1С (Справочники.*, Документы.*, ОбщиеМодули.*, РегистрыСведений.*, Обработки.*, Отчеты.*);',
  '- точные имена процедур, функций, реквизитов, табличных частей и расширений CFE;',
  '- абсолютные/относительные пути к файлам (.bsl, Form.xml, Configuration.xml), UUID и номера задач;',
  '- текущие результаты проверок (bsl-analyzer, CheckConfig, JUnit/автотесты) и незавершённые шаги.',
].join('\n');

export const METADATA_XML_GUARD_MODES = new Set(['off', 'warn', 'deny']);

export const DEFAULT_GUARDS_CONFIG = Object.freeze({
  bomCrlf: true,
  searchGuard: true,
  postCompactRestore: true,
  toolLoopGuard: true,
  supportGuard: true,
  dynamicRules: true,
  metadataXmlGuard: 'warn',
  rejectInvalidBsl: false,
  piiFilterEnabled: false,
  crRepoEnabled: false,
  engineeringCycleEnabled: false,
  vanessaTestsEnabled: false,
});

export function normalizeMetadataXmlGuardMode(raw, fallback = DEFAULT_GUARDS_CONFIG.metadataXmlGuard) {
  if (raw === false) return 'off';
  if (raw === true) return 'warn';
  if (typeof raw === 'string') {
    const clean = raw.trim().toLowerCase();
    if (METADATA_XML_GUARD_MODES.has(clean)) return clean;
  }
  return METADATA_XML_GUARD_MODES.has(fallback) ? fallback : 'warn';
}

export function normalizeGuardsConfig(raw = {}) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const bomCrlf = src.bomCrlf !== undefined
    ? Boolean(src.bomCrlf)
    : (src.bomCrlfGuard !== undefined ? Boolean(src.bomCrlfGuard) : DEFAULT_GUARDS_CONFIG.bomCrlf);
  const toolLoopGuard = src.toolLoopGuard !== undefined
    ? Boolean(src.toolLoopGuard)
    : (src.loopGuard !== undefined ? Boolean(src.loopGuard) : DEFAULT_GUARDS_CONFIG.toolLoopGuard);
  const dynamicRules = src.dynamicRules !== undefined
    ? Boolean(src.dynamicRules)
    : (src.streamRules !== undefined ? Boolean(src.streamRules) : DEFAULT_GUARDS_CONFIG.dynamicRules);
  const metadataXmlGuard = src.metadataXmlGuard !== undefined
    ? normalizeMetadataXmlGuardMode(src.metadataXmlGuard, DEFAULT_GUARDS_CONFIG.metadataXmlGuard)
    : DEFAULT_GUARDS_CONFIG.metadataXmlGuard;
  return {
    bomCrlf,
    searchGuard: src.searchGuard !== undefined ? Boolean(src.searchGuard) : DEFAULT_GUARDS_CONFIG.searchGuard,
    postCompactRestore: src.postCompactRestore !== undefined ? Boolean(src.postCompactRestore) : DEFAULT_GUARDS_CONFIG.postCompactRestore,
    toolLoopGuard,
    supportGuard: src.supportGuard !== undefined ? Boolean(src.supportGuard) : DEFAULT_GUARDS_CONFIG.supportGuard,
    dynamicRules,
    metadataXmlGuard,
    rejectInvalidBsl: Boolean(src.rejectInvalidBsl),
    piiFilterEnabled: Boolean(src.piiFilterEnabled),
    crRepoEnabled: Boolean(src.crRepoEnabled),
    engineeringCycleEnabled: Boolean(src.engineeringCycleEnabled),
    vanessaTestsEnabled: Boolean(src.vanessaTestsEnabled),
  };
}

// ============================================================================
// P-01: UTF-8 BOM + CRLF Preservation Guard
// ============================================================================

export function inspectBufferEncoding(buf) {
  const b = Buffer.isBuffer(buf) ? buf : (typeof buf === 'string' ? Buffer.from(buf, 'utf8') : null);
  if (!b || b.length === 0) {
    return { hadBom: false, hasBom: false, hadCrlf: false, hadLfOnly: false, eol: 'crlf' };
  }
  const hadBom = b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf;
  const text = b.subarray(hadBom ? 3 : 0).toString('utf8');
  const crlfCount = (text.match(/\r\n/g) || []).length;
  const bareLfCount = (text.replace(/\r\n/g, '').match(/\n/g) || []).length;
  const hadCrlf = crlfCount > 0 && crlfCount >= bareLfCount;
  const hadLfOnly = bareLfCount > 0 && crlfCount === 0;
  return {
    hadBom,
    hasBom: hadBom,
    hadCrlf,
    hadLfOnly,
    eol: bareLfCount > crlfCount ? 'lf' : 'crlf',
  };
}

function normalizePriorSnapshot(priorSnapshot) {
  if (!priorSnapshot || typeof priorSnapshot !== 'object') return null;
  const existed = priorSnapshot.existed !== undefined ? Boolean(priorSnapshot.existed) : true;
  const hadBom = priorSnapshot.hadBom !== undefined ? Boolean(priorSnapshot.hadBom) : Boolean(priorSnapshot.hasBom);
  const hadCrlf = priorSnapshot.hadCrlf !== undefined
    ? Boolean(priorSnapshot.hadCrlf)
    : (priorSnapshot.eol ? priorSnapshot.eol === 'crlf' : false);
  const hadLfOnly = priorSnapshot.hadLfOnly !== undefined
    ? Boolean(priorSnapshot.hadLfOnly)
    : (priorSnapshot.eol ? priorSnapshot.eol === 'lf' : false);
  return { existed, hadBom, hadCrlf, hadLfOnly };
}

export function applyBomAndEolPolicy(buf, filePath, priorSnapshot = null) {
  const ext = extname(String(filePath || '')).toLowerCase();
  const inputBuf = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf ?? ''), 'utf8');
  if (!BOM_GUARD_EXTENSIONS.has(ext)) {
    return { changed: false, buffer: inputBuf };
  }

  const prior = normalizePriorSnapshot(priorSnapshot);
  const current = inspectBufferEncoding(inputBuf);
  const isBsl = BSL_EXTENSIONS.has(ext);
  let wantBom = current.hadBom;
  let wantCrlf = current.hadCrlf;

  if (prior?.existed) {
    wantBom = prior.hadBom;
    wantCrlf = prior.hadCrlf;
  } else if (isBsl) {
    // New .bsl / .os files in 1C MUST be UTF-8 with BOM + CRLF
    wantBom = true;
    wantCrlf = true;
  } else if (ext === '.xml' || ext === '.mdo') {
    const head = inputBuf.subarray(current.hadBom ? 3 : 0, Math.min(inputBuf.length, 600)).toString('utf8');
    if (/v8\.1c\.ru|<MetaDataObject\b|<Form\b|<SpreadsheetDocument\b|<DataCompositionSchema\b|<Rights\b|<CommandInterface\b|<Subsystem\b|<CommonTemplate\b/i.test(head)) {
      wantBom = true;
      wantCrlf = true;
    }
  }

  let bodyText = inputBuf.subarray(current.hadBom ? 3 : 0).toString('utf8');
  let changed = false;

  if (wantCrlf) {
    const normalized = bodyText.replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/\n/g, '\r\n');
    if (normalized !== bodyText) {
      bodyText = normalized;
      changed = true;
    }
  } else if (prior?.existed && prior.hadLfOnly && current.hadCrlf) {
    const normalized = bodyText.replace(/\r\n/g, '\n');
    if (normalized !== bodyText) {
      bodyText = normalized;
      changed = true;
    }
  }

  if (wantBom !== current.hadBom) {
    changed = true;
  }

  if (!changed) {
    return { changed: false, buffer: inputBuf, bom: wantBom, crlf: wantCrlf };
  }

  const bodyBuf = Buffer.from(bodyText, 'utf8');
  const finalBuf = wantBom ? Buffer.concat([UTF8_BOM, bodyBuf]) : bodyBuf;
  return { changed: true, buffer: finalBuf, bom: wantBom, crlf: wantCrlf };
}

export function extractTargetFilePath(toolName, args, fallbackCwd = '') {
  if (!args || typeof args !== 'object') return '';
  const raw = args.path || args.file_path || args.filePath || args.targetFile || args.TargetFile || args.FilePath || args.file || '';
  const clean = String(raw || '').trim();
  if (!clean) return '';
  if (isAbsolute(clean)) return resolve(clean);
  if (fallbackCwd) return resolve(fallbackCwd, clean);
  return resolve(clean);
}

// ============================================================================
// P-02: Search Guard for Large 1C XML Dumps + Fast 1C Workspace Detection
// ============================================================================

const rootScaleCache = new Map();
const onecWorkspaceCache = new Map();
const UNIQUE_1C_META_DIRS = new Set([
  'CommonModules',
  'InformationRegisters',
  'AccumulationRegisters',
  'AccountingRegisters',
  'CalculationRegisters',
  'DataProcessors',
  'CommonForms',
  'ExchangePlans',
  'ChartsOfCharacteristicTypes',
  'BusinessProcesses',
  'EventSubscriptions',
  'ScheduledJobs',
]);

function readFileHeadUtf8(filePath, maxBytes = 512) {
  let fd = null;
  try {
    fd = openSync(filePath, 'r');
    const buf = Buffer.allocUnsafe(maxBytes);
    const n = readSync(fd, buf, 0, maxBytes, 0);
    return buf.subarray(0, n).toString('utf8');
  } catch {
    return '';
  } finally {
    if (fd !== null) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function classifyDirEnt(parentDir, ent) {
  if (ent.isFile()) return 'file';
  if (ent.isDirectory()) return 'dir';
  if (ent.isSymbolicLink()) {
    try {
      const st = statSync(join(parentDir, ent.name));
      if (st.isFile()) return 'file';
      if (st.isDirectory()) return 'dir';
    } catch {
      return 'other';
    }
  }
  return 'other';
}

/**
 * Fast, bounded, cached check whether a directory is a 1C:Enterprise workspace
 * (Configuration.xml / ConfigDumpInfo.xml / EDT Configuration.mdo / .v8-project.json /
 *  CFE extension dirs / shallow .bsl/.os or 1C MetaDataObject XML).
 * Rejects filesystem roots and home directory; caps directory iteration to avoid blocking.
 */
export function detectOnecWorkspace(rootDir, options = {}) {
  const cleanRoot = String(rootDir || '').trim();
  if (!cleanRoot || !existsSync(cleanRoot)) {
    return false;
  }
  let absRoot = '';
  try {
    absRoot = resolve(cleanRoot);
    if (!statSync(absRoot).isDirectory()) return false;
  } catch {
    return false;
  }
  const cacheKey = process.platform === 'win32' ? absRoot.toLowerCase() : absRoot;
  const parsedRoot = parsePath(absRoot);
  if (parsedRoot.root === absRoot) return false;
  try {
    const homeAbs = resolve(homedir());
    const homeNorm = process.platform === 'win32' ? homeAbs.toLowerCase() : homeAbs;
    if (cacheKey === homeNorm) return false;
  } catch {
    // ignore homedir lookup failure
  }

  const now = Date.now();
  const ttlMs = Number(options.cacheTtlMs ?? 15000);
  const cached = onecWorkspaceCache.get(cacheKey);
  if (cached && !options.force && (now - cached.at) < ttlMs) {
    return cached.is1c;
  }

  let is1c = false;
  try {
    const configCandidates = [
      join(absRoot, '.v8-project.json'),
      join(absRoot, 'Configuration.xml'),
      join(absRoot, 'ConfigDumpInfo.xml'),
      join(absRoot, 'src', 'Configuration.xml'),
      join(absRoot, 'src', 'ConfigDumpInfo.xml'),
      join(absRoot, 'src', 'Configuration', 'Configuration.mdo'),
      join(absRoot, 'cf', 'Configuration.xml'),
      join(absRoot, 'src', 'cf', 'Configuration.xml'),
      join(absRoot, 'conf', 'Configuration.xml'),
      join(absRoot, 'configuration', 'Configuration.xml'),
      join(absRoot, 'src', 'configuration', 'Configuration.xml'),
    ];
    if (configCandidates.some((p) => existsSync(p))) {
      is1c = true;
    }

    if (!is1c) {
      for (const extParent of [join(absRoot, 'extensions'), join(absRoot, 'cfe'), join(absRoot, 'src', 'cfe')]) {
        if (!existsSync(extParent)) continue;
        let dirHandle = null;
        try {
          dirHandle = opendirSync(extParent);
          let count = 0;
          let ent;
          while ((ent = dirHandle.readSync()) !== null && count < 100) {
            count += 1;
            if (classifyDirEnt(extParent, ent) !== 'dir') continue;
            const sub = join(extParent, ent.name);
            if (existsSync(join(sub, 'Configuration.xml')) || existsSync(join(sub, 'ConfigDumpInfo.xml'))) {
              is1c = true;
              break;
            }
          }
        } catch {
          // ignore unreadable dir
        } finally {
          if (dirHandle) {
            try { dirHandle.closeSync(); } catch { /* ignore */ }
          }
        }
        if (is1c) break;
      }
    }

    if (!is1c) {
      const dirsToCheck = [absRoot, join(absRoot, 'src'), join(absRoot, 'Ext')];
      const topMetaSet = new Set(METADATA_TOP_DIRS);
      for (const dir of dirsToCheck) {
        if (!existsSync(dir)) continue;
        let dirHandle = null;
        try {
          dirHandle = opendirSync(dir);
          let count = 0;
          let xmlProbed = 0;
          let metaDirCount = 0;
          let hasUnique1cMetaDir = false;
          let ent;
          while ((ent = dirHandle.readSync()) !== null && count < 400) {
            count += 1;
            const kind = classifyDirEnt(dir, ent);
            if (kind === 'file') {
              const low = ent.name.toLowerCase();
              if (low.endsWith('.bsl') || low.endsWith('.os')) {
                is1c = true;
                break;
              }
              if (low.endsWith('.xml') && xmlProbed < 10) {
                xmlProbed += 1;
                const head = readFileHeadUtf8(join(dir, ent.name), 512);
                if (/<MetaDataObject\b|v8\.1c\.ru|<DataCompositionSchema\b/i.test(head)) {
                  is1c = true;
                  break;
                }
              }
            } else if (kind === 'dir') {
              if (topMetaSet.has(ent.name)) metaDirCount += 1;
              if (UNIQUE_1C_META_DIRS.has(ent.name)) hasUnique1cMetaDir = true;
            }
          }
          if (!is1c && hasUnique1cMetaDir && metaDirCount >= 2) {
            is1c = true;
          }
        } catch {
          // ignore unreadable dir
        } finally {
          if (dirHandle) {
            try { dirHandle.closeSync(); } catch { /* ignore */ }
          }
        }
        if (is1c) break;
      }
    }
  } catch {
    is1c = false;
  }

  onecWorkspaceCache.set(cacheKey, { at: now, is1c });
  if (onecWorkspaceCache.size > 200) {
    const oldestKey = onecWorkspaceCache.keys().next().value;
    if (oldestKey) onecWorkspaceCache.delete(oldestKey);
  }
  return is1c;
}

export function probeLarge1cRootScale(rootDir, options = {}) {
  const cleanRoot = String(rootDir || '').trim();
  if (!cleanRoot || !existsSync(cleanRoot)) {
    return { isLarge1cDump: false, isLarge: false, configRoot: '', metadataObjectCount: 0, estimatedFiles: 0, reason: 'missing' };
  }
  const absRoot = resolve(cleanRoot);
  const now = Date.now();
  const ttlMs = Number(options.cacheTtlMs ?? 60000);
  const cached = rootScaleCache.get(absRoot);
  if (cached && !options.force && (now - cached.at) < ttlMs) {
    return cached.result;
  }

  const candidates = [absRoot, join(absRoot, 'src'), join(absRoot, 'cf'), join(absRoot, 'src', 'cf')];
  const configRoot = candidates.find((c) => existsSync(join(c, 'Configuration.xml'))) || '';
  if (!configRoot) {
    const res = {
      isLarge1cDump: false,
      isLarge: false,
      configRoot: '',
      metadataObjectCount: 0,
      estimatedFiles: 0,
      reason: 'no_configuration_xml',
    };
    rootScaleCache.set(absRoot, { at: now, result: res });
    return res;
  }

  // Fast bounded count: count entries in top metadata directories (never deep-recurse!)
  let metadataObjectCount = 0;
  let estimatedFiles = 0;
  for (const dirName of METADATA_TOP_DIRS) {
    const dirPath = join(configRoot, dirName);
    if (!existsSync(dirPath)) continue;
    try {
      const ents = readdirSync(dirPath, { withFileTypes: true });
      const xmlFiles = ents.filter((e) => e.isFile() && e.name.toLowerCase().endsWith('.xml')).length;
      const subDirs = ents.filter((e) => e.isDirectory()).length;
      metadataObjectCount += Math.max(xmlFiles, subDirs);
      // Average 1C metadata object expands to ~6-10 files (XML + Ext + Forms + Templates + BSL)
      estimatedFiles += xmlFiles + (subDirs * 8);
    } catch {
      // ignore unreadable subdir
    }
  }

  const objectThreshold = Number(options.objectThreshold ?? 1200);
  const fileEstimateThreshold = Number(options.fileEstimateThreshold ?? 10000);
  const isLarge1cDump = metadataObjectCount >= objectThreshold || estimatedFiles >= fileEstimateThreshold;

  const result = {
    isLarge1cDump,
    isLarge: isLarge1cDump,
    configRoot,
    metadataObjectCount,
    estimatedFiles,
    reason: isLarge1cDump ? 'large_1c_xml_dump' : 'small_config',
  };
  rootScaleCache.set(absRoot, { at: now, result });
  return result;
}

const RECURSIVE_SHELL_PATTERNS = [
  /\b(?:Get-ChildItem|gci|ls|dir)\b[^\n|;&]*(?:-Recurse\b|-r\b|\/s\b)/i,
  /\bfind\s+(?:\.|\/|['"]?[A-Za-z]:\\|\S+\s+-name)/i,
  /\bls\s+-[a-zA-Z]*R\b/,
  /\btree\s+(?:\/f\b|\.)/i,
];

export function evaluateSearchGuard(toolName, args, workspaceRoot, scaleOverride = null) {
  const name = String(toolName || '').toLowerCase();
  if (!GLOB_TOOL_NAMES.has(name) && !SHELL_TOOL_NAMES.has(name)) {
    return { blocked: false, block: false };
  }
  const scale = scaleOverride || probeLarge1cRootScale(workspaceRoot);
  const isLarge = Boolean(scale?.isLarge1cDump ?? scale?.isLarge);
  if (!isLarge) return { blocked: false, block: false };

  const objCount = Number(scale?.metadataObjectCount || 0);
  const estFiles = Number(scale?.estimatedFiles || 0);

  if (GLOB_TOOL_NAMES.has(name)) {
    const rawPath = String(args?.path || args?.SearchDirectory || args?.directory || args?.cwd || '').trim();
    const rawPattern = String(args?.pattern || args?.Pattern || args?.glob || '').trim();
    const isRootTarget = !rawPath
      || rawPath === '.'
      || rawPath === './'
      || resolve(workspaceRoot || '.', rawPath).toLowerCase() === resolve(workspaceRoot || '.').toLowerCase()
      || (scale.configRoot && resolve(workspaceRoot || '.', rawPath).toLowerCase() === resolve(scale.configRoot).toLowerCase());
    const hasNarrowSubdirInPattern = /^(?:src\/)?(?:Catalogs|Documents|CommonModules|InformationRegisters|AccumulationRegisters|DataProcessors|Reports|Enums|Subsystems|Roles|CommonForms|HTTPServices|WebServices)\//i.test(rawPattern.replace(/\\/g, '/'));
    if (isRootTarget && !hasNarrowSubdirInPattern) {
      return {
        blocked: true,
        block: true,
        reason: [
          `[Search Guard 1С] Заблокирован полный обход glob по корню крупной выгрузки 1С (~${objCount} объектов метаданных, ~${estFiles} файлов).`,
          'Полный обход корня зависает на минуты. Используй вместо этого:',
          '1) MCP onec_lite: `mcp__onec_lite__find_objects`, `mcp__onec_lite__fts_search`, `mcp__onec_lite__list_modules`;',
          '2) Или укажи конкретный подкаталог в `path` (например, `CommonModules`, `Documents/ЗаказКлиента`, `Catalogs`).',
        ].join('\n'),
      };
    }
  }

  if (SHELL_TOOL_NAMES.has(name)) {
    const cmd = String(args?.command || args?.CommandLine || args?.cmd || args?.script || '').trim();
    if (!cmd) return { blocked: false, block: false };
    const isRecursiveScan = RECURSIVE_SHELL_PATTERNS.some((rx) => rx.test(cmd));
    if (!isRecursiveScan) return { blocked: false, block: false };
    const narrowsToMetadataSubdir = /(?:Catalogs|Documents|CommonModules|InformationRegisters|AccumulationRegisters|DataProcessors|Reports|Enums|Subsystems|Roles|CommonForms|HTTPServices|WebServices)[\\/]/i.test(cmd);
    if (!narrowsToMetadataSubdir) {
      return {
        blocked: true,
        block: true,
        reason: [
          `[Search Guard 1С] Заблокирован рекурсивный обход корня крупной выгрузки 1С в shell (~${objCount} объектов метаданных).`,
          'Используй MCP `onec_lite` (`fts_search`, `find_objects`, `read_module`) или ограничь команду конкретным подкаталогом (`CommonModules/...`, `Documents/...`).',
        ].join('\n'),
      };
    }
  }

  return { blocked: false, block: false };
}

// ============================================================================
// P-05: Support Guard (Ext/ParentConfigurations.bin) — clean-room v6 structural parser
// ============================================================================

const supportMapCache = new Map();
const SUPPORT_MAP_CACHE_MAX = 4;
const SUPPORT_BIN_MAX_INFLATE = 32 * 1024 * 1024;
const UUID_EXACT_RX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function safeStr(v) {
  return typeof v === 'string' ? v : '';
}

/**
 * Strip Windows NTFS Alternate Data Stream suffix (e.g. `Ext/Rights.xml::$DATA` -> `Ext/Rights.xml`)
 * strictly within the final path segment, preserving drive letters and `\\?\C:\...`.
 */
export function stripNtfsAdsSuffix(rawPath) {
  const s = safeStr(rawPath).trim();
  if (!s) return '';
  const lastSep = Math.max(s.lastIndexOf('/'), s.lastIndexOf('\\'));
  const searchFrom = lastSep >= 0
    ? lastSep + 1
    : (s.length >= 2 && s[1] === ':' ? 2 : 0);
  const colonIdx = s.indexOf(':', searchFrom);
  if (colonIdx === -1) return s;
  return s.slice(0, colonIdx);
}

export function getSupportMapCacheSize() {
  return supportMapCache.size;
}

function setSupportMapCacheEntry(key, value) {
  if (supportMapCache.has(key)) {
    supportMapCache.delete(key);
  }
  while (supportMapCache.size >= SUPPORT_MAP_CACHE_MAX) {
    const oldestKey = supportMapCache.keys().next().value;
    supportMapCache.delete(oldestKey);
  }
  supportMapCache.set(key, value);
}

/**
 * Structural tokenizer for 1C ParentConfigurations.bin v6 bracketed format:
 *   {6,<G>,<K>,<parentUuid>,<flag>,<cfgUuid>,"<ver>","<vendor>","<name>",<objCount>,<f1>,<f2>,<objUuid>,<parentObjUuid>,...}
 * Handles escaped quotes `""` inside strings and inter-section integers (`0,0`) in multi-section (K >= 2) files.
 */
function parseParentConfigurationsV6Structural(cleanStr) {
  const len = cleanStr.length;
  let pos = 0;
  const skipWs = () => {
    while (pos < len && cleanStr.charCodeAt(pos) <= 32) pos += 1;
  };
  const readToken = () => {
    skipWs();
    if (pos >= len) return null;
    const ch = cleanStr[pos];
    if (ch === '{' || ch === '}' || ch === ',') {
      pos += 1;
      return { kind: 'punct', value: ch };
    }
    if (ch === '"') {
      pos += 1;
      let val = '';
      while (pos < len) {
        if (cleanStr[pos] === '"') {
          if (pos + 1 < len && cleanStr[pos + 1] === '"') {
            val += '"';
            pos += 2;
            continue;
          }
          pos += 1;
          return { kind: 'string', value: val };
        }
        val += cleanStr[pos];
        pos += 1;
      }
      return null; // unterminated string
    }
    const start = pos;
    while (pos < len) {
      const c = cleanStr[pos];
      if (c === ',' || c === '}' || c === '{' || cleanStr.charCodeAt(pos) <= 32) break;
      pos += 1;
    }
    return { kind: 'atom', value: cleanStr.slice(start, pos) };
  };

  const expectComma = () => {
    const t = readToken();
    return Boolean(t && t.kind === 'punct' && t.value === ',');
  };

  const openBrace = readToken();
  if (!openBrace || openBrace.kind !== 'punct' || openBrace.value !== '{') return null;
  const versionTok = readToken();
  if (!versionTok || versionTok.kind !== 'atom' || versionTok.value !== '6') return null;
  if (!expectComma()) return null;
  const gTok = readToken();
  if (!gTok || gTok.kind !== 'atom' || !/^\d+$/.test(gTok.value)) return null;
  if (!expectComma()) return null;
  const kTok = readToken();
  if (!kTok || kTok.kind !== 'atom' || !/^\d+$/.test(kTok.value)) return null;

  const globalFlag = Number(gTok.value);
  const sectionCount = Number(kTok.value);
  const supportByUuid = new Map();
  let parsedEntries = 0;

  for (let s = 0; s < sectionCount; s += 1) {
    if (!expectComma()) return null;
    let parentUuid = readToken();
    // Multi-section (K >= 2) ParentConfigurations.bin files include inter-section integer fields (e.g. `0,0`)
    if (s > 0 && parentUuid && parentUuid.kind === 'atom' && /^\d+$/.test(parentUuid.value)) {
      let skipped = 0;
      while (skipped < 4 && parentUuid && parentUuid.kind === 'atom' && /^\d+$/.test(parentUuid.value)) {
        if (!expectComma()) return null;
        parentUuid = readToken();
        skipped += 1;
      }
    }
    if (!parentUuid || parentUuid.kind !== 'atom' || !UUID_EXACT_RX.test(parentUuid.value)) return null;
    if (!expectComma()) return null;
    const sectionFlag = readToken();
    if (!sectionFlag || sectionFlag.kind !== 'atom' || !/^\d+$/.test(sectionFlag.value)) return null;
    if (!expectComma()) return null;
    const cfgUuid = readToken();
    if (!cfgUuid || cfgUuid.kind !== 'atom' || !UUID_EXACT_RX.test(cfgUuid.value)) return null;
    if (!expectComma()) return null;
    const verStr = readToken();
    if (!verStr || verStr.kind !== 'string') return null;
    if (!expectComma()) return null;
    const vendorStr = readToken();
    if (!vendorStr || vendorStr.kind !== 'string') return null;
    if (!expectComma()) return null;
    const nameStr = readToken();
    if (!nameStr || nameStr.kind !== 'string') return null;
    if (!expectComma()) return null;
    const objCountTok = readToken();
    if (!objCountTok || objCountTok.kind !== 'atom' || !/^\d+$/.test(objCountTok.value)) return null;

    const objCount = Number(objCountTok.value);
    for (let i = 0; i < objCount; i += 1) {
      if (!expectComma()) return null;
      const f1 = readToken();
      if (!f1 || f1.kind !== 'atom' || !/^[012]$/.test(f1.value)) return null;
      if (!expectComma()) return null;
      const f2 = readToken();
      if (!f2 || f2.kind !== 'atom' || !/^\d+$/.test(f2.value)) return null;
      if (!expectComma()) return null;
      const objUuid = readToken();
      if (!objUuid || objUuid.kind !== 'atom' || !UUID_EXACT_RX.test(objUuid.value)) return null;
      if (!expectComma()) return null;
      const parentObjUuid = readToken();
      if (!parentObjUuid || parentObjUuid.kind !== 'atom' || !UUID_EXACT_RX.test(parentObjUuid.value)) return null;

      const mode = Number(f1.value);
      const uuid = objUuid.value.toLowerCase();
      // Strictest mode wins if multiple parent configs exist (0 = locked < 1 < 2)
      if (!supportByUuid.has(uuid) || mode < supportByUuid.get(uuid)) {
        supportByUuid.set(uuid, mode);
      }
      parsedEntries += 1;
    }
  }

  return {
    globalLocked: globalFlag === 1,
    globalFlag,
    sectionCount,
    supportByUuid,
    format: 'v6',
    parsedEntries,
  };
}

function parseParentConfigurationsTextStructured(text) {
  const str = safeStr(text).replace(/^\uFEFF/, '');
  if (!str.trim()) {
    return {
      globalLocked: false,
      globalFlag: 0,
      sectionCount: 0,
      supportByUuid: new Map(),
      format: 'unknown',
      parsedEntries: 0,
    };
  }

  // 1. Real 1C v6 structural format: {6,<G>,<K>,...}
  if (/^\s*\{\s*6\s*,\s*\d+\s*,\s*\d+\s*[,}]/.test(str)) {
    const v6 = parseParentConfigurationsV6Structural(str);
    if (v6) return v6;
  }

  // 2. Legacy fallback: {0,UUID,...} / {UUID,0,...}
  const supportByUuid = new Map();
  const uuidModeRx = /\{\s*([012])\s*,\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/gi;
  let m;
  while ((m = uuidModeRx.exec(str)) !== null) {
    const mode = Number(m[1]);
    const uuid = m[2].toLowerCase();
    if (!supportByUuid.has(uuid) || mode < supportByUuid.get(uuid)) {
      supportByUuid.set(uuid, mode);
    }
  }

  const modeAfterUuidRx = /\{\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\s*,\s*([012])\b/gi;
  while ((m = modeAfterUuidRx.exec(str)) !== null) {
    const uuid = m[1].toLowerCase();
    const mode = Number(m[2]);
    if (!supportByUuid.has(uuid) || mode < supportByUuid.get(uuid)) {
      supportByUuid.set(uuid, mode);
    }
  }

  if (supportByUuid.size > 0) {
    return {
      globalLocked: false,
      globalFlag: 0,
      sectionCount: 0,
      supportByUuid,
      format: 'legacy',
      parsedEntries: supportByUuid.size,
    };
  }

  return {
    globalLocked: false,
    globalFlag: 0,
    sectionCount: 0,
    supportByUuid,
    format: 'unknown',
    parsedEntries: 0,
  };
}

/**
 * Parse 1C Ext/ParentConfigurations.bin (Buffer or UTF-8 string; raw-DEFLATE/zlib up to 32 MB).
 * Supports real v6 structural format `{6,<G>,<K>,...}` and legacy `{0,UUID}` format.
 */
export function parseParentConfigurationsBin(bufOrText) {
  let parsed;
  if (Buffer.isBuffer(bufOrText)) {
    parsed = parseParentConfigurationsTextStructured(bufOrText.toString('utf8'));
    if (parsed.format === 'unknown' && bufOrText.length > 4) {
      for (const fn of [inflateRawSync, inflateSync]) {
        try {
          const inflated = fn(bufOrText, { maxOutputLength: SUPPORT_BIN_MAX_INFLATE });
          const candidate = parseParentConfigurationsTextStructured(inflated.toString('utf8'));
          if (candidate.format !== 'unknown') {
            parsed = candidate;
            break;
          }
        } catch {
          // try next compression format
        }
      }
    }
  } else {
    parsed = parseParentConfigurationsTextStructured(String(bufOrText || ''));
  }

  const lockedUuids = new Set();
  for (const [uuid, mode] of parsed.supportByUuid.entries()) {
    if (mode === 0) lockedUuids.add(uuid);
  }
  return {
    ...parsed,
    hasLockMarkers: lockedUuids.size > 0 || parsed.globalLocked,
    lockedUuids,
    supportMap: parsed.supportByUuid,
  };
}

/**
 * Backward-compatible Map-only wrapper over `parseParentConfigurationsBin`.
 */
export function parseParentConfigurationsBinText(text) {
  return parseParentConfigurationsBin(text).supportByUuid;
}

function isExternalObjectManifestXml(xmlPath) {
  if (!xmlPath || !existsSync(xmlPath)) return false;
  try {
    const st = statSync(xmlPath);
    if (!st.isFile()) return false;
    const head = readFileSync(xmlPath, 'utf8').slice(0, 4096);
    return /<(?:ExternalDataProcessor|ExternalReport)(?:\s|>)/i.test(head);
  } catch {
    return false;
  }
}

/**
 * Checks whether `filePath` belongs to an autonomous external data processor/report
 * (`<ExternalDataProcessor>` / `<ExternalReport>`): either the manifest XML itself,
 * or a file inside its matching `<ObjectName>/` directory.
 */
export function isAutonomousExternalObjectPath(filePath) {
  const cleaned = stripNtfsAdsSuffix(filePath);
  if (!cleaned) return false;
  const absPath = resolve(cleaned);
  if (!absPath) return false;
  if (extname(absPath).toLowerCase() === '.xml' && isExternalObjectManifestXml(absPath)) {
    return true;
  }
  let cursor = dirname(absPath);
  for (let i = 0; i < 10; i += 1) {
    const dirName = basename(cursor);
    const parent = dirname(cursor);
    if (!parent || parent === cursor) break;
    if (dirName) {
      const siblingManifest = join(parent, `${dirName}.xml`);
      if (isExternalObjectManifestXml(siblingManifest)) {
        return true;
      }
    }
    if (existsSync(join(cursor, 'Configuration.xml'))) {
      return false;
    }
    cursor = parent;
  }
  return false;
}

export function findConfigRootForFile(filePath) {
  const cleaned = stripNtfsAdsSuffix(filePath);
  if (!cleaned) return '';
  const absPath = resolve(cleaned);
  if (extname(absPath).toLowerCase() === '.xml' && isExternalObjectManifestXml(absPath)) {
    return '';
  }
  let cursor = dirname(absPath);
  for (let i = 0; i < 10; i += 1) {
    if (existsSync(join(cursor, 'Configuration.xml')) || existsSync(join(cursor, 'src', 'Configuration', 'Configuration.mdo'))) {
      return cursor;
    }
    const dirName = basename(cursor);
    const parent = dirname(cursor);
    if (!parent || parent === cursor) break;
    // Stop climbing at autonomous ExternalDataProcessor / ExternalReport boundary
    if (dirName && isExternalObjectManifestXml(join(parent, `${dirName}.xml`))) {
      return '';
    }
    cursor = parent;
  }
  return '';
}

export function isCfeExtensionRoot(configRoot) {
  if (!configRoot) return false;
  const cfgXml = join(configRoot, 'Configuration.xml');
  if (!existsSync(cfgXml)) return false;
  try {
    const head = readFileSync(cfgXml, 'utf8').slice(0, 4096);
    return /<ConfigurationExtensionPurpose\b|<ObjectBelonging\b|<NamePrefix>/i.test(head);
  } catch {
    return false;
  }
}

export function extractObjectMetadataXmlForFile(configRoot, targetFilePath) {
  const rel = relative(configRoot, resolve(stripNtfsAdsSuffix(targetFilePath))).replace(/\\/g, '/');
  const parts = rel.split('/').filter(Boolean);
  if (parts.length < 2) return null;
  const collection = parts[0];
  let objName = parts[1];
  if (objName.toLowerCase().endsWith('.xml')) {
    objName = objName.slice(0, -4);
  }
  const objXmlPath = join(configRoot, collection, `${objName}.xml`);
  if (!existsSync(objXmlPath)) return null;
  try {
    const head = readFileSync(objXmlPath, 'utf8').slice(0, 4096);
    const uuidMatch = head.match(/<(?:Catalog|Document|CommonModule|InformationRegister|AccumulationRegister|AccountingRegister|CalculationRegister|DataProcessor|Report|Enum|ChartOfCharacteristicTypes|ChartOfAccounts|ChartOfCalculationTypes|ExchangePlan|BusinessProcess|Task|Constant|CommonForm|CommonCommand|CommonTemplate|Role|Subsystem|HTTPService|WebService|EventSubscription|ScheduledJob|FunctionalOption|DefinedType)\s+[^>]*uuid="([0-9a-f-]{36})"/i)
      || head.match(/\buuid="([0-9a-f-]{36})"/i);
    return {
      collection,
      objectName: objName,
      objectXmlPath: objXmlPath,
      uuid: uuidMatch ? uuidMatch[1].toLowerCase() : '',
    };
  } catch {
    return null;
  }
}

export function checkVendorSupportGuard(targetFilePath) {
  const cleaned = stripNtfsAdsSuffix(targetFilePath);
  if (!cleaned) return { protected: false, warn: false, isVendorObject: false, reason: 'no_config_root' };
  const absPath = resolve(cleaned);
  const configRoot = findConfigRootForFile(absPath);
  if (!configRoot) return { protected: false, warn: false, isVendorObject: false, reason: 'no_config_root' };
  if (isCfeExtensionRoot(configRoot)) {
    return { protected: false, warn: false, isVendorObject: false, reason: 'is_cfe_extension' };
  }

  const binPath = join(configRoot, 'Ext', 'ParentConfigurations.bin');
  if (!existsSync(binPath)) {
    return { protected: false, warn: false, isVendorObject: false, reason: 'no_parent_configurations_bin' };
  }

  let entry;
  try {
    const st = statSync(binPath);
    const cached = supportMapCache.get(binPath);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
      setSupportMapCacheEntry(binPath, cached);
      entry = cached;
    } else {
      const rawBuf = readFileSync(binPath);
      const parsed = parseParentConfigurationsBin(rawBuf);
      const parseWarning = st.size > 0 && parsed.format === 'unknown';
      entry = {
        mtimeMs: st.mtimeMs,
        size: st.size,
        map: parsed.supportByUuid,
        globalLocked: parsed.globalLocked,
        format: parsed.format,
        parseWarning,
      };
      setSupportMapCacheEntry(binPath, entry);
    }
  } catch {
    return { protected: false, warn: false, isVendorObject: false, reason: 'unreadable_parent_configurations' };
  }

  if (entry.parseWarning) {
    return {
      protected: false,
      warn: false,
      isVendorObject: false,
      parseWarning: true,
      globalLocked: false,
      reason: 'unparseable_parent_configurations',
      warning: `[Support Guard 1С] Не удалось разобрать «${binPath}» (неизвестный формат или превышен лимит 32 МБ). Проверьте режим поддержки объектов вручную.`,
    };
  }

  const supportMap = entry.map;
  const globalWarning = entry.globalLocked
    ? '[Support Guard 1С] В ParentConfigurations.bin установлен глобальный флаг G=1 (возможно, вся конфигурация находится на замке поддержки поставщика). Проверьте режим поддержки в Конфигураторе перед правкой.'
    : '';

  if ((!supportMap || supportMap.size === 0) && !entry.globalLocked) {
    return { protected: false, warn: false, isVendorObject: false, reason: 'empty_support_map' };
  }

  const meta = extractObjectMetadataXmlForFile(configRoot, absPath);
  if (!meta?.uuid) {
    return {
      protected: false,
      warn: false,
      isVendorObject: false,
      globalLocked: Boolean(entry.globalLocked),
      ...(globalWarning ? { warning: globalWarning } : {}),
      reason: 'object_uuid_not_found',
    };
  }

  const mode = supportMap ? supportMap.get(meta.uuid) : undefined;
  if (mode === 0) {
    const msg = [
      `[Support Guard 1С] Объект «${meta.collection}.${meta.objectName}» (UUID ${meta.uuid}) находится на замке поддержки поставщика (ParentConfigurations.bin, режим 0 — не редактируется).`,
      'Прямая правка типового объекта нарушит поддержку и обновление конфигурации.',
      'Рекомендуется: вынести доработку в расширение конфигурации (CFE) через перехваты &Перед/&После/&Вместо или сначала осознанно снять замок поддержки в Конфигураторе.',
    ].join('\n');
    return {
      protected: true,
      warn: true,
      isVendorObject: true,
      mode: 0,
      globalLocked: Boolean(entry.globalLocked),
      object: `${meta.collection}.${meta.objectName}`,
      objectName: `${meta.collection}.${meta.objectName}`,
      uuid: meta.uuid,
      reason: msg,
      message: msg,
    };
  }
  return {
    protected: false,
    warn: false,
    isVendorObject: false,
    mode: mode ?? null,
    globalLocked: Boolean(entry.globalLocked),
    ...(globalWarning ? { warning: globalWarning } : {}),
    object: `${meta.collection}.${meta.objectName}`,
    objectName: `${meta.collection}.${meta.objectName}`,
    uuid: meta.uuid,
  };
}

export function check1cXmlSourceIntegrity(sourceDir, { maxFiles = 20000 } = {}) {
  const root = resolve(String(sourceDir || ''));
  if (!existsSync(root)) return { ok: false, error: `Directory not found: ${root}`, duplicates: [] };

  const seenUuids = new Map();
  const duplicates = [];
  let scanned = 0;
  const stack = [root];
  while (stack.length > 0 && scanned < maxFiles) {
    const dir = stack.pop();
    let entries = [];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (ent.name === '.git' || ent.name === 'node_modules') continue;
      const full = join(dir, ent.name);
      if (ent.isDirectory()) {
        stack.push(full);
      } else if (ent.name.toLowerCase().endsWith('.xml')) {
        scanned += 1;
        try {
          const head = readFileSync(full, 'utf8').slice(0, 4096);
          const m = head.match(/<(?:Catalog|Document|CommonModule|InformationRegister|AccumulationRegister|DataProcessor|Report|Enum|ChartOfAccounts|ChartOfCharacteristicTypes|BusinessProcess|Task|Role|Subsystem|StyleItem|ExchangePlan|ScheduledJob|Constant|DefinedType|EventSubscription|HTTPService|WebService|XDTOPackage)\b[^>]*\buuid\s*=\s*"([0-9a-f-]{36})"/i);
          if (m) {
            const uuid = m[1].toLowerCase();
            if (seenUuids.has(uuid)) {
              duplicates.push({ uuid, firstFile: seenUuids.get(uuid), duplicateFile: full });
            } else {
              seenUuids.set(uuid, full);
            }
          }
        } catch {
          // ignore unreadable xml
        }
      }
      if (scanned >= maxFiles) break;
    }
  }
  return {
    ok: duplicates.length === 0,
    scannedFiles: scanned,
    uniqueObjectUuids: seenUuids.size,
    duplicates,
  };
}

// ============================================================================
// P-04: Tool Loop Guard (full SHA-256 + FileRevertGuard + ToolRepeatGuard + active-jobs lenient mode)
// ============================================================================

const VOLATILE_RESULT_KEYS = new Set([
  'timestamp',
  'durationMs',
  'elapsedMs',
  'elapsedSec',
  'requestId',
  'generatedAt',
  'checkedAt',
  'startedAt',
  'finishedAt',
  'lastActivityAt',
  'pid',
]);

const BSL_METHOD_START_RE = /^\s*(?:(?:Асинх|Async)\s+)?(?:Процедура|Функция|Procedure|Function)\s+([A-Za-zА-Яа-яЁё_][A-Za-zА-Яа-яЁё0-9_]*)\s*\(/i;
const BSL_METHOD_END_RE = /^\s*(?:КонецПроцедуры|КонецФункции|EndProcedure|EndFunction)(?![A-Za-zА-Яа-яЁё0-9_])/i;

/**
 * Extract procedure/function names from BSL text using Cyrillic-safe boundaries.
 * Never dumps file bodies; returns at most `limit` unique method names.
 */
export function extractBslMethodNames(text, { limit = 5 } = {}) {
  const src = String(text || '').replace(/^\uFEFF/, '');
  if (!src) return [];
  const names = [];
  const seen = new Set();
  const lines = src.split(/\r?\n/);
  for (const line of lines) {
    if (BSL_METHOD_END_RE.test(line)) continue;
    const m = BSL_METHOD_START_RE.exec(line);
    if (m && m[1]) {
      const name = m[1];
      const key = name.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        names.push(name);
        if (names.length >= limit) break;
      }
    }
  }
  return names;
}

function normalizeTextForRevertHash(text) {
  return String(text ?? '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
}

export function hashNormalizedText(text) {
  return createHash('sha256').update(normalizeTextForRevertHash(text)).digest('hex');
}

function normalizePollingSummary(text) {
  return String(text || '')
    .replace(/\(\s*\d+\s*с(?=[,\s)])/gi, '(ELAPSED_SEC')
    .replace(/\bза\s+\d+\s*с\b/gi, 'за ELAPSED_SEC');
}

function canonicalJson(value, { stripVolatile = false, isPollingPayload = false } = {}, seen = new WeakSet()) {
  if (value === null || value === undefined) return 'null';
  const t = typeof value;
  if (t === 'boolean' || t === 'number' || t === 'string') return JSON.stringify(value);
  if (t === 'bigint') return JSON.stringify(String(value));
  if (t !== 'object') return JSON.stringify(String(value));
  if (seen.has(value)) return '"[Circular]"';
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return `[${value.map((item) => canonicalJson(item, { stripVolatile, isPollingPayload }, seen)).join(',')}]`;
    }
    const polling = isPollingPayload || Boolean(value.inProgress === true || value.status === 'in_progress');
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const k of keys) {
      if (stripVolatile && VOLATILE_RESULT_KEYS.has(k)) continue;
      let v = value[k];
      if (v === undefined || typeof v === 'function' || typeof v === 'symbol') continue;
      if (stripVolatile && polling && k === 'summary' && typeof v === 'string') {
        v = normalizePollingSummary(v);
      }
      parts.push(`${JSON.stringify(k)}:${canonicalJson(v, { stripVolatile, isPollingPayload: polling }, seen)}`);
    }
    return `{${parts.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

function normalizeStructuredTextForHash(text) {
  const raw = String(text || '');
  const trimmed = raw.trim();
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object') {
        return canonicalJson(parsed, { stripVolatile: true });
      }
    } catch {
      // not valid JSON — hash verbatim
    }
  }
  return raw;
}

function isPollingOrReadTool(toolName, args) {
  const lower = typeof toolName === 'string' ? toolName.toLowerCase() : '';
  if (!lower) return false;
  if (READ_TOOL_NAMES.has(lower)) return true;
  if (lower === 'onec_cr_repo_ops' || lower === 'onec_cr_sandbox_sync') {
    const rawOp = typeof args?.operation === 'string'
      ? args.operation
      : (typeof args?.action === 'string' ? args.action : '');
    const op = rawOp.toLowerCase();
    if (op === 'job_status' || op === 'status' || op === 'list_jobs' || op === 'logs') return true;
  }
  if (/status|poll|list_jobs|job_status/i.test(lower)) return true;
  return false;
}

function truncateUtf8Bytes(text, maxBytes) {
  const str = String(text || '');
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;
  let lo = 0;
  let hi = str.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (Buffer.byteLength(str.slice(0, mid), 'utf8') <= maxBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  return str.slice(0, lo);
}

export class ToolLoopTracker {
  #sessions = new Map();
  #fileHashHistory = new Map(); // sessionId -> Map<lowerPath, { hashes: string[], revertCount: number }>
  #threshold;

  constructor({ threshold = 3 } = {}) {
    this.#threshold = Math.max(2, Number(threshold) || 3);
  }

  static hashCall(toolName, args) {
    let serialized = '';
    try {
      serialized = canonicalJson(args ?? {});
    } catch {
      serialized = String(args ?? '');
    }
    return createHash('sha256').update(`${String(toolName || '')}::${serialized}`).digest('hex').slice(0, 20);
  }

  static hashResult(result) {
    const isErr = Boolean(result?.isError || result?.ok === false || result?.value?.ok === false);
    let text = '';
    if (result && typeof result === 'object' && result.value !== undefined) {
      try {
        text = typeof result.value === 'string'
          ? normalizeStructuredTextForHash(result.value)
          : canonicalJson(result.value, { stripVolatile: true });
      } catch {
        text = String(result.value ?? '');
      }
    } else if (Array.isArray(result?.content)) {
      text = result.content.map((c) => normalizeStructuredTextForHash(c?.text || '')).join('\n');
    } else if (typeof result?.error === 'string') {
      text = result.error;
    } else if (result?.error?.message) {
      text = String(result.error.message);
    } else if (result && typeof result === 'object') {
      try {
        text = canonicalJson(result, { stripVolatile: true });
      } catch {
        text = '';
      }
    } else {
      text = String(result ?? '');
    }
    return createHash('sha256').update(`${isErr ? 'ERR' : 'OK'}::${text}`).digest('hex').slice(0, 20);
  }

  #getSessionFiles(sessionId) {
    const sid = String(sessionId || 'default');
    if (!this.#fileHashHistory.has(sid)) {
      this.#fileHashHistory.set(sid, new Map());
    }
    return this.#fileHashHistory.get(sid);
  }

  #normFileKey(filePath) {
    const clean = String(filePath || '').trim();
    if (!clean) return '';
    try {
      return resolve(clean).toLowerCase();
    } catch {
      return clean.toLowerCase();
    }
  }

  recordFileWriteHash(sessionId, filePath, sha256) {
    const key = this.#normFileKey(filePath);
    const hash = String(sha256 || '').trim();
    if (!key || !hash) return null;
    const filesMap = this.#getSessionFiles(sessionId);
    let entry = filesMap.get(key);
    if (!entry) {
      entry = { hashes: [], revertCount: 0 };
      filesMap.set(key, entry);
    }
    const lastHash = entry.hashes.length > 0 ? entry.hashes[entry.hashes.length - 1] : '';
    if (lastHash === hash) {
      return entry; // no-op write of same content
    }
    if (entry.hashes.includes(hash)) {
      entry.revertCount += 1;
    } else {
      // Brand-new content C breaks oscillation and resets revert count
      entry.revertCount = 0;
    }
    entry.hashes.push(hash);
    if (entry.hashes.length > 20) {
      entry.hashes = entry.hashes.slice(-20);
    }
    return entry;
  }

  #computeProspectiveWriteSha(toolName, args, targetPath) {
    const lower = typeof toolName === 'string' ? toolName.toLowerCase() : '';
    if (lower === 'write' || lower === 'write_file' || lower === 'create_file') {
      const content = args?.content ?? args?.text ?? args?.CodeContent;
      if (typeof content === 'string') {
        return hashNormalizedText(content);
      }
    }
    if ((lower === 'edit' || lower === 'edit_file' || lower === 'replace_file_content') && targetPath && existsSync(targetPath)) {
      const oldStr = args?.old_string ?? args?.oldString ?? args?.oldText ?? args?.TargetContent;
      const newStr = args?.new_string ?? args?.newString ?? args?.newText ?? args?.ReplacementContent;
      if (typeof oldStr === 'string' && oldStr.length > 0 && typeof newStr === 'string') {
        try {
          const curNorm = normalizeTextForRevertHash(readFileSync(targetPath, 'utf8'));
          const oldNorm = normalizeTextForRevertHash(oldStr);
          const newNorm = normalizeTextForRevertHash(newStr);
          const idx = curNorm.indexOf(oldNorm);
          if (idx >= 0) {
            const next = (args?.replace_all || args?.AllowMultiple)
              ? curNorm.split(oldNorm).join(newNorm)
              : `${curNorm.slice(0, idx)}${newNorm}${curNorm.slice(idx + oldNorm.length)}`;
            return hashNormalizedText(next);
          }
        } catch {
          // ignore unreadable file
        }
      }
    }
    return '';
  }

  checkBeforeCall(sessionId, toolName, args, opts = {}) {
    const sid = String(sessionId || 'default');
    const lowerName = typeof toolName === 'string' ? toolName.toLowerCase() : '';
    const hasActiveBg = Boolean(opts?.hasActiveBackgroundJobs);

    // 1. FileRevertGuard: block reverting back to an already-seen hash after 3 reverts (allow brand-new content C)
    let deferredRevertWarn = null;
    if (WRITE_TOOL_NAMES.has(lowerName)) {
      const rawTarget = opts?.targetPath ?? args?.path ?? args?.file_path ?? args?.filePath ?? args?.TargetFile;
      const targetPath = typeof rawTarget === 'string' ? rawTarget.trim() : '';
      const key = this.#normFileKey(targetPath);
      if (key) {
        const entry = this.#fileHashHistory.get(sid)?.get(key);
        if (entry && entry.revertCount >= 3) {
          const prospectiveSha = (typeof opts?.prospectiveSha256 === 'string' ? opts.prospectiveSha256.trim() : '')
            || this.#computeProspectiveWriteSha(lowerName, args, targetPath);
          if (!prospectiveSha) {
            deferredRevertWarn = {
              blocked: false,
              warn: true,
              kind: 'file_revert_warn',
              count: entry.revertCount,
              reason: `[File Revert Guard] Файл «${basename(targetPath)}» уже откатывался ${entry.revertCount} раз(а); убедись, что патч вносит новое исправление, а не повторяет старую версию.`,
            };
          } else if (entry.hashes.includes(prospectiveSha)) {
            return {
              blocked: true,
              kind: 'file_revert',
              count: entry.revertCount,
              reason: `[File Revert Guard] Зафиксировано ${entry.revertCount} откатов содержимого файла «${basename(targetPath)}» (цикл A→B→A→B). Повторный возврат к старой версии заблокирован; напиши новое исправление или смени подход.`,
            };
          }
        }
      }
    }

    const st = this.#sessions.get(sid);
    if (!st) return deferredRevertWarn;
    const callHash = ToolLoopTracker.hashCall(toolName, args);

    // 2. Consecutive identical calls
    if (st.lastCallHash === callHash && st.consecutiveCount >= this.#threshold) {
      if (hasActiveBg && isPollingOrReadTool(toolName, args) && st.consecutiveCount < 10) {
        return {
          blocked: false,
          warn: true,
          kind: 'active_bg_poll',
          count: st.consecutiveCount,
          reason: `[Tool Loop Guard] В сессии выполняется фоновая задача 1С: повтор «${toolName}» (${st.consecutiveCount}x) пропущен в щадящем режиме.`,
        };
      }
      return {
        blocked: true,
        kind: 'consecutive_loop',
        count: st.consecutiveCount,
        reason: `[Tool Loop Guard] Зафиксировано зацикливание: инструмент «${toolName}» вызван с идентичными параметрами уже ${st.consecutiveCount} раза подряд с тем же результатом/ошибкой. Останови повторение, смени подход или уточни задачу у пользователя.`,
      };
    }

    // 3. ToolRepeatGuard: non-consecutive 2-step cycle A -> B -> A -> B -> next A without progress
    const hist = Array.isArray(st.history) ? st.history : [];
    if (hist.length >= 4) {
      const h1 = hist[hist.length - 4];
      const h2 = hist[hist.length - 3];
      const h3 = hist[hist.length - 2];
      const h4 = hist[hist.length - 1];
      if (
        h1.callHash === h3.callHash
        && h1.resultHash === h3.resultHash
        && h2.callHash === h4.callHash
        && h2.resultHash === h4.resultHash
        && h1.callHash !== h2.callHash
        && callHash === h1.callHash
      ) {
        if (hasActiveBg && isPollingOrReadTool(toolName, args)) {
          return {
            blocked: false,
            warn: true,
            kind: 'active_bg_poll',
            count: 2,
            reason: `[Tool Repeat Guard] Повторяющийся цикл опроса «${toolName}» при активной фоновой задаче 1С пропущен в щадящем режиме.`,
          };
        }
        return {
          blocked: true,
          kind: 'tool_repeat',
          count: 2,
          reason: `[Tool Repeat Guard] Зафиксирован цикл без прогресса (${h1.toolName} → ${h2.toolName} → ${h3.toolName} → ${h4.toolName}) с одинаковыми результатами. Смени стратегию или проверь причину.`,
        };
      }
    }

    return deferredRevertWarn;
  }

  recordResult(sessionId, toolName, args, result) {
    const sid = String(sessionId || 'default');
    const callHash = ToolLoopTracker.hashCall(toolName, args);
    const resultHash = ToolLoopTracker.hashResult(result);
    const isErr = Boolean(result?.isError || result?.ok === false || result?.value?.ok === false);
    const isRead = READ_TOOL_NAMES.has(String(toolName || '').toLowerCase());
    let st = this.#sessions.get(sid);
    if (!st) {
      st = {
        lastCallHash: '',
        lastResultHash: '',
        lastWasError: false,
        consecutiveCount: 0,
        history: [],
      };
      this.#sessions.set(sid, st);
    }

    if (st.lastCallHash === callHash && (st.lastResultHash === resultHash || (isErr && st.lastWasError))) {
      st.consecutiveCount += 1;
      st.lastWasError = isErr;
    } else {
      st.lastCallHash = callHash;
      st.lastResultHash = resultHash;
      st.lastWasError = isErr;
      st.consecutiveCount = 1;
    }

    st.history.push({ toolName: String(toolName || ''), callHash, resultHash, isErr, isRead });
    if (st.history.length > 8) {
      st.history = st.history.slice(-8);
    }
    return st;
  }

  /** Backwards-compatible helper for callers expecting `{ tripped, count, message }`. */
  record(sessionId, toolName, args, { failed = false, result = null } = {}) {
    const st = this.recordResult(sessionId, toolName, args, result ?? { isError: Boolean(failed) });
    if (st.consecutiveCount >= this.#threshold) {
      return {
        tripped: true,
        count: st.consecutiveCount,
        message: `[Tool Loop Guard] Зафиксировано зацикливание: инструмент «${toolName}» вызван с одинаковыми параметрами ${st.consecutiveCount} раз подряд${failed ? ' с ошибкой' : ''}. Измените подход или параметры.`,
      };
    }
    return { tripped: false, count: st.consecutiveCount };
  }

  onCompacted(sessionId) {
    const sid = String(sessionId || 'default');
    const st = this.#sessions.get(sid);
    if (!st) return;
    st.lastCallHash = '';
    st.lastResultHash = '';
    st.consecutiveCount = 0;
    st.history = st.history.filter((item) => !item.isRead);
  }

  onNewUserTurn(sessionId) {
    const sid = String(sessionId || 'default');
    const st = this.#sessions.get(sid);
    if (!st) return;
    st.lastCallHash = '';
    st.lastResultHash = '';
    st.consecutiveCount = 0;
    st.history = [];
  }

  reset(sessionId) {
    const sid = String(sessionId || 'default');
    this.#sessions.delete(sid);
    this.#fileHashHistory.delete(sid);
  }
}

// ============================================================================
// P-03: Post-Compact Context Restore Tracker (compact manifest <= 3.5 KB)
// ============================================================================

export class PostCompactTracker {
  #sessions = new Map();
  #maxFiles;
  #maxTotalBytes;

  constructor({ maxFiles = 8, maxTotalChars = 3500, maxBytes } = {}) {
    this.#maxFiles = maxFiles;
    this.#maxTotalBytes = Number(maxTotalChars ?? maxBytes ?? 3500);
  }

  #ensure(sessionId) {
    const key = String(sessionId || 'default');
    if (!this.#sessions.has(key)) {
      this.#sessions.set(key, {
        files: [], // [{ path, action, touchedAt, methods, verificationStatus }]
        skills: new Set(),
        needsRestore: false,
      });
    }
    return this.#sessions.get(key);
  }

  clearSession(sessionId) {
    this.#sessions.delete(String(sessionId || 'default'));
  }

  recordFile(sessionId, filePath, opts = {}) {
    const clean = String(filePath || '').trim();
    if (!clean) return;
    const abs = resolve(clean);
    const st = this.#ensure(sessionId);
    const prev = st.files.find((f) => f.path.toLowerCase() === abs.toLowerCase());
    const action = opts?.action === 'write' || prev?.action === 'write' ? 'write' : (opts?.action === 'read' ? 'read' : 'write');

    let nextMethods = Array.isArray(prev?.methods) ? [...prev.methods] : [];
    if (Array.isArray(opts?.methods) && opts.methods.length > 0) {
      for (const m of opts.methods) {
        const s = String(m || '').trim();
        if (s && !nextMethods.includes(s)) nextMethods.push(s);
      }
    } else if (typeof opts?.changedText === 'string' && opts.changedText.trim()) {
      for (const m of extractBslMethodNames(opts.changedText, { limit: 5 })) {
        if (!nextMethods.includes(m)) nextMethods.push(m);
      }
    }

    if (nextMethods.length === 0 && action === 'write' && BSL_EXTENSIONS.has(extname(abs).toLowerCase()) && existsSync(abs)) {
      try {
        const raw = readFileSync(abs, 'utf8');
        nextMethods = extractBslMethodNames(raw, { limit: 5 });
      } catch {
        // ignore unreadable file
      }
    }
    nextMethods = nextMethods.slice(0, 5);

    const entry = {
      path: abs,
      action,
      touchedAt: Date.now(),
      methods: nextMethods,
      verificationStatus: String(opts?.verificationStatus || prev?.verificationStatus || ''),
    };
    st.files = [
      entry,
      ...st.files.filter((f) => f.path.toLowerCase() !== abs.toLowerCase()),
    ].slice(0, this.#maxFiles);
  }

  /** Backwards-compatible alias for OSS callers. */
  trackRead(sessionId, filePath) {
    this.recordFile(sessionId, filePath, { action: 'read' });
  }

  recordSkill(sessionId, skillName) {
    const clean = String(skillName || '').trim();
    if (!clean) return;
    this.#ensure(sessionId).skills.add(clean);
  }

  markCompacted(sessionId) {
    const st = this.#ensure(sessionId);
    if (st.files.length > 0 || st.skills.size > 0) {
      st.needsRestore = true;
    }
  }

  consumeRestoreContext(sessionId) {
    const st = this.#sessions.get(String(sessionId || 'default'));
    if (!st || !st.needsRestore) return '';
    st.needsRestore = false;

    if (st.files.length === 0 && st.skills.size === 0) return '';

    const parts = ['=== Манифест рабочей сессии 1С после /compact ==='];
    if (st.skills.size > 0) {
      parts.push(`Навыки: ${[...st.skills].join(', ')}`);
    }
    if (st.files.length > 0) {
      parts.push('Изменённые/открытые файлы (дочитывай нужные диапазоны через read):');
      for (const item of st.files) {
        const tag = item.action === 'read' ? 'READ' : 'WRITE';
        const methodsPart = item.methods?.length > 0 ? ` (методы: ${item.methods.join(', ')})` : '';
        const statusPart = item.verificationStatus ? ` [${item.verificationStatus}]` : '';
        const line = `- [${tag}] ${item.path}${methodsPart}${statusPart}`;
        const candidate = `${parts.join('\n')}\n${line}`;
        if (Buffer.byteLength(candidate, 'utf8') > this.#maxTotalBytes) break;
        parts.push(line);
      }
    }

    return truncateUtf8Bytes(parts.join('\n'), this.#maxTotalBytes);
  }

  /** Backwards-compatible alias for OSS callers. */
  consumeRestoreBlock(sessionId) {
    return this.consumeRestoreContext(sessionId);
  }
}

// ============================================================================
// P-33: Dynamic Context-Triggered Rules Injector (built-in 1C + custom .md)
// ============================================================================

const MAX_CUSTOM_RULE_FILES = 64;
const MAX_CUSTOM_RULE_BYTES = 32 * 1024;
const DEFAULT_RULE_MAX_CHARS = 6000;
const DEFAULT_TURN_RULES_BUDGET = 10000;
const RULE_DISCOVERY_TTL_MS = 5000;

export const STREAM_RULE_SPECS = [
  {
    id: 'managed-forms',
    file: 'managed-forms.md',
    priority: 70,
    testPath: (p) => /(?:^|[\\/])Ext[\\/]Form\.xml$/i.test(p) || /[\\/]Forms[\\/].*\.bsl$/i.test(p) || /\.Форма\./i.test(p),
    testText: (t) => /УправляемаяФорма|ЭлементыФормы|Form\.xml|РеквизитФормыЗначение/i.test(t),
  },
  {
    id: 'extensions-cfe',
    file: 'extensions-cfe.md',
    priority: 70,
    testPath: (p) => /[\\/](?:cfe|extensions)[\\/]/i.test(p),
    testText: (t) => /&(?:Вместо|Перед|После|ИзменениеИКонтроль)\s*\(|ConfigurationExtensionPurpose|РасширениеКонфигурации/i.test(t),
  },
  {
    id: 'access-rights-rls',
    file: 'access-rights-rls.md',
    priority: 65,
    testPath: (p) => /[\\/]Roles[\\/]|Rights\.xml$/i.test(p) || /^Role\./i.test(p),
    testText: (t) => /ОграничениеДоступа|ПравоДоступа\s*\(|УстановитьПривилегированныйРежим|Rights\.xml|\bRLS\b/i.test(t),
  },
  {
    id: 'queries',
    file: 'queries.md',
    priority: 60,
    testPath: () => false,
    testText: (t) => /(?:^|[^A-Za-zА-Яа-яЁё0-9_])ВЫБРАТЬ(?:[^A-Za-zА-Яа-яЁё0-9_]|$)[\s\S]{0,200}(?:^|[^A-Za-zА-Яа-яЁё0-9_])ИЗ(?:[^A-Za-zА-Яа-яЁё0-9_]|$)|Запрос\.Текст\s*=|(?:^|[^A-Za-zА-Яа-яЁё0-9_])ПОМЕСТИТЬ(?:[^A-Za-zА-Яа-яЁё0-9_]|$)|(?:напиш|состав|сдела|подготов|провер|исправ|оптимиз|покаж|дай)[а-яё]*\s+(?:мне\s+)?(?:[а-яёa-z0-9_-]+\s+){0,2}запрос(?:ы|ов|а|у|ом|е|ах|ами)?(?:$|[^а-яёa-z0-9_])|запрос(?:ы|ов|а|у|ом)?\s+(?:1с|1c|к\s+бд|к\s+базе|по\s+(?:справочник|документ|регистр|таблиц)|для\s+(?:проверк|поиск|выборк|отбор|контрол)|на\s+(?:поиск|проверк|выборк))|(?:консол[ьяи]\s+запрос|язык[ауеом]?\s+запрос|текст[ауеом]?\s+запрос|временн[а-яё]+\s+таблиц|виртуальн[а-яё]+\s+таблиц|пакетн[а-яё]+\s+запрос)/i.test(t),
  },
  {
    id: 'transactions-and-locks',
    file: 'transactions-and-locks.md',
    priority: 65,
    testPath: () => false,
    testText: (t) => /НачатьТранзакцию|ЗафиксироватьТранзакцию|ОтменитьТранзакцию|БлокировкаДанных|УправлениеБлокировкамиДанных/i.test(t),
  },
  {
    id: 'metadata-xml',
    file: 'metadata-xml.md',
    priority: 55,
    testPath: (p) => {
      const s = String(p || '');
      if (!/\.xml$/i.test(s) || /(?:^|[\\/])Form\.xml$/i.test(s)) return false;
      return /(?:^|[\\/])(?:Configuration|ConfigDumpInfo|Rights|CommandInterface|Predefined|Template|DataCompositionSchema)\.xml$/i.test(s)
        || /(?:^|[\\/])Ext[\\/][^\\/]+\.xml$/i.test(s)
        || /(?:^|[\\/])(?:Catalogs|Documents|CommonModules|InformationRegisters|AccumulationRegisters|AccountingRegisters|CalculationRegisters|DataProcessors|Reports|Enums|Subsystems|Roles|CommonForms|CommonTemplates|ExchangePlans|ChartsOfCharacteristicTypes|ChartsOfAccounts|ChartsOfCalculationTypes|BusinessProcesses|Tasks|DocumentJournals|Constants|EventSubscriptions|ScheduledJobs|HTTPServices|WebServices|SessionParameters|FunctionalOptions|FilterCriteria|DefinedTypes|CommonAttributes|CommonCommands|CommandGroups|CommonPictures|StyleItems|Languages|XDTOPackages|WSReferences|DocumentNumerators|Sequences|SettingsStorages)[\\/].*\.xml$/i.test(s);
    },
    testText: (t) => /<MetaDataObject\b|<ChildObjects\b|v8\.1c\.ru/i.test(t),
  },
  {
    id: 'async-notify-signatures',
    file: 'async-notify-signatures.md',
    priority: 75,
    testPath: () => false,
    testText: (t) => /ОписаниеОповещения|NotifyDescription|ОповещениеПриЗакрытии|ВыполнитьОбработкуОповещения|Начать[А-ЯЁ][А-Яа-яЁё]{3,}|Показать[А-ЯЁ][А-Яа-яЁё]{3,}|Begin[A-Z][A-Za-z]{3,}|Show[A-Z][A-Za-z]{3,}/.test(t),
    inlineText: [
      'СТОП — проверка сигнатур асинхронных коллбэков 1С (`ОписаниеОповещения` / `Начать*` / `Показать*`):',
      '1. У РАЗНЫХ методов `Начать*` / `Показать*` разное число параметров коллбэка (1, 2 или 3 параметра + `ДополнительныеПараметры`). Несовпадение ловится ТОЛЬКО в рантайме ошибкой «В методе <Имя> количество параметров N. Ожидаемое количество - M».',
      '2. Перед записью обработчика `ОписаниеОповещения` ОБЯЗАТЕЛЬНО открой справку вызываемого метода платформы через `mcp__onec_lite__platform_search` → `platform_get_document` и сверь точный список параметров коллбэка (например: у `НачатьСозданиеКаталога` / `НачатьКопированиеФайла` / `НачатьПроверкуСуществованияФайла` / `НачатьПомещениеФайла` разный состав параметров).',
      '3. Обработчик `ОписаниеОповещения` обязан быть `Экспорт` (в модуле формы — `&НаКлиенте` + `Экспорт`). Если указан обработчик ошибок в 4-м/5-м параметре `ОписаниеОповещения`, проверь и его сигнатуру: `(ИнформацияОбОшибке, СтандартнаяОбработка, ДополнительныеПараметры)`.',
    ].join('\n'),
  },
  {
    id: 'bsl-style',
    file: 'bsl-style.md',
    priority: 40,
    testPath: (p) => /\.(?:bsl|os)$/i.test(p),
    testText: (t) => /(?:синтаксис[ауеом]?\s+(?:1с|1c|bsl|встроенн|запрос|платформ)|синтакс-помощник|встроенн[а-яё]+\s+язык|ОшибкаВоВремяВыполненияВстроенногоЯзыка|\bbsl(?:-?код|[- ]анализ|[- ]синтаксис)?\b|(?:напиш|исправ|провер|покаж)[а-яё]*\s+(?:[а-яёa-z0-9_-]+\s+){0,2}(?:код|процедур|функци|модул|обработк)[а-яё]*\s+(?:на\s+|для\s+|в\s+)?(?:1с|1c|bsl))/i.test(t),
  },
];

function stripYamlQuotes(raw) {
  const s = String(raw ?? '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

export function parseYamlInlineList(raw) {
  const inner = String(raw || '').trim().replace(/^\[/, '').replace(/\]$/, '');
  if (!inner.trim()) return [];
  const items = [];
  let cur = '';
  let quote = '';
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (quote) {
      if (ch === '\\' && i + 1 < inner.length) {
        cur += inner[i + 1];
        i += 1;
        continue;
      }
      if (ch === quote) quote = '';
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ',') {
      const cleaned = stripYamlQuotes(cur);
      if (cleaned) items.push(cleaned);
      cur = '';
    } else {
      cur += ch;
    }
  }
  const tail = stripYamlQuotes(cur);
  if (tail) items.push(tail);
  return items;
}

/**
 * Parse optional YAML frontmatter from a dynamic rule Markdown file.
 * Supports: id, title, description, paths/globs, keywords, tools, commands, always, priority, maxChars.
 */
export function parseRuleFrontmatter(markdownText) {
  const raw = String(markdownText || '').replace(/^\uFEFF/, '');
  const fmMatch = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(raw);
  if (!fmMatch) {
    return { hasFrontmatter: false, meta: {}, body: raw.trim() };
  }
  const fmLines = fmMatch[1].split(/\r?\n/);
  const body = raw.slice(fmMatch[0].length).trim();
  const meta = {};
  let currentListKey = '';

  for (const rawLine of fmLines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const listItemMatch = /^-\s+(.*)$/.exec(trimmed);
    if (listItemMatch && currentListKey) {
      const val = stripYamlQuotes(listItemMatch[1]);
      if (val) {
        if (!Array.isArray(meta[currentListKey])) meta[currentListKey] = [];
        meta[currentListKey].push(val);
      }
      continue;
    }
    const kvMatch = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/.exec(trimmed);
    if (!kvMatch) {
      currentListKey = '';
      continue;
    }
    const key = kvMatch[1].trim();
    const valRaw = kvMatch[2].trim();
    if (!valRaw) {
      meta[key] = [];
      currentListKey = key;
    } else if (valRaw.startsWith('[') && valRaw.endsWith(']')) {
      meta[key] = parseYamlInlineList(valRaw);
      currentListKey = '';
    } else {
      const cleanVal = stripYamlQuotes(valRaw);
      if (cleanVal === 'true') meta[key] = true;
      else if (cleanVal === 'false') meta[key] = false;
      else if (/^-?\d+$/.test(cleanVal)) meta[key] = Number(cleanVal);
      else meta[key] = cleanVal;
      currentListKey = '';
    }
  }
  return { hasFrontmatter: true, meta, body };
}

function globToRegex(globStr) {
  const norm = String(globStr || '').trim().replace(/\\/g, '/');
  if (!norm) return null;
  let re = '';
  for (let i = 0; i < norm.length; i += 1) {
    const ch = norm[i];
    if (ch === '*') {
      if (norm[i + 1] === '*') {
        if (norm[i + 2] === '/') {
          re += '(?:.*/)?';
          i += 2;
        } else {
          re += '.*';
          i += 1;
        }
      } else {
        re += '[^/]*';
      }
    } else if (ch === '?') {
      re += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      re += `\\${ch}`;
    } else {
      re += ch;
    }
  }
  const anchored = norm.startsWith('**/') || norm.startsWith('/') ? `^${re}$` : `(?:^|/)${re}$`;
  try {
    return new RegExp(anchored, 'i');
  } catch {
    return null;
  }
}

function compileRuleTextMatcher(rawPattern) {
  const s = String(rawPattern || '').trim();
  if (!s) return null;
  const rxLit = /^\/(.+)\/([gimsuy]*)$/.exec(s);
  if (rxLit) {
    const body = rxLit[1];
    // ReDoS safety guard: reject overly long or nested-quantifier user regexes
    if (body.length > 200 || /(\+|\*|\{\d+)[^)]*\)[\+\*\{]/.test(body)) {
      return null;
    }
    const flags = rxLit[2].includes('i') ? rxLit[2].replace(/g/g, '') : `${rxLit[2].replace(/g/g, '')}i`;
    try {
      const rx = new RegExp(body, flags);
      return (text) => rx.test(text);
    } catch {
      return null;
    }
  }
  const needle = s.toLowerCase();
  return (text) => text.toLowerCase().includes(needle);
}

function compileToolMatcher(rawTool) {
  const s = String(rawTool || '').trim();
  if (!s) return null;
  if (!s.includes('*') && !s.includes('?')) {
    const low = s.toLowerCase();
    return (name) => String(name || '').toLowerCase() === low;
  }
  const escaped = s.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  try {
    const rx = new RegExp(`^${escaped}$`, 'i');
    return (name) => rx.test(String(name || ''));
  } catch {
    return null;
  }
}

function toStringArray(v) {
  if (Array.isArray(v)) return v.map((x) => String(x || '').trim()).filter(Boolean);
  if (typeof v === 'string' && v.trim()) return [v.trim()];
  return [];
}

function collectMarkdownFilesBounded(dirPath, maxDepth = 2, limit = MAX_CUSTOM_RULE_FILES) {
  const out = [];
  const walk = (curDir, depth) => {
    if (out.length >= limit || depth > maxDepth || !curDir || !existsSync(curDir)) return;
    let ents = [];
    try {
      ents = readdirSync(curDir, { withFileTypes: true });
    } catch {
      return;
    }
    ents.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of ents) {
      if (out.length >= limit) break;
      const full = join(curDir, ent.name);
      if (ent.isDirectory()) {
        if (ent.name.startsWith('.') || ent.name === 'node_modules') continue;
        walk(full, depth + 1);
      } else if (ent.isFile() && ent.name.toLowerCase().endsWith('.md')) {
        if (ent.name.toLowerCase() === 'readme.md') continue;
        out.push(full);
      }
    }
  };
  walk(dirPath, 0);
  return out;
}

/**
 * Discover custom dynamic rules (.md with YAML frontmatter) from workspace standard folders
 * (.dsh/rules, .claude/rules, _context/rules, rules/project), teamRulesDir, and configured localRulesDir.
 */
export function discoverDynamicRules({ workspaceRoot = '', projectRoot = '', localRulesDir = '', teamRulesDir = '' } = {}) {
  const candidateDirs = [];
  const addRoot = (root) => {
    const clean = String(root || '').trim();
    if (!clean) return;
    candidateDirs.push(join(clean, '.dsh', 'rules'));
    candidateDirs.push(join(clean, '.claude', 'rules'));
    candidateDirs.push(join(clean, '_context', 'rules'));
    candidateDirs.push(join(clean, 'rules', 'project'));
  };
  addRoot(workspaceRoot);
  addRoot(projectRoot);
  if (String(teamRulesDir || '').trim()) {
    candidateDirs.push(String(teamRulesDir).trim());
  }
  if (String(localRulesDir || '').trim()) {
    candidateDirs.push(String(localRulesDir).trim());
  }

  const seenDirs = new Set();
  const activeDirs = [];
  const rulesById = new Map();

  for (const rawDir of candidateDirs) {
    const absDir = resolve(rawDir);
    const dirKey = absDir.toLowerCase();
    if (seenDirs.has(dirKey) || !existsSync(absDir)) continue;
    seenDirs.add(dirKey);
    activeDirs.push(absDir);

    const files = collectMarkdownFilesBounded(absDir, 2, MAX_CUSTOM_RULE_FILES);
    for (const filePath of files) {
      if (rulesById.size >= MAX_CUSTOM_RULE_FILES) break;
      try {
        const st = statSync(filePath);
        if (!st.isFile() || st.size === 0 || st.size > MAX_CUSTOM_RULE_BYTES) continue;
        const raw = readFileSync(filePath, 'utf8');
        const parsed = parseRuleFrontmatter(raw);
        if (!parsed.hasFrontmatter || !parsed.body) continue;

        const pathsRaw = [...toStringArray(parsed.meta.paths), ...toStringArray(parsed.meta.globs)];
        const keywordsRaw = toStringArray(parsed.meta.keywords);
        const toolsRaw = toStringArray(parsed.meta.tools);
        const commandsRaw = toStringArray(parsed.meta.commands);
        const always = parsed.meta.always === true;

        if (!always && pathsRaw.length === 0 && keywordsRaw.length === 0 && toolsRaw.length === 0 && commandsRaw.length === 0) {
          continue;
        }

        const relLabel = relative(absDir, filePath).replace(/\\/g, '/');
        const defaultId = relLabel.replace(/\.md$/i, '').replace(/[^a-zA-Z0-9а-яА-ЯёЁ_-]+/g, '-').toLowerCase();
        const id = String(parsed.meta.id || defaultId).trim().toLowerCase();
        if (!id) continue;

        const pathRegexes = pathsRaw.map(globToRegex).filter(Boolean);
        const keywordMatchers = keywordsRaw.map(compileRuleTextMatcher).filter(Boolean);
        const toolMatchers = toolsRaw.map(compileToolMatcher).filter(Boolean);
        const commandMatchers = commandsRaw.map(compileRuleTextMatcher).filter(Boolean);
        const priority = Number.isFinite(Number(parsed.meta.priority)) ? Number(parsed.meta.priority) : 60;
        const maxChars = Math.min(12000, Math.max(500, Number(parsed.meta.maxChars) || DEFAULT_RULE_MAX_CHARS));
        const bodyTrimmed = parsed.body.length > maxChars
          ? `${parsed.body.slice(0, maxChars)}\n... [правило обрезано]`
          : parsed.body;

        rulesById.set(id, {
          id,
          title: String(parsed.meta.title || relLabel),
          file: relLabel,
          fullPath: filePath,
          sourceDir: absDir,
          custom: true,
          always,
          priority,
          body: bodyTrimmed,
          triggers: {
            paths: pathsRaw,
            keywords: keywordsRaw,
            tools: toolsRaw,
            commands: commandsRaw,
          },
          matchesPath: (p, rootForRel = '') => {
            if (!p || pathRegexes.length === 0) return false;
            const normAbs = String(p).replace(/\\/g, '/');
            const normRel = rootForRel ? relative(rootForRel, p).replace(/\\/g, '/') : '';
            return pathRegexes.some((rx) => rx.test(normAbs) || (normRel && !normRel.startsWith('..') && rx.test(normRel)));
          },
          matchesText: (t) => Boolean(t && keywordMatchers.length > 0 && keywordMatchers.some((fn) => fn(t))),
          matchesTool: (tn) => Boolean(tn && toolMatchers.length > 0 && toolMatchers.some((fn) => fn(tn))),
          matchesCommand: (cmd) => Boolean(cmd && commandMatchers.length > 0 && commandMatchers.some((fn) => fn(cmd))),
        });
      } catch {
        // ignore unreadable or malformed custom rule file
      }
    }
  }

  return {
    dirs: activeDirs,
    rules: [...rulesById.values()].sort((a, b) => b.priority - a.priority || a.id.localeCompare(b.id)),
  };
}

const EDT_EXTENSIONS_MAP = new Map([
  ['.form', { category: 'form', skills: ['form-info', 'form-edit', 'form-add', 'form-validate'], editSkills: ['form-edit', 'form-add', 'form-compile'], ruleFile: 'managed-forms.md', label: 'EDT-форма (.form)' }],
  ['.rights', { category: 'rights', skills: ['role-info', 'role-edit', 'role-validate'], editSkills: ['role-edit', 'role-add', 'role-compile'], ruleFile: 'access-rights-rls.md', label: 'EDT-права роли (.rights)' }],
  ['.dcs', { category: 'template', skills: ['skd-info', 'skd-edit', 'skd-validate'], editSkills: ['skd-edit', 'skd-add', 'skd-compile'], ruleFile: 'metadata-xml.md', label: 'EDT-схема компоновки (.dcs)' }],
  ['.mdo', { category: 'config', skills: ['cf-info', 'cf-edit', 'cf-validate'], editSkills: ['cf-edit', 'cf-add', 'meta-edit'], ruleFile: 'metadata-xml.md', label: 'EDT-метаданные (.mdo)' }],
]);

const EDT_PATH_HINT_RX = /(?:^|[\\/])src[\\/](?:Configuration|Catalogs|Documents|CommonModules|DataProcessors|Reports|Roles|CommonForms|CommonTemplates|InformationRegisters|AccumulationRegisters|AccountingRegisters|CalculationRegisters|Enums|Subsystems|Constants|ExchangePlans|BusinessProcesses|Tasks|EventSubscriptions|ScheduledJobs|HTTPServices|WebServices)[\\/]/i;

const EDIT_SKILL_CATEGORY_MAP = new Map([
  ['form-edit', 'form'],
  ['form-add', 'form'],
  ['form-compile', 'form'],
  ['role-edit', 'rights'],
  ['role-add', 'rights'],
  ['role-compile', 'rights'],
  ['skd-edit', 'template'],
  ['skd-add', 'template'],
  ['skd-compile', 'template'],
  ['cf-edit', 'config'],
  ['cf-add', 'config'],
  ['meta-edit', 'config'],
]);

const EDIT_ONLY_TOOLS = new Set(['edit', 'edit_file', 'replace_file_content']);
const UUID_INLINE_RX = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
const VALUE_ONLY_ALLOWED_TAGS = new Set(['v8:content', 'content']);
const VALUE_ONLY_ALLOWED_PARENTS = new Set(['title', 'synonym', 'tooltip', 'extendedtooltip']);

function isEdtProjectContext(filePath, workspaceRoot = '') {
  const s = stripNtfsAdsSuffix(filePath);
  if (!s) return false;
  if (EDT_PATH_HINT_RX.test(s)) return true;
  const ws = safeStr(workspaceRoot).trim();
  if (ws && existsSync(join(ws, 'src', 'Configuration', 'Configuration.mdo'))) {
    return true;
  }
  let cursor = dirname(resolve(s));
  for (let i = 0; i < 8; i += 1) {
    if (
      existsSync(join(cursor, 'Configuration.mdo'))
      || existsSync(join(cursor, 'src', 'Configuration', 'Configuration.mdo'))
    ) {
      return true;
    }
    const parent = dirname(cursor);
    if (!parent || parent === cursor) break;
    cursor = parent;
  }
  return false;
}

/**
 * Classify a 1C metadata XML or EDT file for P-33 `metadataXmlGuard`.
 * Strips Windows NTFS ADS suffixes (e.g. `::$DATA`) before matching.
 * Returns `null` for non-1C files.
 */
export function classifyGuardedMetadataFile(filePath, rawOptions = {}) {
  const opts = rawOptions && typeof rawOptions === 'object' ? rawOptions : {};
  const workspaceRoot = safeStr(opts.workspaceRoot);
  const s = stripNtfsAdsSuffix(filePath);
  if (!s) return null;

  if (/(?:^|[\\/])Ext[\\/]Form\.xml$/i.test(s)) {
    return {
      category: 'form',
      skills: ['form-info', 'form-edit', 'form-add', 'form-validate'],
      editSkills: ['form-edit', 'form-add', 'form-compile'],
      ruleFile: 'managed-forms.md',
      label: 'Ext/Form.xml',
      isEdt: false,
    };
  }
  if (/(?:^|[\\/])Ext[\\/]Rights\.xml$/i.test(s)) {
    return {
      category: 'rights',
      skills: ['role-info', 'role-edit', 'role-validate'],
      editSkills: ['role-edit', 'role-add', 'role-compile'],
      ruleFile: 'access-rights-rls.md',
      label: 'Ext/Rights.xml',
      isEdt: false,
    };
  }
  if (/(?:^|[\\/])Ext[\\/]Template\.xml$/i.test(s)) {
    return {
      category: 'template',
      skills: ['skd-info', 'skd-edit', 'skd-validate'],
      editSkills: ['skd-edit', 'skd-add', 'skd-compile'],
      ruleFile: 'metadata-xml.md',
      label: 'Ext/Template.xml',
      isEdt: false,
    };
  }
  if (/(?:^|[\\/])(?:Configuration|ConfigDumpInfo)\.xml$/i.test(s)) {
    return {
      category: 'config',
      skills: ['cf-info', 'cf-edit', 'cf-validate'],
      editSkills: ['cf-edit', 'cf-add', 'meta-edit'],
      ruleFile: 'metadata-xml.md',
      label: basename(s),
      isEdt: false,
    };
  }

  const ext = extname(s).toLowerCase();
  const edtSpec = EDT_EXTENSIONS_MAP.get(ext);
  if (edtSpec && isEdtProjectContext(s, workspaceRoot)) {
    return {
      ...edtSpec,
      isEdt: true,
    };
  }
  return null;
}

/**
 * Strict value-only metadata XML edit check (blocks all bypass vectors):
 * - Always `false` in `deny` mode
 * - Always `false` for `Rights.xml` and ALL EDT files (`.mdo`, `.form`, `.rights`, `.dcs`)
 * - Always `false` for full writes or `replace_all: true`
 * - In `warn` mode for Form.xml / Template.xml / Configuration.xml, requires the exact edit
 *   to lie strictly inside a non-structural XML presentation text node `<v8:content>` inside
 *   `<Title>`, `<Synonym>`, `<ToolTip>`, or `<ExtendedTooltip>` without `<`/`>`/UUID/booleans/IDs.
 */
export function isValueOnlyMetadataEdit(toolName, args, rawOptions = {}) {
  const opts = rawOptions && typeof rawOptions === 'object' ? rawOptions : {};
  const mode = safeStr(opts.mode) || 'warn';
  const filePath = stripNtfsAdsSuffix(opts.filePath);
  const classification = opts.classification && typeof opts.classification === 'object' ? opts.classification : null;
  const fileText = typeof opts.fileText === 'string' ? opts.fileText : null;
  const workspaceRoot = safeStr(opts.workspaceRoot);

  if (mode === 'deny') return false;
  const lowerName = safeStr(toolName).trim().toLowerCase();
  if (!EDIT_ONLY_TOOLS.has(lowerName)) return false;

  const safeArgs = args && typeof args === 'object' ? args : {};
  if (safeArgs.replace_all === true || safeArgs.AllowMultiple === true) return false;

  const cls = classification || classifyGuardedMetadataFile(filePath, { workspaceRoot });
  if (!cls) return false;
  if (cls.isEdt === true) return false;
  if (cls.category === 'rights') return false;

  const oldStr = safeArgs.old_string ?? safeArgs.oldString ?? safeArgs.oldText ?? safeArgs.TargetContent;
  const newStr = safeArgs.new_string ?? safeArgs.newString ?? safeArgs.newText ?? safeArgs.ReplacementContent;
  if (typeof oldStr !== 'string' || typeof newStr !== 'string') return false;
  if (oldStr.length === 0 || oldStr.length > 300 || newStr.length > 300) return false;
  if (/[\r\n<>]/.test(oldStr) || /[\r\n<>]/.test(newStr)) return false;
  if (UUID_INLINE_RX.test(oldStr) || UUID_INLINE_RX.test(newStr)) return false;

  if (/^(?:true|false|\d+)$/i.test(oldStr.trim()) || /^(?:true|false|\d+)$/i.test(newStr.trim())) {
    return false;
  }

  let content = fileText;
  if (content === null && filePath && existsSync(filePath)) {
    try {
      const st = statSync(filePath);
      if (st.size <= 5 * 1024 * 1024) {
        content = readFileSync(filePath, 'utf8');
      }
    } catch {
      return false;
    }
  }
  if (typeof content !== 'string' || !content) return false;

  const idx = content.indexOf(oldStr);
  if (idx === -1) return false;
  if (content.indexOf(oldStr, idx + 1) !== -1) return false;

  let lastGt = -1;
  for (let i = idx - 1; i >= 0; i -= 1) {
    const ch = content[i];
    if (ch === '>') {
      lastGt = i;
      break;
    }
    if (ch === '<') return false;
  }
  if (lastGt === -1) return false;

  let nextLt = -1;
  for (let i = idx + oldStr.length; i < content.length; i += 1) {
    const ch = content[i];
    if (ch === '<') {
      nextLt = i;
      break;
    }
    if (ch === '>') return false;
  }
  if (nextLt === -1) return false;

  const fullNodeText = content.slice(lastGt + 1, nextLt);
  if (UUID_INLINE_RX.test(fullNodeText)) return false;

  const openLt = content.lastIndexOf('<', lastGt);
  if (openLt === -1) return false;
  const openTagRaw = content.slice(openLt + 1, lastGt).trim();
  if (!openTagRaw || openTagRaw.startsWith('/') || openTagRaw.startsWith('!') || openTagRaw.startsWith('?') || openTagRaw.endsWith('/')) {
    return false;
  }
  const tagName = openTagRaw.split(/[\s/>]/)[0].toLowerCase();
  if (!VALUE_ONLY_ALLOWED_TAGS.has(tagName)) {
    return false;
  }

  const lookback = content.slice(Math.max(0, openLt - 600), openLt);
  const tagRx = /<\s*(\/?)\s*([A-Za-z0-9_:-]+)(?:\s[^>]*)?(\/?)>/g;
  const openStack = [];
  let tm;
  while ((tm = tagRx.exec(lookback)) !== null) {
    const isClose = tm[1] === '/';
    const isSelfClose = tm[3] === '/';
    const tName = tm[2].toLowerCase();
    const localName = tName.includes(':') ? tName.split(':').pop() : tName;
    if (isSelfClose) continue;
    if (isClose) {
      for (let k = openStack.length - 1; k >= 0; k -= 1) {
        if (openStack[k] === localName) {
          openStack.length = k;
          break;
        }
      }
    } else {
      openStack.push(localName);
    }
  }
  return openStack.some((t) => VALUE_ONLY_ALLOWED_PARENTS.has(t));
}

export class StreamRulesEngine {
  #injectedBySession = new Map();
  #warnedCategoriesBySession = new Map();
  #usedEditSkillsBySession = new Map();
  #customCache = new Map();
  #rulesDir;

  constructor({ rulesDir = BUNDLED_RULES_DIR } = {}) {
    this.#rulesDir = rulesDir || BUNDLED_RULES_DIR;
  }

  setRulesDir(rulesDir) {
    if (rulesDir) this.#rulesDir = rulesDir;
  }

  clearSession(sessionId) {
    const sid = String(sessionId || 'default');
    this.#injectedBySession.delete(sid);
    this.#warnedCategoriesBySession.delete(sid);
    this.#usedEditSkillsBySession.delete(sid);
  }

  /**
   * Only real edit/add/compile skills unlock metadataXmlGuard categories.
   * Informational skills (`form-info`, `role-info`, `skd-info`, `cf-info`) do NOT unlock editing.
   */
  markSkillUsed(sessionId, skillName) {
    const sid = String(sessionId || 'default');
    const clean = String(skillName || '').trim().toLowerCase();
    const cat = EDIT_SKILL_CATEGORY_MAP.get(clean);
    if (!cat) return;
    let set = this.#usedEditSkillsBySession.get(sid);
    if (!set) {
      set = new Set();
      this.#usedEditSkillsBySession.set(sid, set);
    }
    set.add(cat);
  }

  /**
   * P-33: Evaluate metadata XML / EDT guard (`warn` | `deny` | `off`).
   * Works independently of `dynamicRules: false`.
   */
  evaluateMetadataXmlGuard(sessionId, toolName, args, filePath, { mode = 'warn', workspaceRoot = '' } = {}) {
    const effectiveMode = METADATA_XML_GUARD_MODES.has(mode) ? mode : 'warn';
    if (effectiveMode === 'off') return null;

    const sid = String(sessionId || 'default');
    const name = String(toolName || '').toLowerCase();
    if (!WRITE_TOOL_NAMES.has(name)) return null;

    const cls = classifyGuardedMetadataFile(filePath, { workspaceRoot });
    if (!cls) return null;

    if (this.#usedEditSkillsBySession.get(sid)?.has(cls.category)) {
      return null;
    }

    if (isValueOnlyMetadataEdit(name, args, { mode: effectiveMode, filePath, classification: cls, workspaceRoot })) {
      return null;
    }

    if (effectiveMode === 'warn') {
      let warned = this.#warnedCategoriesBySession.get(sid);
      if (warned?.has(cls.category)) {
        return null;
      }
      if (!warned) {
        warned = new Set();
        this.#warnedCategoriesBySession.set(sid, warned);
      }
      warned.add(cls.category);
    }

    const skillsList = cls.skills.map((s) => `\`${s}\``).join(', ');
    const editSkillsList = cls.editSkills.map((s) => `\`${s}\``).join(', ');
    const ruleText = cls.ruleFile ? this.readRuleFile(cls.ruleFile, 3000) : '';

    return {
      blocked: true,
      category: cls.category,
      mode: effectiveMode,
      reason: [
        `[Metadata XML Guard 1С (${effectiveMode})] Прямая ручная правка \`${cls.label}\` часто ломает структуру метаданных 1С (UUID, нумерацию ID, права, события).`,
        `Рекомендуется использовать навыки \`cc-1c-skills\`: ${skillsList}.`,
        effectiveMode === 'deny'
          ? `Режим \`deny\`: ручная правка заблокирована до вызова профильного edit-навыка (${editSkillsList}).`
          : 'Если ручная правка действительно необходима — повтори вызов, и он будет пропущен.',
        ruleText ? `\n--- Краткая памятка ${cls.ruleFile} ---\n${ruleText}` : '',
      ].filter(Boolean).join('\n'),
    };
  }

  /**
   * Backward-compatible wrapper for Form.xml soft steering (`warn` mode).
   */
  checkRawFormXmlSteering(sessionId, toolName, filePath) {
    return this.evaluateMetadataXmlGuard(sessionId, toolName, {}, filePath, { mode: 'warn' });
  }

  readRuleFile(fileName, maxChars = DEFAULT_RULE_MAX_CHARS) {
    const full = join(this.#rulesDir, fileName);
    if (!existsSync(full)) return '';
    try {
      const raw = readFileSync(full, 'utf8');
      const parsed = parseRuleFrontmatter(raw);
      const body = (parsed.body || raw).trim();
      return body.length > maxChars ? `${body.slice(0, maxChars)}\n... [правило обрезано]` : body;
    } catch {
      return '';
    }
  }

  getCustomRules({ workspaceRoot = '', projectRoot = '', localRulesDir = '', teamRulesDir = '', force = false } = {}) {
    const key = [
      String(workspaceRoot || '').toLowerCase(),
      String(projectRoot || '').toLowerCase(),
      String(localRulesDir || '').toLowerCase(),
      String(teamRulesDir || '').toLowerCase(),
    ].join('||');
    const now = Date.now();
    const cached = this.#customCache.get(key);
    if (cached && !force && (now - cached.at) < RULE_DISCOVERY_TTL_MS) {
      return cached.data;
    }
    const data = discoverDynamicRules({ workspaceRoot, projectRoot, localRulesDir, teamRulesDir });
    this.#customCache.set(key, { at: now, data });
    return data;
  }

  inspectCatalog({ workspaceRoot = '', projectRoot = '', localRulesDir = '', teamRulesDir = '' } = {}) {
    const custom = this.getCustomRules({ workspaceRoot, projectRoot, localRulesDir, teamRulesDir, force: true });
    return {
      builtinCount: STREAM_RULE_SPECS.length,
      builtinIds: STREAM_RULE_SPECS.map((s) => s.id),
      customCount: custom.rules.length,
      customDirs: custom.dirs,
      customIds: custom.rules.map((r) => r.id),
    };
  }

  collectMatchingRules(sessionId, {
    filePath = '',
    contentHint = '',
    promptText = '',
    toolName = '',
    commandText = '',
    workspaceRoot = '',
    projectRoot = '',
    localRulesDir = '',
    teamRulesDir = '',
    maxTotalChars = DEFAULT_TURN_RULES_BUDGET,
    includeBuiltin1c = true,
  } = {}) {
    const sid = String(sessionId || 'default');
    if (!this.#injectedBySession.has(sid)) {
      this.#injectedBySession.set(sid, new Set());
    }
    const injected = this.#injectedBySession.get(sid);
    const customDiscovered = this.getCustomRules({ workspaceRoot, projectRoot, localRulesDir, teamRulesDir });
    const customIds = new Set(customDiscovered.rules.map((r) => r.id));
    const combinedText = [promptText, contentHint, commandText].filter(Boolean).join('\n');
    const relRoot = workspaceRoot || projectRoot || '';

    const candidates = [];

    // 1. Custom dynamic rules (.dsh/rules, .claude/rules, _context/rules, rules/project, teamRulesDir, localRulesDir)
    for (const rule of customDiscovered.rules) {
      if (injected.has(rule.id)) continue;
      const hit = rule.always
        || (filePath && rule.matchesPath(filePath, relRoot))
        || (toolName && rule.matchesTool(toolName))
        || (commandText && rule.matchesCommand(commandText))
        || (combinedText && rule.matchesText(combinedText));
      if (hit) {
        candidates.push({
          id: rule.id,
          file: rule.file,
          custom: true,
          priority: rule.priority,
          text: `[Динамическое правило: ${rule.title}]\n${rule.body}`,
        });
      }
    }

    // 2. Built-in 1C engineering rules (only when 1C context is active; unless overridden by custom rule with same id)
    if (includeBuiltin1c) {
      for (const spec of STREAM_RULE_SPECS) {
        if (injected.has(spec.id) || customIds.has(spec.id)) continue;
        const hit = (filePath && spec.testPath(filePath)) || (combinedText && spec.testText(combinedText));
        if (hit) {
          const text = spec.inlineText ? String(spec.inlineText) : this.readRuleFile(spec.file);
          if (text) {
            candidates.push({
              id: spec.id,
              file: spec.file,
              custom: false,
              priority: spec.priority ?? 50,
              text: `[1С-правило: ${spec.file}]\n${text}`,
            });
          }
        }
      }
    }

    candidates.sort((a, b) => b.priority - a.priority || a.id.localeCompare(b.id));

    const matched = [];
    let usedChars = 0;
    for (const c of candidates) {
      if (matched.length > 0 && (usedChars + c.text.length) > maxTotalChars) {
        continue;
      }
      injected.add(c.id);
      matched.push({ id: c.id, file: c.file, custom: c.custom, text: c.text });
      usedChars += c.text.length;
    }
    return matched;
  }
}

// ============================================================================
// P-36a: Fast Pre-Write BSL Syntax Validation & Rust bsl-analyzer integration
// ============================================================================

export function validateBslSyntaxFast(bslSource) {
  const text = String(bslSource ?? '');
  const lines = text.split(/\r?\n/);
  const errors = [];
  const blockStack = [];
  let inMultilineString = false;
  let parenBalance = 0;
  let lastOpenParenLine = 0;

  const openers = [
    { rx: /^\s*(?:(?:Асинх|Async)\s+)?(?:Процедура|Procedure)\s+[A-Za-zА-Яа-яЁё_]/i, close: 'КонецПроцедуры', kind: 'procedure' },
    { rx: /^\s*(?:(?:Асинх|Async)\s+)?(?:Функция|Function)\s+[A-Za-zА-Яа-яЁё_]/i, close: 'КонецФункции', kind: 'function' },
    { rx: /^\s*(?:Если|If)(?![A-Za-zА-Яа-яЁё0-9_])/i, close: 'КонецЕсли', kind: 'if' },
    { rx: /^\s*(?:Для|For|Пока|While)(?![A-Za-zА-Яа-яЁё0-9_])/i, close: 'КонецЦикла', kind: 'loop' },
    { rx: /^\s*(?:Попытка|Try)(?![A-Za-zА-Яа-яЁё0-9_])/i, close: 'КонецПопытки', kind: 'try' },
  ];
  const closers = [
    { rx: /^\s*(?:КонецПроцедуры|EndProcedure)(?![A-Za-zА-Яа-яЁё0-9_])/i, inlineRx: /(?:^|[^A-Za-zА-Яа-яЁё0-9_])(?:КонецПроцедуры|EndProcedure)(?![A-Za-zА-Яа-яЁё0-9_])/i, kind: 'procedure' },
    { rx: /^\s*(?:КонецФункции|EndFunction)(?![A-Za-zА-Яа-яЁё0-9_])/i, inlineRx: /(?:^|[^A-Za-zА-Яа-яЁё0-9_])(?:КонецФункции|EndFunction)(?![A-Za-zА-Яа-яЁё0-9_])/i, kind: 'function' },
    { rx: /^\s*(?:КонецЕсли|EndIf)(?![A-Za-zА-Яа-яЁё0-9_])/i, inlineRx: /(?:^|[^A-Za-zА-Яа-яЁё0-9_])(?:КонецЕсли|EndIf)(?![A-Za-zА-Яа-яЁё0-9_])/i, kind: 'if' },
    { rx: /^\s*(?:КонецЦикла|EndDo)(?![A-Za-zА-Яа-яЁё0-9_])/i, inlineRx: /(?:^|[^A-Za-zА-Яа-яЁё0-9_])(?:КонецЦикла|EndDo)(?![A-Za-zА-Яа-яЁё0-9_])/i, kind: 'loop' },
    { rx: /^\s*(?:КонецПопытки|EndTry)(?![A-Za-zА-Яа-яЁё0-9_])/i, inlineRx: /(?:^|[^A-Za-zА-Яа-яЁё0-9_])(?:КонецПопытки|EndTry)(?![A-Za-zА-Яа-яЁё0-9_])/i, kind: 'try' },
  ];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineNo = idx + 1;
    const rawLine = lines[idx];
    const trimmed = rawLine.trim();

    if (!trimmed || trimmed.startsWith('//')) continue;
    let startCol = 0;
    let inStr = false;
    if (inMultilineString) {
      if (trimmed.startsWith('|')) {
        inStr = true;
        startCol = rawLine.indexOf('|') + 1;
      } else {
        errors.push({ line: lineNo, code: 'BSL_UNCLOSED_STRING', message: 'Незакрытый многострочный строковый литерал (ожидался символ «|»).' });
        inMultilineString = false;
      }
    }

    let codeOnly = '';
    for (let i = startCol; i < rawLine.length; i += 1) {
      const ch = rawLine[i];
      if (!inStr && ch === '/' && rawLine[i + 1] === '/') break;
      if (ch === '"') {
        if (inStr && rawLine[i + 1] === '"') {
          i += 1;
          continue;
        }
        inStr = !inStr;
        continue;
      }
      if (!inStr) {
        codeOnly += ch;
        if (ch === '(') {
          if (parenBalance === 0) lastOpenParenLine = lineNo;
          parenBalance += 1;
        } else if (ch === ')') {
          parenBalance -= 1;
          if (parenBalance < 0) {
            errors.push({ line: lineNo, code: 'BSL_UNMATCHED_PAREN', message: 'Лишняя закрывающая круглая скобка «)».' });
            parenBalance = 0;
          }
        }
      }
    }
    inMultilineString = inStr;

    if (/^\s*#/.test(codeOnly) || /^\s*&/.test(codeOnly)) continue;

    for (const op of openers) {
      if (op.rx.test(codeOnly)) {
        const restOfLine = codeOnly.replace(op.rx, '');
        const closedSameLine = closers.some((c) => c.kind === op.kind && (c.inlineRx || c.rx).test(restOfLine));
        if (!closedSameLine) {
          blockStack.push({ kind: op.kind, close: op.close, line: lineNo });
        }
        break;
      }
    }
    for (const cl of closers) {
      if (cl.rx.test(codeOnly)) {
        const top = blockStack[blockStack.length - 1];
        if (!top) {
          errors.push({ line: lineNo, code: 'BSL_UNEXPECTED_CLOSER', message: `Лишний закрывающий оператор на строке ${lineNo} без открывающего блока.` });
        } else if (top.kind !== cl.kind) {
          errors.push({ line: lineNo, code: 'BSL_MISMATCHED_BLOCK', message: `Несоответствие блоков: открыт блок на строке ${top.line} (ожидалось ${top.close}), встречено закрытие типа ${cl.kind}.` });
          blockStack.pop();
        } else {
          blockStack.pop();
        }
        break;
      }
    }
  }

  if (inMultilineString) {
    errors.push({ line: lines.length, code: 'BSL_UNCLOSED_STRING', message: 'Незакрытый строковый литерал в конце модуля.' });
  }
  if (parenBalance > 0) {
    errors.push({ line: lastOpenParenLine || lines.length, code: 'BSL_UNCLOSED_PAREN', message: `Незакрытая круглая скобка «(» (открыта на строке ${lastOpenParenLine || lines.length}).` });
  }
  for (const unclosed of blockStack) {
    errors.push({ line: unclosed.line, code: 'BSL_UNCLOSED_BLOCK', message: `Незакрытый блок (строка ${unclosed.line}): отсутствует ${unclosed.close}.` });
  }

  return {
    ok: errors.length === 0,
    engine: 'fast_cleanroom',
    errors,
  };
}

/**
 * Static check for `Новый ОписаниеОповещения("Имя")` / `New NotifyDescription("Name")`:
 * returns handler names declared in the same BSL source without `Экспорт` / `Export`.
 */
export function checkNotifyDescriptionExports(bslText) {
  const src = String(bslText || '');
  const notifyRe = /(?:Новый\s+ОписаниеОповещения|New\s+NotifyDescription)\s*\(\s*"([^"]+)"/gi;
  const callbackNames = [];
  let nm;
  while ((nm = notifyRe.exec(src)) !== null) {
    const name = String(nm[1] || '').trim();
    if (name && !callbackNames.includes(name)) callbackNames.push(name);
  }
  const missingExport = [];
  for (const cb of callbackNames) {
    const esc = cb.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const declRe = new RegExp(`(?:Процедура|Функция|Procedure|Function)\\s+${esc}\\s*\\(([^)]*)\\)([^\\r\\n]*)`, 'i');
    const dm = declRe.exec(src);
    if (dm && !/(?:Экспорт|Export)\b/i.test(dm[2] || '')) {
      missingExport.push(cb);
    }
  }
  return { callbackNames, missingExport };
}

export function normalizeBslReportedPath(rawPath) {
  let s = String(rawPath || '').trim();
  if (/^\\\\\?\\UNC\\/i.test(s)) {
    s = `\\\\${s.slice(8)}`;
  } else if (/^\\\\\?\\/.test(s)) {
    s = s.slice(4);
  }
  return s;
}

function isUncPath(p) {
  return /^\\\\[^?\\]/.test(String(p || '').trim());
}

function copyDirWithLimits(srcDir, dstDir, { maxFiles = 500, maxBytes = 50 * 1024 * 1024 } = {}) {
  const stats = { files: 0, bytes: 0 };
  const walk = (curSrc, curDst) => {
    mkdirSync(curDst, { recursive: true });
    for (const entry of readdirSync(curSrc, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue;
      const sPath = join(curSrc, entry.name);
      const dPath = join(curDst, entry.name);
      if (entry.isDirectory()) {
        const sub = walk(sPath, dPath);
        if (!sub.ok) return sub;
      } else if (entry.isFile()) {
        const fSize = statSync(sPath).size;
        stats.files += 1;
        stats.bytes += fSize;
        if (stats.files > maxFiles || stats.bytes > maxBytes) {
          return { ok: false, reason: 'unc_limit_exceeded', ...stats };
        }
        copyFileSync(sPath, dPath);
      }
    }
    return { ok: true, ...stats };
  };
  return walk(srcDir, dstDir);
}

/**
 * Parse JSONL output produced by Rust `bsl-analyzer analyze --format jsonl`.
 * Supports both grouped `{ type: "file", path: "...", diagnostics: [...] }` events and flat diagnostic records.
 */
export function parseBslAnalyzerJsonl(stdout) {
  const diagnostics = [];
  for (const line of String(stdout || '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{')) continue;
    try {
      const ev = JSON.parse(trimmed);
      if (Array.isArray(ev?.diagnostics)) {
        const evFile = normalizeBslReportedPath(ev.path || ev.file || '');
        for (const d of ev.diagnostics) {
          if (!d || typeof d !== 'object') continue;
          const dFile = normalizeBslReportedPath(d.path || d.file || evFile);
          diagnostics.push({
            ...(dFile ? { file: dFile } : {}),
            code: String(d.code || d.diagnostic || 'BSL_ANALYZER'),
            severity: String(d.severity || d.level || 'Warning'),
            line: Number(d.start_line ?? d.line ?? d.range?.start?.line ?? 0) + 1,
            column: Number(d.start_column ?? d.column ?? d.range?.start?.character ?? 0) + 1,
            endLine: Number(d.end_line ?? d.start_line ?? d.line ?? d.range?.end?.line ?? 0) + 1,
            message: String(d.message || d.description || 'Диагностика BSL'),
          });
        }
      } else if (ev?.code || ev?.diagnostic || ev?.severity || ev?.level) {
        if (ev.type === 'start' || ev.type === 'done') continue;
        const evFile = normalizeBslReportedPath(ev.path || ev.file || '');
        diagnostics.push({
          ...(evFile ? { file: evFile } : {}),
          code: String(ev.code || ev.diagnostic || 'BSL_ANALYZER'),
          severity: String(ev.severity || ev.level || 'Warning'),
          line: Number(ev.start_line ?? ev.line ?? ev.range?.start?.line ?? 0) + 1,
          column: Number(ev.start_column ?? ev.column ?? ev.range?.start?.character ?? 0) + 1,
          endLine: Number(ev.end_line ?? ev.start_line ?? ev.line ?? ev.range?.end?.line ?? 0) + 1,
          message: String(ev.message || ev.description || 'Диагностика BSL'),
        });
      }
    } catch {
      // skip non-JSON line
    }
  }
  return diagnostics;
}

export function isValidCompleteJsonl(stdout, { requireTerminalOrDiagnostics = false } = {}) {
  const s = safeStr(stdout);
  let parsedAny = false;
  let hasTerminalOrDiag = false;
  for (const line of s.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (!trimmed.startsWith('{')) continue;
    try {
      const ev = JSON.parse(trimmed);
      parsedAny = true;
      if (
        ev?.type === 'done'
        || (Array.isArray(ev?.diagnostics) && ev.diagnostics.length > 0)
        || Boolean(ev?.code || ev?.diagnostic)
      ) {
        hasTerminalOrDiag = true;
      }
    } catch {
      return false; // truncated or corrupt JSONL line
    }
  }
  if (!parsedAny) return false;
  return requireTerminalOrDiagnostics ? hasTerminalOrDiag : true;
}

function isAbortedBslProcessError(err) {
  return Boolean(
    err?.killed
    || err?.signal
    || err?.code === 'ETIMEDOUT'
    || err?.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER',
  );
}

function hashFileSha256Safe(filePath) {
  try {
    return createHash('sha256').update(readFileSync(filePath)).digest('hex');
  } catch {
    return '';
  }
}

const BSL_COLD_START_TIMEOUT_MS = 180_000;
const PLATFORM_HELP_INSTALL_COOLDOWN_MS = 10 * 60 * 1000;
const PLATFORM_HELP_LOCK_STALE_MS = 5 * 60 * 1000;
const LOCAL_PLATFORM_HELP_CANDIDATES = process.platform === 'win32'
  ? ['C:\\ProgramData\\bsl-analyzer\\platform-help']
  : ['/usr/local/share/bsl-analyzer/platform-help'];

let platformHelpInstallInFlight = null;
let platformHelpLastFailureAt = 0;
let platformHelpLastFailureError = '';

function getUserPlatformHelpDir(env = process.env) {
  const userHome = String(env?.USERPROFILE || env?.HOME || '').trim() || homedir();
  return join(userHome, '.onec-ai', 'bsl-analyzer', 'platform-help');
}

function getLocalPlatformHelpCandidates(env = process.env) {
  const userHome = String(env?.USERPROFILE || env?.HOME || '').trim() || homedir();
  return [
    ...LOCAL_PLATFORM_HELP_CANDIDATES,
    getUserPlatformHelpDir(env),
    join(userHome, '.dsh', 'open-1c-ai-kit', 'bsl-analyzer', 'platform-help'),
  ];
}

function hasValidPlatformHelpDir(dirPath) {
  return Boolean(
    dirPath
    && existsSync(join(dirPath, 'manifest.json'))
    && existsSync(join(dirPath, 'platform_data.json')),
  );
}

function hasAutoCurrentPlatformHelpCache(env = process.env) {
  const localAppData = String(env?.LOCALAPPDATA || '').trim() || join(homedir(), 'AppData', 'Local');
  return existsSync(join(localAppData, 'bsl-analyzer', 'platform-help', 'auto', 'current'));
}

/**
 * Scan local 1C:Enterprise installations for `bin/shcntx_ru.hbk` (newest version first).
 */
export function findLocal1cHbkBinDir(env = process.env) {
  const roots = process.platform === 'win32'
    ? [
        join(String(env?.ProgramFiles || '').trim() || 'C:\\Program Files', '1cv8'),
        join(String(env?.['ProgramFiles(x86)'] || '').trim() || 'C:\\Program Files (x86)', '1cv8'),
      ]
    : ['/opt/1cv8/x86_64', '/opt/1cv8/i386'];
  const candidates = [];
  for (const base1c of roots) {
    if (!base1c || !existsSync(base1c)) continue;
    try {
      for (const entry of readdirSync(base1c, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        const binDir = process.platform === 'win32'
          ? join(base1c, entry.name, 'bin')
          : join(base1c, entry.name);
        if (existsSync(join(binDir, 'shcntx_ru.hbk'))) {
          candidates.push({ ver: entry.name, binDir });
        }
      }
    } catch {
      // ignore unreadable directories
    }
  }
  candidates.sort((a, b) => b.ver.localeCompare(a.ver, undefined, { numeric: true }));
  return candidates[0]?.binDir || '';
}

export function resolveBslPlatformHelpContext(env = process.env) {
  const baseEnv = env && typeof env === 'object' ? env : {};
  const explicitCorpus = String(baseEnv.BSL_PLATFORM_HELP_CORPUS || '').trim();
  const explicitCacheDir = String(baseEnv.BSL_PLATFORM_HELP_CACHE_DIR || '').trim();
  const localDir = getLocalPlatformHelpCandidates(baseEnv).find((dir) => hasValidPlatformHelpDir(dir)) || '';
  const hasLocalCorpus = Boolean(localDir);
  const hasAutoCurrent = hasAutoCurrentPlatformHelpCache(baseEnv);
  const explicit = Boolean(explicitCorpus || explicitCacheDir);
  const corpus = explicit ? explicitCorpus : localDir;
  const isHttps = /^https?:\/\//i.test(corpus);
  const needsColdTimeout = !hasLocalCorpus && !hasAutoCurrent && !isHttps;

  return {
    explicit,
    corpus,
    localDir,
    hasLocalCorpus,
    hasAutoCurrent,
    isHttps,
    needsColdTimeout,
    buildEnv(stripCorpus = false) {
      const nextEnv = { ...baseEnv };
      if (stripCorpus) {
        delete nextEnv.BSL_PLATFORM_HELP_CORPUS;
      } else if (corpus && !explicitCorpus) {
        nextEnv.BSL_PLATFORM_HELP_CORPUS = corpus;
      }
      return nextEnv;
    },
  };
}

function tryAcquirePlatformHelpLock(lockPath) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = openSync(lockPath, 'wx');
      try {
        writeFileSync(fd, `${process.pid}\n${Date.now()}\n`, 'utf8');
      } finally {
        closeSync(fd);
      }
      return true;
    } catch (err) {
      if (err?.code !== 'EEXIST') return false;
      try {
        const st = statSync(lockPath);
        if (Date.now() - st.mtimeMs > PLATFORM_HELP_LOCK_STALE_MS) {
          rmSync(lockPath, { force: true });
          continue;
        }
      } catch {
        continue;
      }
      return false;
    }
  }
  return false;
}

/**
 * Ensure a local `platform-help` corpus exists by packaging local 1C `.hbk` files via `bsl-analyzer platform-help package`.
 * Strictly local — never makes unsolicited outbound HTTP requests.
 */
export async function ensureLocalBslPlatformHelpCorpus({ bslAnalyzerExe = '', env = process.env, execRunner = null } = {}) {
  const baseEnv = env && typeof env === 'object' ? env : process.env;
  const existingDir = getLocalPlatformHelpCandidates(baseEnv).find((dir) => hasValidPlatformHelpDir(dir));
  if (existingDir) {
    return { ok: true, dir: existingDir, source: 'existing' };
  }
  if (platformHelpLastFailureAt && (Date.now() - platformHelpLastFailureAt) < PLATFORM_HELP_INSTALL_COOLDOWN_MS) {
    return { ok: false, skipped: 'cooldown', error: platformHelpLastFailureError || 'recent failure cooldown' };
  }
  if (platformHelpInstallInFlight) {
    return platformHelpInstallInFlight;
  }

  platformHelpInstallInFlight = (async () => {
    const recheck = getLocalPlatformHelpCandidates(baseEnv).find((dir) => hasValidPlatformHelpDir(dir));
    if (recheck) return { ok: true, dir: recheck, source: 'existing' };

    const hbkBinDir = findLocal1cHbkBinDir(baseEnv);
    const runner = typeof execRunner === 'function' ? execRunner : execFileAsync;
    if (!hbkBinDir || (!execRunner && (!bslAnalyzerExe || !existsSync(bslAnalyzerExe)))) {
      return { ok: false, skipped: 'no_local_hbk_or_binary' };
    }

    const targetDir = getUserPlatformHelpDir(baseEnv);
    mkdirSync(dirname(targetDir), { recursive: true });
    const lockPath = `${targetDir}.lock`;
    if (!tryAcquirePlatformHelpLock(lockPath)) {
      const afterLock = getLocalPlatformHelpCandidates(baseEnv).find((dir) => hasValidPlatformHelpDir(dir));
      return afterLock ? { ok: true, dir: afterLock, source: 'existing' } : { ok: false, skipped: 'locked' };
    }

    const tmpDir = `${targetDir}.tmp-${process.pid}-${randomUUID().slice(0, 8)}`;
    try {
      mkdirSync(tmpDir, { recursive: true });
      await runner(bslAnalyzerExe || 'bsl-analyzer', [
        'platform-help',
        'package',
        '--hbk-dir', hbkBinDir,
        '-o', tmpDir,
      ], { timeout: BSL_COLD_START_TIMEOUT_MS, windowsHide: true });
      if (!hasValidPlatformHelpDir(tmpDir)) {
        platformHelpLastFailureAt = Date.now();
        platformHelpLastFailureError = 'packaged platform-help directory is incomplete';
        return { ok: false, error: platformHelpLastFailureError };
      }
      if (hasValidPlatformHelpDir(targetDir)) {
        return { ok: true, dir: targetDir, source: 'existing' };
      }
      if (existsSync(targetDir)) rmSync(targetDir, { recursive: true, force: true });
      renameSync(tmpDir, targetDir);
      platformHelpLastFailureAt = 0;
      platformHelpLastFailureError = '';
      return { ok: true, dir: targetDir, source: 'local_hbk' };
    } catch (err) {
      platformHelpLastFailureAt = Date.now();
      platformHelpLastFailureError = String(err?.message || err || 'hbk package failed');
      return { ok: false, error: platformHelpLastFailureError };
    } finally {
      try { rmSync(tmpDir, { recursive: true, force: true }); } catch { /* ignore */ }
      try { rmSync(lockPath, { force: true }); } catch { /* ignore */ }
    }
  })().finally(() => {
    platformHelpInstallInFlight = null;
  });

  return platformHelpInstallInFlight;
}

export function describeBslAnalyzerError(err, timeoutMs = 0) {
  const parts = [];
  if (err?.killed || err?.code === 'ETIMEDOUT') {
    parts.push(timeoutMs > 0 ? `timeout (${timeoutMs}ms)` : 'timeout/killed');
  }
  if (err?.code !== undefined && err?.code !== null && err?.code !== '') {
    parts.push(`code=${err.code}`);
  }
  if (err?.signal) parts.push(`signal=${err.signal}`);
  const stderrTrimmed = String(err?.stderr || '').trim().replace(/\s+/g, ' ');
  if (stderrTrimmed) {
    parts.push(`stderr=${stderrTrimmed.length > 240 ? `${stderrTrimmed.slice(0, 237)}...` : stderrTrimmed}`);
  }
  const stdoutTrimmed = String(err?.stdout || '').trim().replace(/\s+/g, ' ');
  if (stdoutTrimmed && !stderrTrimmed) {
    parts.push(`stdout=${stdoutTrimmed.length > 240 ? `...${stdoutTrimmed.slice(-237)}` : stdoutTrimmed}`);
  }
  if (!stderrTrimmed && !stdoutTrimmed && !err?.killed) {
    parts.push('процесс не вывел текст ошибки (проверьте запуск bsl-analyzer вручную / антивирус / VC++ runtime)');
  }
  const msg = String(err?.message || err || 'unknown').trim();
  return parts.length > 0 ? `${msg} [${parts.join('; ')}]` : msg;
}

async function execBslAnalyzerWithoutCorpusRetry(execRunner, bslAnalyzerExe, cliArgs, helpCtx, retryTimeoutMs) {
  try {
    const retryRes = await execRunner(bslAnalyzerExe, cliArgs, {
      timeout: retryTimeoutMs,
      windowsHide: true,
      env: helpCtx.buildEnv(true),
    });
    const out = retryRes?.stdout || '';
    if (out.includes('{') && !isValidCompleteJsonl(out)) {
      return { stdout: '', okRun: false, error: 'truncated or malformed JSONL output from bsl-analyzer' };
    }
    return { stdout: out, okRun: true };
  } catch (retryErr) {
    if (!isAbortedBslProcessError(retryErr) && typeof retryErr?.stdout === 'string' && isValidCompleteJsonl(retryErr.stdout)) {
      return { stdout: retryErr.stdout, okRun: true };
    }
    return { stdout: '', okRun: false, error: describeBslAnalyzerError(retryErr, retryTimeoutMs), cause: retryErr };
  }
}

export async function execBslAnalyzerWithCorpus(execRunner, bslAnalyzerExe, cliArgs, timeoutMs, { strictTimeout = false, env = process.env } = {}) {
  const helpCtx = resolveBslPlatformHelpContext(env);
  if (!strictTimeout && !helpCtx.explicit && !helpCtx.hasLocalCorpus && typeof execRunner !== 'function') {
    void ensureLocalBslPlatformHelpCorpus({ bslAnalyzerExe, env }).catch(() => {});
  }
  const initialTimeoutMs = (!strictTimeout && helpCtx.needsColdTimeout) ? Math.max(timeoutMs, BSL_COLD_START_TIMEOUT_MS) : timeoutMs;
  const retryTimeoutMs = strictTimeout ? timeoutMs : Math.max(initialTimeoutMs, BSL_COLD_START_TIMEOUT_MS);
  try {
    const res = await execRunner(bslAnalyzerExe, cliArgs, {
      timeout: initialTimeoutMs,
      windowsHide: true,
      env: helpCtx.buildEnv(false),
    });
    const okStderr = String(res?.stderr || '');
    if (!strictTimeout && helpCtx.corpus && !helpCtx.hasAutoCurrent && /platform help unavailable/i.test(okStderr)) {
      return execBslAnalyzerWithoutCorpusRetry(execRunner, bslAnalyzerExe, cliArgs, helpCtx, retryTimeoutMs);
    }
    const out = res?.stdout || '';
    if (out.includes('{') && !isValidCompleteJsonl(out)) {
      return { stdout: '', okRun: false, error: 'truncated or malformed JSONL output from bsl-analyzer' };
    }
    return { stdout: out, okRun: true };
  } catch (err) {
    const aborted = isAbortedBslProcessError(err);
    const nonDiagnosticExit = strictTimeout && typeof err?.code === 'number' && err.code !== 1;
    if (!aborted && !nonDiagnosticExit && typeof err?.stdout === 'string' && err.stdout.includes('{')) {
      if (isValidCompleteJsonl(err.stdout, { requireTerminalOrDiagnostics: strictTimeout })) {
        return { stdout: err.stdout, okRun: true };
      }
    }
    const stderrText = String(err?.stderr || '');
    if (!strictTimeout && !aborted && helpCtx.corpus && !helpCtx.hasAutoCurrent && /platform help unavailable/i.test(stderrText)) {
      return execBslAnalyzerWithoutCorpusRetry(execRunner, bslAnalyzerExe, cliArgs, helpCtx, retryTimeoutMs);
    }
    return { stdout: '', okRun: false, error: describeBslAnalyzerError(err, initialTimeoutMs), cause: err };
  }
}

export async function validateBslWithRustAnalyzer(bslFilePath, bslAnalyzerExe, { timeoutMs = 4000, execRunner = null } = {}) {
  const runner = typeof execRunner === 'function' ? execRunner : execFileAsync;
  if (!bslFilePath || !existsSync(bslFilePath)) return null;
  if (typeof execRunner !== 'function' && (!bslAnalyzerExe || !existsSync(bslAnalyzerExe))) {
    return null;
  }
  const absFile = resolve(bslFilePath);
  const runRes = await execBslAnalyzerWithCorpus(runner, bslAnalyzerExe || 'bsl-analyzer', [
    'analyze',
    '--incremental',
    '-s', dirname(absFile),
    '--changed-files', absFile,
    '--format', 'jsonl',
    '-q',
  ], timeoutMs);
  if (!runRes.okRun) {
    return null;
  }
  const parsed = parseBslAnalyzerJsonl(runRes.stdout);
  const errors = [];
  for (const d of parsed) {
    const sev = String(d.severity || '').toLowerCase();
    const code = String(d.code || '');
    if (sev === 'error' || sev === 'blocker' || sev === 'critical' || /ParseError|Syntax|UnknownQueryFunction|QueryParseError/i.test(code)) {
      errors.push({
        ...(d.file ? { file: d.file } : { file: absFile }),
        line: d.line,
        endLine: d.endLine || d.line,
        code: code || 'BSL_ANALYZER_ERROR',
        message: d.message || 'Ошибка синтаксиса BSL',
      });
    }
  }
  return { ok: errors.length === 0, engine: 'rust_bsl_analyzer', errors };
}

/**
 * Auto-detect whether a standalone snippet is raw 1C query text (`query`) or BSL code (`bsl`).
 */
export function detectSnippetMode(code) {
  const normalized = String(code || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const withoutComments = normalized
    .split('\n')
    .filter((line) => !/^\s*\/\//.test(line))
    .join('\n')
    .trim();
  if (!withoutComments) return 'bsl';
  if (
    /(?:^|\n)\s*(?:&(?:НаСервере|НаКлиенте|НаСервереБезКонтекста|НаКлиентеНаСервереБезКонтекста|Перед|После|Вместо|ИзменениеИКонтроль)\b|#(?:Область|Region|Если|If)\b|(?:Процедура|Функция|Procedure|Function|КонецПроцедуры|КонецФункции|EndProcedure|EndFunction)\b)/i.test(withoutComments)
    || /Запрос\.Текст\s*=|Новый\s+Запрос\b/i.test(withoutComments)
  ) {
    return 'bsl';
  }
  if (/^(?:ВЫБРАТЬ|SELECT|ПОМЕСТИТЬ|УНИЧТОЖИТЬ|DROP)(?:$|[^A-Za-zА-Яа-яЁё0-9_])/i.test(withoutComments)) {
    return 'query';
  }
  return 'bsl';
}

export function wrapQueryForBslAnalyzer(queryText) {
  const clean = String(queryText || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const rawLines = clean.split('\n');
  const queryLines = rawLines.map((line, idx) => {
    const escaped = line.replace(/"/g, '""');
    return idx === 0 ? `\t\t"${escaped}` : `\t\t|${escaped}`;
  });
  queryLines[queryLines.length - 1] += '";';
  const headerLines = [
    '#Область СлужебныеПроцедурыИФункции',
    '',
    '// Проверка текста запроса 1С.',
    '//',
    '// Возвращаемое значение:',
    '//  Запрос - проверенный объект запроса.',
    'Функция ПроверкаЗапроса() Экспорт',
    '\tЗапрос = Новый Запрос;',
    '\tЗапрос.Текст =',
  ];
  const footerLines = [
    '\tВозврат Запрос;',
    'КонецФункции',
    '',
    '#КонецОбласти',
    '',
  ];
  return {
    source: [...headerLines, ...queryLines, ...footerLines].join('\r\n'),
    lineOffset: headerLines.length,
    inputLineCount: rawLines.length,
    wrapped: true,
  };
}

export function wrapBslFragmentForBslAnalyzer(bslText) {
  const clean = String(bslText || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const rawLines = clean.split('\n');
  const hasRoutineDecl = /(?:^|\n)\s*(?:Асинх\s+|Async\s+)?(?:Процедура|Функция|Procedure|Function)\s+[A-Za-zА-Яа-яЁё_]/i.test(clean);
  if (hasRoutineDecl) {
    return {
      source: `${clean.replace(/\n/g, '\r\n')}\r\n`,
      lineOffset: 0,
      inputLineCount: rawLines.length,
      wrapped: false,
    };
  }
  const headerLines = [
    '#Область СлужебныеПроцедурыИФункции',
    '',
    '// Проверка фрагмента BSL.',
    'Процедура ПроверкаФрагмента() Экспорт',
  ];
  const footerLines = [
    'КонецПроцедуры',
    '',
    '#КонецОбласти',
    '',
  ];
  return {
    source: [...headerLines, ...rawLines, ...footerLines].join('\r\n'),
    lineOffset: headerLines.length,
    inputLineCount: rawLines.length,
    wrapped: true,
  };
}

const SNIPPET_STRUCTURAL_NOISE_CODES = new Set([
  'CodeOutOfRegion',
  'UnusedLocalMethod',
  'PublicMethodsDescription',
  'MissingReturnedValueDescription',
  'MissingParameterDescription',
]);

/**
 * Lightweight standalone checker for 1C query text or BSL snippets without modifying workspace files.
 * Uses local Rust `bsl-analyzer` in an isolated OS temp directory and cleans it up in `finally`.
 */
export async function checkBslOrQuerySnippet(code, options = {}) {
  const toggles = typeof options.getSessionToggles === 'function'
    ? options.getSessionToggles()
    : options.sessionToggles;
  if (toggles && toggles.rustBslEnabled === false) {
    return {
      ok: true,
      skipped: true,
      reason: 'disabled_for_session',
      errorsCount: 0,
      warningsCount: 0,
      errors: [],
      warnings: [],
    };
  }

  const rawCode = String(code ?? '');
  if (!rawCode.trim()) {
    return {
      ok: false,
      error: 'Передан пустой текст запроса или BSL-кода.',
      errors: [{ line: 1, code: 'EMPTY_SNIPPET', severity: 'Error', message: 'Пустой фрагмент кода/запроса.' }],
      warnings: [],
    };
  }
  const reqMode = String(options.mode || 'auto').toLowerCase();
  const effectiveMode = reqMode === 'query' || reqMode === 'bsl' ? reqMode : detectSnippetMode(rawCode);
  const prepared = effectiveMode === 'query'
    ? wrapQueryForBslAnalyzer(rawCode)
    : wrapBslFragmentForBslAnalyzer(rawCode);
  const includeHints = Boolean(options.includeHints);
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 8000;
  const strictTimeout = Boolean(options.strictTimeout);
  const allowFastFallback = options.allowFastFallback !== false;
  const bslAnalyzerExe = String(options.bslAnalyzerExe || '').trim();
  const configRoot = String(options.configurationRoot || '').trim();
  const hasMetadataRoot = Boolean(configRoot && existsSync(join(configRoot, 'Configuration.xml')));
  const execRunner = typeof options.execRunner === 'function' ? options.execRunner : execFileAsync;

  if (!bslAnalyzerExe || (!options.execRunner && !existsSync(bslAnalyzerExe))) {
    if (!allowFastFallback) {
      return {
        ok: false,
        mode: effectiveMode,
        wrapped: prepared.wrapped,
        engine: 'unavailable',
        bslCheckDegraded: true,
        verified: false,
        errorsCount: 0,
        warningsCount: 0,
        errors: [],
        warnings: [],
        reason: 'engine_unavailable',
      };
    }
    const fast = validateBslSyntaxFast(prepared.source);
    const errors = (fast.errors || []).map((e) => ({
      line: Math.max(1, Math.min(prepared.inputLineCount, Number(e.line || 1) - prepared.lineOffset)),
      code: e.code || 'BSL_SYNTAX',
      severity: 'Error',
      message: e.message,
    }));
    return {
      ok: errors.length === 0,
      mode: effectiveMode,
      wrapped: prepared.wrapped,
      engine: 'fast_cleanroom_fallback',
      bslCheckDegraded: true,
      verified: false,
      metadataChecked: false,
      skippedMetadataChecks: 0,
      errorsCount: errors.length,
      warningsCount: 0,
      errors,
      warnings: [],
      warning: 'Локальный Rust bsl-analyzer не найден — выполнена только базовая проверка скобок/блоков. Для проверки функций языка запросов и полного синтаксиса установите bsl-analyzer.',
      note: 'Проверьте реальные реквизиты и стандартные поля (включая CodeLength / Код) через mcp__onec_lite__get_object, а синтаксис активной платформы — через mcp__onec_lite__platform_versions и platform_search.',
    };
  }

  const tmpDir = mkdtempSync(join(tmpdir(), 'onec-bsl-snippet-'));
  const snippetPath = join(tmpDir, 'Snippet.bsl');
  try {
    writeFileSync(snippetPath, `\uFEFF${prepared.source}`, 'utf8');
    const runAnalyze = async (useConfigRoot) => {
      const cliArgs = ['analyze', '-s', tmpDir, '--format', 'jsonl', '-q'];
      if (useConfigRoot && hasMetadataRoot) {
        cliArgs.push('--configuration-root', configRoot);
      }
      return execBslAnalyzerWithCorpus(execRunner, bslAnalyzerExe, cliArgs, timeoutMs, { strictTimeout });
    };

    let metadataChecked = hasMetadataRoot;
    let runRes = await runAnalyze(hasMetadataRoot);
    if (!runRes.okRun && hasMetadataRoot) {
      metadataChecked = false;
      runRes = await runAnalyze(false);
    }
    if (!runRes.okRun) {
      if (!allowFastFallback) {
        return {
          ok: false,
          mode: effectiveMode,
          wrapped: prepared.wrapped,
          engine: 'unavailable',
          bslCheckDegraded: true,
          verified: false,
          errorsCount: 0,
          warningsCount: 0,
          errors: [],
          warnings: [],
          reason: /timeout|killed|ETIMEDOUT/i.test(String(runRes.error || '')) ? 'timeout' : 'analyzer_failed',
          error: runRes.error || 'unknown',
        };
      }
      const fast = validateBslSyntaxFast(prepared.source);
      const errors = (fast.errors || []).map((e) => ({
        line: Math.max(1, Math.min(prepared.inputLineCount, Number(e.line || 1) - prepared.lineOffset)),
        code: e.code || 'BSL_SYNTAX',
        severity: 'Error',
        message: e.message,
      }));
      return {
        ok: errors.length === 0,
        mode: effectiveMode,
        wrapped: prepared.wrapped,
        engine: 'fast_cleanroom_fallback',
        bslCheckDegraded: true,
        verified: false,
        metadataChecked: false,
        skippedMetadataChecks: 0,
        errorsCount: errors.length,
        warningsCount: 0,
        errors,
        warnings: [],
        warning: `Запуск bsl-analyzer завершился ошибкой (${runRes.error || 'unknown'}) — выполнен базовый синтаксический фолбэк.`,
      };
    }

    const rawDiags = parseBslAnalyzerJsonl(runRes.stdout);
    const errors = [];
    const warnings = [];
    const hints = [];
    let skippedMetadataChecks = 0;

    for (const d of rawDiags) {
      const codeId = String(d.code || '');
      const sevLower = String(d.severity || '').toLowerCase();
      const isSyntaxOrQueryErr = /ParseError|Syntax|UnknownQueryFunction|QueryParseError|IncorrectUse/i.test(codeId);
      const rawLine = Number(d.line || 1);

      if (prepared.wrapped) {
        if (rawLine <= prepared.lineOffset) continue;
        if (rawLine > prepared.lineOffset + prepared.inputLineCount) {
          if (!isSyntaxOrQueryErr) continue;
        }
      }
      if (!includeHints && SNIPPET_STRUCTURAL_NOISE_CODES.has(codeId)) {
        continue;
      }
      if (!metadataChecked && codeId === 'QueryToMissingMetadata') {
        skippedMetadataChecks += 1;
        continue;
      }

      const mappedLine = prepared.wrapped
        ? Math.max(1, Math.min(prepared.inputLineCount, rawLine - prepared.lineOffset))
        : rawLine;
      const item = {
        line: mappedLine,
        column: d.column,
        code: codeId,
        severity: d.severity,
        message: d.message,
      };
      if (sevLower === 'blocker' || sevLower === 'critical' || sevLower === 'major' || sevLower === 'error' || isSyntaxOrQueryErr) {
        errors.push(item);
      } else if (sevLower === 'warning') {
        warnings.push(item);
      } else if (includeHints) {
        hints.push(item);
      }
    }

    return {
      ok: errors.length === 0,
      mode: effectiveMode,
      wrapped: prepared.wrapped,
      engine: 'rust_bsl_analyzer',
      metadataChecked,
      skippedMetadataChecks,
      errorsCount: errors.length,
      warningsCount: warnings.length,
      errors,
      warnings,
      ...(includeHints ? { hints } : {}),
      ...(!metadataChecked
        ? {
            note: 'Проверка выполнена без локальной выгрузки Configuration.xml (объекты и поля метаданных анализатором не валидировались). Перед выдачей ответа сверь реальные реквизиты и стандартные поля (включая CodeLength / Код) через mcp__onec_lite__get_object, а синтаксис активной платформы — через mcp__onec_lite__platform_versions и platform_search.',
          }
        : {}),
    };
  } finally {
    try {
      rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // ignore temp cleanup errors
    }
  }
}

function raceWithDeadline(promise, timeoutMs) {
  const safeMs = Math.max(10, Number(timeoutMs) || 2500);
  let timer = null;
  const timeoutPromise = new Promise((resolveTimeout) => {
    timer = setTimeout(() => resolveTimeout({ __timedOut: true }), safeMs);
  });
  return Promise.race([
    Promise.resolve(promise).then((value) => ({ __timedOut: false, value })),
    timeoutPromise,
  ]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

/**
 * Real Rust pre-write BSL gate (P-36a):
 * - Primary engine: Rust `bsl-analyzer` (strictTimeout, catches `X = ;`, unclosed `If`, zero false positives on `Async Procedure`).
 * - Single end-to-end deadline (default 2500ms); never blocks and never returns `verified: true` when engines are unavailable or time out (`status: 'unverified'`).
 */
export async function runPreWriteBslCheck(rawOptions = {}) {
  const opts = rawOptions && typeof rawOptions === 'object' ? rawOptions : {};
  const code = opts.code;
  const bslAnalyzerExe = safeStr(opts.bslAnalyzerExe);
  const execRunner = typeof opts.execRunner === 'function' ? opts.execRunner : null;
  const rustBslEnabled = opts.rustBslEnabled !== false;
  const timeoutMs = opts.timeoutMs ?? 2500;

  const src = safeStr(code);
  if (!src.trim()) {
    return { status: 'verified', engine: 'empty', verified: true, errors: [] };
  }

  const totalBudgetMs = Math.max(50, Number(timeoutMs) || 2500);
  const deadlineAt = Date.now() + totalBudgetMs;
  const remainingMs = () => deadlineAt - Date.now();

  let rustVerified = false;
  let rustTimedOut = false;

  const canRunRust = rustBslEnabled && (
    typeof execRunner === 'function'
    || (Boolean(bslAnalyzerExe) && existsSync(bslAnalyzerExe))
  );

  if (canRunRust && remainingMs() > 20) {
    const rustRace = await raceWithDeadline(
      checkBslOrQuerySnippet(src, {
        mode: 'bsl',
        bslAnalyzerExe: bslAnalyzerExe || 'bsl-analyzer',
        execRunner,
        timeoutMs: Math.max(20, remainingMs()),
        strictTimeout: true,
        allowFastFallback: false,
      }),
      remainingMs(),
    );

    if (rustRace.__timedOut) {
      rustTimedOut = true;
    } else {
      const rustRes = rustRace.value;
      if (rustRes?.engine === 'rust_bsl_analyzer') {
        const allDiags = [
          ...(Array.isArray(rustRes.errors) ? rustRes.errors : []),
          ...(Array.isArray(rustRes.warnings) ? rustRes.warnings : []),
        ];
        const syntaxErrors = allDiags.filter((d) => isSyntaxFatalDiagnostic(d));
        if (syntaxErrors.length > 0) {
          return {
            status: 'syntax_error',
            engine: 'rust_bsl_analyzer',
            verified: false,
            errors: syntaxErrors.slice(0, 5),
          };
        }
        rustVerified = true;
      } else if (rustRes?.reason === 'timeout') {
        rustTimedOut = true;
      }
    }
  }

  if (rustVerified) {
    return {
      status: 'verified',
      engine: 'rust_bsl_analyzer',
      verified: true,
      errors: [],
    };
  }

  return {
    status: 'unverified',
    engine: 'unavailable',
    verified: false,
    reason: rustTimedOut ? 'timeout' : 'engine_unavailable',
    errors: [],
  };
}

const BSL_WALK_SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__', '.idea', '.vscode']);

function collectBslFilesRecursive(rootDir, maxFiles = 500) {
  const out = [];
  const stack = [rootDir];
  while (stack.length > 0 && out.length < maxFiles) {
    const cur = stack.pop();
    let entries;
    try {
      entries = readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (out.length >= maxFiles) break;
      const full = join(cur, e.name);
      if (e.isDirectory()) {
        if (!BSL_WALK_SKIP_DIRS.has(e.name)) stack.push(full);
      } else if (e.isFile() && BSL_EXTENSIONS.has(extname(e.name).toLowerCase())) {
        out.push(full);
      }
    }
  }
  return out;
}

/**
 * Analyze a single `.bsl`/`.os` file or a directory of 1C sources (EPF/ERF/CFE/CF)
 * using local Rust `bsl-analyzer` (with clean-room fast-syntax fallback if binary is unavailable).
 * Includes full-config scan guard (>600 `.bsl` or >200 in main config without `allowFullConfig: true`)
 * and UNC staging to local temp (up to 500 files / 50 MB).
 */
export async function checkBslPathWithRustAnalyzer(targetPathInput, options = {}) {
  const toggles = typeof options.getSessionToggles === 'function'
    ? options.getSessionToggles()
    : options.sessionToggles;
  if (toggles && toggles.rustBslEnabled === false) {
    return {
      ok: true,
      skipped: true,
      reason: 'disabled_for_session',
      mode: 'path',
      checkLevel: 'skipped',
      bslCheckDegraded: false,
      fallbackReason: null,
      filesChecked: 0,
      errorsCount: 0,
      warningsCount: 0,
      errors: [],
      warnings: [],
    };
  }

  const rawTarget = String(targetPathInput || '').trim();
  if (!rawTarget) {
    return {
      ok: false,
      error: 'Укажите путь к .bsl-файлу или каталогу исходников обработки/расширения.',
      errorsCount: 1,
      warningsCount: 0,
      errors: [{ line: 1, code: 'EMPTY_PATH', severity: 'Error', message: 'Пустой путь для проверки BSL.' }],
      warnings: [],
    };
  }
  const absTarget = resolve(rawTarget);
  if (!existsSync(absTarget)) {
    return {
      ok: false,
      targetPath: absTarget,
      error: `Путь для проверки BSL не найден: ${absTarget}`,
      errorsCount: 1,
      warningsCount: 0,
      errors: [{ file: absTarget, line: 1, code: 'PATH_NOT_FOUND', severity: 'Error', message: `Путь не найден: ${absTarget}` }],
      warnings: [],
    };
  }

  let st;
  try {
    st = statSync(absTarget);
  } catch (err) {
    return { ok: false, targetPath: absTarget, error: String(err?.message || err), errorsCount: 1, warningsCount: 0, errors: [], warnings: [] };
  }

  let isSingleBslFile = false;
  let scanDir = absTarget;
  let bslFiles = [];

  if (st.isFile()) {
    const ext = extname(absTarget).toLowerCase();
    if (BSL_EXTENSIONS.has(ext)) {
      isSingleBslFile = true;
      scanDir = dirname(absTarget);
      bslFiles = [absTarget];
    } else if (ext === '.xml') {
      const siblingDir = join(dirname(absTarget), basename(absTarget, ext));
      scanDir = existsSync(siblingDir) && statSync(siblingDir).isDirectory() ? siblingDir : dirname(absTarget);
      bslFiles = collectBslFilesRecursive(scanDir, 601);
    } else {
      return {
        ok: false,
        targetPath: absTarget,
        error: `Ожидался .bsl/.os-файл, корневой .xml обработки или каталог исходников (получено: ${ext || 'без расширения'}).`,
        errorsCount: 1,
        warningsCount: 0,
        errors: [],
        warnings: [],
      };
    }
  } else if (st.isDirectory()) {
    scanDir = absTarget;
    bslFiles = collectBslFilesRecursive(scanDir, 601);
  }

  if (!isSingleBslFile && options.allowFullConfig !== true) {
    let isMainConfig = false;
    const cfgXmlPath = join(scanDir, 'Configuration.xml');
    if (existsSync(cfgXmlPath)) {
      try {
        const cfgXml = readFileSync(cfgXmlPath, 'utf8');
        isMainConfig = !/<ConfigurationExtensionPurpose(?:\s|>)/i.test(cfgXml);
      } catch {
        // ignore read error
      }
    }
    if (bslFiles.length > 600 || (isMainConfig && bslFiles.length > 200)) {
      const countText = bslFiles.length > 600 ? 'более 600' : String(bslFiles.length);
      return {
        ok: false,
        blocked: true,
        mode: 'path',
        checkLevel: 'blocked_full_config',
        bslCheckDegraded: false,
        fallbackReason: null,
        targetPath: absTarget,
        scanDir,
        filesChecked: 0,
        errorsCount: 0,
        warningsCount: 0,
        errors: [],
        warnings: [],
        error: `Проверка BSL заблокирована для каталога полной конфигурации (${countText} .bsl-файлов). Не запускай bsl-analyzer на всю базу через shell.`,
        hint: 'Передавай конкретный .bsl-файл, папку отдельного объекта или папку расширения (CFE), либо укажи allowFullConfig: true.',
      };
    }
  }

  if (bslFiles.length === 0) {
    return {
      ok: true,
      verified: false,
      mode: 'path',
      engine: 'rust_bsl_analyzer',
      checkLevel: 'none',
      bslCheckDegraded: false,
      fallbackReason: 'no_bsl_files',
      targetPath: absTarget,
      scanDir,
      filesChecked: 0,
      checkedFiles: [],
      checkedFileHashes: {},
      metadataChecked: false,
      skippedMetadataChecks: 0,
      errorsCount: 0,
      warningsCount: 0,
      errors: [],
      warnings: [],
      note: `В каталоге «${scanDir}» не найдено файлов .bsl/.os.`,
    };
  }

  // Capture pre-check file hashes so EvidenceLedger detects TOCTOU edits made during or after the check.
  const checkedFiles = bslFiles.map((fp) => resolve(fp));
  const checkedFileHashes = {};
  for (const fp of checkedFiles) {
    const h = hashFileSha256Safe(fp);
    if (h) checkedFileHashes[fp] = h;
  }

  const includeHints = Boolean(options.includeHints);
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 15000;
  const bslAnalyzerExe = String(options.bslAnalyzerExe || '').trim();
  let configRoot = String(options.configurationRoot || '').trim();
  if (!configRoot && isSingleBslFile) {
    let curDir = scanDir;
    for (let depth = 0; depth < 6; depth += 1) {
      if (existsSync(join(curDir, 'Configuration.xml'))) {
        configRoot = curDir;
        break;
      }
      const parentDir = dirname(curDir);
      if (!parentDir || parentDir === curDir) break;
      curDir = parentDir;
    }
  }
  const hasMetadataRoot = Boolean(configRoot && existsSync(join(configRoot, 'Configuration.xml')));
  const targetInsideConfigRoot = hasMetadataRoot && !relative(configRoot, absTarget).startsWith('..');
  const execRunner = typeof options.execRunner === 'function' ? options.execRunner : execFileAsync;

  let effectiveScanDir = scanDir;
  let effectiveTarget = absTarget;
  let effectiveConfigRoot = configRoot;
  let effectiveTargetInsideConfigRoot = targetInsideConfigRoot;
  let uncTempDir = '';

  const formatRelFile = (reportedFile) => {
    const clean = normalizeBslReportedPath(reportedFile || (isSingleBslFile ? absTarget : ''));
    if (!clean) return isSingleBslFile ? basename(absTarget) : '';
    try {
      if (uncTempDir) {
        const relTemp = relative(effectiveScanDir, clean);
        if (relTemp && !relTemp.startsWith('..') && !isAbsolute(relTemp)) return relTemp.replace(/\\/g, '/');
      }
      const rel = relative(scanDir, clean);
      if (rel && !rel.startsWith('..') && !isAbsolute(rel)) return rel.replace(/\\/g, '/');
    } catch { /* ignore */ }
    if (uncTempDir && clean.toLowerCase().startsWith(effectiveScanDir.toLowerCase())) {
      const mapped = join(scanDir, clean.slice(effectiveScanDir.length).replace(/^[\\/]+/, ''));
      return mapped.replace(/\\/g, '/');
    }
    return clean.replace(/\\/g, '/');
  };

  const runFastFallback = (warningMsg, fallbackReason = 'analyzer_failed', checkLevel = 'syntax_only') => {
    const errors = [];
    for (const fp of bslFiles) {
      let src = '';
      try {
        src = readFileSync(fp, 'utf8');
      } catch {
        continue;
      }
      const fast = validateBslSyntaxFast(src);
      for (const e of (fast.errors || [])) {
        errors.push({
          file: formatRelFile(fp),
          line: Number(e.line || 1),
          code: e.code || 'BSL_SYNTAX',
          severity: 'Error',
          message: e.message,
        });
      }
    }
    return {
      ok: errors.length === 0,
      verified: false,
      mode: 'path',
      engine: 'fast_cleanroom_fallback',
      checkLevel,
      bslCheckDegraded: true,
      fallbackReason,
      targetPath: absTarget,
      scanDir,
      filesChecked: bslFiles.length,
      checkedFiles,
      checkedFileHashes,
      metadataChecked: false,
      skippedMetadataChecks: 0,
      errorsCount: errors.length,
      warningsCount: 0,
      errors: errors.slice(0, 50),
      warnings: [],
      warning: warningMsg,
    };
  };

  if (!bslAnalyzerExe && typeof options.execRunner !== 'function') {
    return runFastFallback(
      'Локальный Rust bsl-analyzer не найден — выполнена базовая проверка скобок и блоков по файлам.',
      'binary_missing',
      'syntax_only',
    );
  }
  if (typeof options.execRunner !== 'function' && !existsSync(bslAnalyzerExe)) {
    return runFastFallback(
      `Локальный Rust bsl-analyzer не найден (${bslAnalyzerExe}) — выполнена базовая проверка скобок и блоков по файлам.`,
      'binary_missing',
      'syntax_only',
    );
  }

  const attemptErrors = [];
  const runAnalyze = async (cliArgs, customTimeoutMs = timeoutMs) => {
    const res = await execBslAnalyzerWithCorpus(execRunner, bslAnalyzerExe || 'bsl-analyzer', cliArgs, customTimeoutMs);
    if (!res.okRun) {
      const error = res.error || 'unknown';
      const withMeta = cliArgs.includes('--configuration-root')
        || (cliArgs.includes('--incremental') && cliArgs.includes('-s') && effectiveConfigRoot && cliArgs.includes(effectiveConfigRoot));
      const mode = withMeta ? 'с метаданными' : (cliArgs.includes('--changed-files') ? 'по файлу' : 'по каталогу');
      if (!attemptErrors.some((e) => e.error === error)) attemptErrors.push({ mode, error });
    }
    return res;
  };

  let metadataChecked = false;
  let runRes = { stdout: '', okRun: false, error: '' };
  let uncCopied = false;
  try {
    if (isUncPath(absTarget) || isUncPath(scanDir)) {
      uncTempDir = mkdtempSync(join(tmpdir(), 'onec-bsl-unc-'));
      if (isSingleBslFile) {
        if (st.size > 50 * 1024 * 1024) {
          return runFastFallback(
            'UNC-файл превышает лимит локального копирования (50 МБ) — выполнена базовая синтаксическая проверка.',
            'unc_limit_exceeded',
            'syntax_only',
          );
        }
        effectiveScanDir = uncTempDir;
        effectiveTarget = join(uncTempDir, basename(absTarget));
        copyFileSync(absTarget, effectiveTarget);
        effectiveConfigRoot = '';
        effectiveTargetInsideConfigRoot = false;
        uncCopied = true;
      } else {
        const copyRes = copyDirWithLimits(scanDir, uncTempDir, { maxFiles: 500, maxBytes: 50 * 1024 * 1024 });
        if (!copyRes.ok) {
          return runFastFallback(
            'UNC-каталог превышает лимит локального копирования (50 МБ / 500 файлов) — выполнена базовая синтаксическая проверка.',
            'unc_limit_exceeded',
            'syntax_only',
          );
        }
        effectiveScanDir = uncTempDir;
        effectiveTarget = uncTempDir;
        effectiveConfigRoot = existsSync(join(uncTempDir, 'Configuration.xml')) ? uncTempDir : '';
        effectiveTargetInsideConfigRoot = Boolean(effectiveConfigRoot);
        uncCopied = true;
      }
    }

    const useMeta = Boolean(effectiveConfigRoot && existsSync(join(effectiveConfigRoot, 'Configuration.xml')));
    if (useMeta && isSingleBslFile && effectiveTargetInsideConfigRoot) {
      metadataChecked = true;
      runRes = await runAnalyze(
        ['analyze', '--incremental', '-s', effectiveConfigRoot, '--changed-files', effectiveTarget, '--format', 'jsonl', '-q'],
        Math.max(timeoutMs, 45000),
      );
    } else if (useMeta) {
      metadataChecked = true;
      const argsWithMeta = isSingleBslFile
        ? ['analyze', '--incremental', '-s', effectiveScanDir, '--changed-files', effectiveTarget, '--format', 'jsonl', '-q', '--configuration-root', effectiveConfigRoot]
        : ['analyze', '-s', effectiveScanDir, '--format', 'jsonl', '-q', '--configuration-root', effectiveConfigRoot];
      runRes = await runAnalyze(argsWithMeta, Math.max(timeoutMs, 45000));
    }
    if (!runRes.okRun) {
      metadataChecked = false;
      const argsNoMeta = isSingleBslFile
        ? ['analyze', '--incremental', '-s', effectiveScanDir, '--changed-files', effectiveTarget, '--format', 'jsonl', '-q']
        : ['analyze', '-s', effectiveScanDir, '--format', 'jsonl', '-q'];
      runRes = await runAnalyze(argsNoMeta, timeoutMs);
    }
    if (!runRes.okRun && isSingleBslFile) {
      metadataChecked = false;
      runRes = await runAnalyze(['analyze', '-s', effectiveScanDir, '--format', 'jsonl', '-q'], timeoutMs);
    }
    if (!runRes.okRun) {
      const attemptsText = attemptErrors.map((e) => `${e.mode}: ${e.error}`).join(' | ');
      const fallback = runFastFallback(
        `Запуск bsl-analyzer завершился ошибкой (${attemptsText || runRes.error || 'unknown'}) — выполнена базовая синтаксическая проверка.`,
        'analyzer_failed',
        'degraded',
      );
      return { ...fallback, analyzerErrors: attemptErrors.slice(0, 5) };
    }
  } finally {
    if (uncTempDir && existsSync(uncTempDir)) {
      try { rmSync(uncTempDir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  }

  const rawDiags = parseBslAnalyzerJsonl(runRes.stdout);
  const errors = [];
  const warnings = [];
  const hints = [];
  let skippedMetadataChecks = 0;

  for (const d of rawDiags) {
    const codeId = String(d.code || '');
    const sevLower = String(d.severity || '').toLowerCase();
    const isSyntaxOrQueryErr = /ParseError|Syntax|UnknownQueryFunction|QueryParseError|IncorrectUse/i.test(codeId);
    if (!metadataChecked && codeId === 'QueryToMissingMetadata') {
      skippedMetadataChecks += 1;
      continue;
    }
    const item = {
      file: formatRelFile(d.file),
      line: Number(d.line || 1),
      endLine: Number(d.endLine || d.line || 1),
      column: Number(d.column || 1),
      code: codeId,
      severity: d.severity,
      message: d.message,
    };
    if (sevLower === 'blocker' || sevLower === 'critical' || sevLower === 'error' || isSyntaxOrQueryErr) {
      errors.push(item);
    } else if (sevLower === 'major' || sevLower === 'warning') {
      warnings.push(item);
    } else if (includeHints) {
      hints.push(item);
    }
  }

  // Filter by diff scope BEFORE any count truncation so in-scope diagnostics & ParseError are never lost
  const scopeMode = options.scopeMode || 'full';
  const changeScope = options.changeScope || null;
  const isPartialScope = Boolean(changeScope && scopeMode !== 'full');
  const fullErrorsCount = errors.length;
  let finalErrors = errors;
  let finalWarnings = warnings;
  let finalHints = hints;
  let outOfScopeCount = 0;
  if (isPartialScope) {
    const errScoped = filterDiagnosticsByScope(errors, changeScope, { mode: scopeMode });
    const warnScoped = filterDiagnosticsByScope(warnings, changeScope, { mode: scopeMode });
    const hintScoped = includeHints ? filterDiagnosticsByScope(hints, changeScope, { mode: scopeMode }) : { inScope: [], outOfScopeCount: 0 };
    finalErrors = errScoped.inScope;
    finalWarnings = warnScoped.inScope;
    finalHints = hintScoped.inScope;
    outOfScopeCount = errScoped.outOfScopeCount + warnScoped.outOfScopeCount + hintScoped.outOfScopeCount;
  }

  // Prioritize syntax-fatal errors (ParseError) before truncation so they are never pushed past index 50
  const prioritizedErrors = [...finalErrors].sort((a, b) => {
    const af = isSyntaxFatalDiagnostic(a) ? 0 : 1;
    const bf = isSyntaxFatalDiagnostic(b) ? 0 : 1;
    return af - bf;
  });

  const maxItems = options.compact ? 20 : 50;

  return {
    ok: finalErrors.length === 0,
    verified: !isPartialScope && finalErrors.length === 0,
    mode: 'path',
    engine: 'rust_bsl_analyzer',
    checkLevel: isPartialScope ? 'scoped' : 'full',
    ...(isPartialScope ? { partialScope: true, fullErrorsCount, scope: scopeMode, outOfScopeCount } : {}),
    bslCheckDegraded: false,
    fallbackReason: null,
    ...(uncCopied ? { uncCopiedToTemp: true } : {}),
    targetPath: absTarget,
    resolvedPath: absTarget,
    scanDir,
    filesChecked: bslFiles.length,
    checkedFiles,
    checkedFileHashes,
    metadataChecked,
    skippedMetadataChecks,
    errorsCount: finalErrors.length,
    warningsCount: finalWarnings.length,
    errors: prioritizedErrors.slice(0, maxItems),
    warnings: finalWarnings.slice(0, maxItems),
    ...(includeHints ? { hints: finalHints.slice(0, maxItems) } : {}),
    note: metadataChecked
      ? `Проверено Rust bsl-analyzer (${bslFiles.length} файлов BSL) с учётом метаданных конфигурации.`
      : `Проверено Rust bsl-analyzer (${bslFiles.length} файлов BSL: синтаксис BSL и языка запросов).`,
  };
}

export function reconstructProspectiveBslContent(toolName, args, filePath) {
  let currentText = '';
  const name = String(toolName || '').toLowerCase();
  if (name === 'edit' || name === 'edit_file' || name === 'replace_file_content') {
    if (!filePath || !existsSync(filePath)) return null;
    try {
      currentText = readFileSync(filePath, 'utf8');
    } catch {
      return null;
    }
  }
  const res = reconstructProspectiveBslContentPure(currentText, toolName, args);
  return res.ok ? res.content : null;
}

/**
 * Build a concise `<system-reminder>` when the effective session role or 1C mode
 * differs from the frozen system prompt captured at Turn 1.
 */
export function buildSessionRoleSyncReminder(sessionDecision, frozenSystemText = '') {
  if (!sessionDecision || typeof sessionDecision !== 'object') return null;
  const frozenText = String(frozenSystemText || '');
  const hasFrozen1cBlock = frozenText.includes('Политика разработки и проверки 1С (open-1c-ai-kit)')
    || frozenText.includes('Карта инструментов 1С (open-1c-ai-kit)');
  const role = sessionDecision.role || null;
  const presetId = String(sessionDecision.sessionPresetId || '').trim();

  if (sessionDecision.isOnecActive && role) {
    const roleId = String(role.id || role.key || '').trim();
    const roleName = String(role.name || role.title || roleId).trim();
    const matchesFrozen = hasFrozen1cBlock
      && ((roleId && (frozenText.includes(`\`${roleId}\``) || frozenText.includes(`id: ${roleId}`)))
        || (roleName && frozenText.includes(`**${roleName}**`)));
    if (matchesFrozen) return null;

    const lines = [
      '<system-reminder>',
      `Смена роли в текущей сессии: активная роль изменена на «${roleName}» (id: ${roleId}${role.badge ? `, ${role.badge}` : ''}).`,
      `Предыдущая роль из начала сессии больше не действует — с этого хода считай активной именно «${roleName}» (${roleId}) и следуй её правилам:`,
      role.systemPrompt || role.prompt ? String(role.systemPrompt || role.prompt).trim() : '',
    ].filter(Boolean);

    if (presetId && presetId !== 'standard' && role.presetId && presetId !== role.presetId) {
      lines.push(
        `Примечание: набор инструментов пресета DSH остаётся привязанным к «${presetId}» до открытия нового чата, но текущая роль и правила в этом чате — «${roleName}» (${roleId}).`,
      );
    }
    lines.push('</system-reminder>');
    return lines.join('\n');
  }

  if (!sessionDecision.isOnecActive && hasFrozen1cBlock) {
    return [
      '<system-reminder>',
      'Смена режима в текущей сессии: режим 1С отключён для этого чата (нейтральный режим без 1С). Предыдущая 1С-роль больше не активна.',
      '</system-reminder>',
    ].join('\n');
  }

  return null;
}

// ============================================================================
// Cordis Hook Installer
// ============================================================================

function getSessionIdFromExec(exec) {
  return String(exec?.agent?.session?.id || exec?.agent?.sessionId || exec?.sessionId || 'default');
}

function extractMessageText(msg) {
  if (!msg) return '';
  if (typeof msg.content === 'string') return msg.content;
  if (Array.isArray(msg.content)) {
    return msg.content
      .map((blk) => (typeof blk === 'string' ? blk : (typeof blk?.text === 'string' ? blk.text : '')))
      .filter(Boolean)
      .join('\n');
  }
  return '';
}

function makeUserTextMessage(text, sourceKind = 'plugin:open-1c-ai-kit') {
  return {
    id: randomUUID(),
    role: 'user',
    content: [{ type: 'text', text: String(text || '') }],
    source: { kind: sourceKind },
  };
}

function extractToolResultText(result, maxChars = 4000) {
  if (!result) return '';
  const chunks = [];
  if (typeof result === 'string') {
    chunks.push(result);
  } else {
    if (Array.isArray(result.content)) {
      for (const blk of result.content) {
        if (typeof blk === 'string') chunks.push(blk);
        else if (typeof blk?.text === 'string') chunks.push(blk.text);
      }
    }
    if (typeof result.text === 'string') chunks.push(result.text);
    if (typeof result.output === 'string') chunks.push(result.output);
    if (typeof result.value === 'string') chunks.push(result.value);
    else if (result.value && typeof result.value === 'object') {
      try {
        chunks.push(JSON.stringify(result.value).slice(0, maxChars));
      } catch { /* ignore */ }
    }
  }
  return chunks.join('\n').slice(0, maxChars);
}

function isOnecLiteToolName(lowerName) {
  return lowerName.startsWith('mcp__onec_lite__') || lowerName.startsWith('mcp__onec-lite__');
}

/**
 * Install all 1C guards & Dynamic Rule Injector onto Cordis `ctx`.
 * Backwards-compatible with both OSS (`getGuardsConfig`, `getWorkspaceRoot`, `getKitRulesDir`, `getBslAnalyzerExe`, `onEvidence`)
 * and extended options (`getState`, `getBslAnalyzerPath`, `getSessionToggles`, `externalLintChecker`, `isOnecContextActive`, etc.).
 */
export function installOnecGuards(ctx, {
  getGuardsConfig = null,
  getState = null,
  getWorkspaceRoot = () => '',
  getProjectRoot = () => '',
  getKitRulesDir = () => BUNDLED_RULES_DIR,
  getTeamRulesDir = () => '',
  getLocalRulesDir = () => '',
  getBslAnalyzerExe = null,
  getBslAnalyzerPath = null,
  getSessionToggles = () => ({ rustBslEnabled: true, devLintEnabled: true }),
  bslExecRunner = null,
  preWriteBslChecker = null,
  externalLintChecker = null,
  developerLintChecker = null,
  hasActiveBackgroundJobs = () => false,
  isOnecContextActive = () => true,
  resolveSessionContext = null,
  resolveWorkspaceRoot = null,
  onFileModified = null,
  onEvidence = null,
  onToolEvidence = null,
  onTurnEnd = null,
} = {}) {
  const cleanups = [];
  const bomSnapshots = new Map();
  const preWriteSnapshots = new Map();
  const lastChangeScopeBySessionFile = new Map();
  const turnActivityBySession = new Map();
  const lintRepeatBySession = new Map();
  const loopTracker = new ToolLoopTracker();
  const compactTracker = new PostCompactTracker();
  const streamRules = new StreamRulesEngine({ rulesDir: getKitRulesDir?.() || BUNDLED_RULES_DIR });
  const llmScope = createLlmStreamOptionsScope();

  const makePreWriteSnapKey = (sid, callId, filePath) => {
    const base = `${String(sid || 'default')}::${resolve(String(filePath || '')).toLowerCase()}`;
    return callId ? `${base}::${String(callId)}` : base;
  };
  const makeSessionFileKey = (sid, filePath) => `${String(sid || 'default')}::${resolve(String(filePath || '')).toLowerCase()}`;
  const getLastChangeScope = (sid, filePath, expectedSha256 = '') => {
    if (!filePath) return null;
    const rec = lastChangeScopeBySessionFile.get(makeSessionFileKey(sid, filePath)) || null;
    if (!rec) return null;
    if (expectedSha256 && rec.afterSha256 && rec.afterSha256 !== expectedSha256) return null;
    return rec;
  };

  const resolveBslPath = () => {
    if (typeof getBslAnalyzerPath === 'function') return String(getBslAnalyzerPath() || '').trim();
    if (typeof getBslAnalyzerExe === 'function') return String(getBslAnalyzerExe() || '').trim();
    return '';
  };

  const lintChecker = typeof externalLintChecker === 'function'
    ? externalLintChecker
    : (typeof developerLintChecker === 'function' ? developerLintChecker : null);

  const fileModifiedHook = typeof onFileModified === 'function'
    ? onFileModified
    : (typeof onEvidence === 'function' ? onEvidence : null);

  const resolveActualSessionWorkspace = ({ sessionId = '', agent = null, fallback = '' } = {}) => {
    const direct = String(fallback || agent?.cwd || agent?.workspace?.root || '').trim();
    if (direct) return direct;
    if (typeof resolveWorkspaceRoot === 'function') {
      try {
        const resolved = String(resolveWorkspaceRoot({ sessionId, agent }) || '').trim();
        if (resolved) return resolved;
      } catch {
        // ignore resolver failure
      }
    }
    const ws = typeof getWorkspaceRoot === 'function' ? String(getWorkspaceRoot() || '').trim() : '';
    return ws;
  };

  const checkOnecActive = (info) => {
    try {
      return Boolean(isOnecContextActive(info));
    } catch {
      return false;
    }
  };

  const resolveToggles = () => {
    try {
      const t = typeof getSessionToggles === 'function' ? getSessionToggles() : null;
      return {
        rustBslEnabled: t?.rustBslEnabled !== false,
        devLintEnabled: t?.devLintEnabled !== false,
      };
    } catch {
      return { rustBslEnabled: true, devLintEnabled: true };
    }
  };

  const evictSession = (sid) => {
    const key = String(sid || 'default');
    loopTracker.reset(key);
    compactTracker.clearSession(key);
    streamRules.clearSession(key);
    turnActivityBySession.delete(key);
    lintRepeatBySession.delete(key);
    const prefix = `${key}::`;
    for (const k of [...bomSnapshots.keys()]) {
      if (k.startsWith(prefix)) bomSnapshots.delete(k);
    }
    for (const k of [...preWriteSnapshots.keys()]) {
      if (k.startsWith(prefix)) preWriteSnapshots.delete(k);
    }
    for (const k of [...lastChangeScopeBySessionFile.keys()]) {
      if (k.startsWith(prefix)) lastChangeScopeBySessionFile.delete(k);
    }
  };

  const recordTurnActivity = (sid, kind, detail) => {
    const key = String(sid || 'default');
    let act = turnActivityBySession.get(key);
    if (!act) {
      act = { files: new Set(), guardNotes: [] };
      turnActivityBySession.set(key, act);
    }
    if (kind === 'file' && detail) act.files.add(detail);
    if (kind === 'guard' && detail && act.guardNotes.length < 10) act.guardNotes.push(detail);
  };

  const resolveGuards = () => {
    if (typeof getGuardsConfig === 'function') {
      return normalizeGuardsConfig(getGuardsConfig());
    }
    if (typeof getState === 'function') {
      const st = getState();
      return normalizeGuardsConfig(st?.devKit?.guards || st?.guards || {});
    }
    return normalizeGuardsConfig(DEFAULT_GUARDS_CONFIG);
  };

  const registerListener = (eventName, handler, opts = null) => {
    if (typeof ctx?.on !== 'function') return;
    let dispose;
    try {
      dispose = opts ? ctx.on(eventName, handler, opts) : ctx.on(eventName, handler);
    } catch {
      dispose = ctx.on(eventName, handler);
    }
    if (typeof dispose === 'function') cleanups.push(dispose);
  };

  // 1. tools/pre-execute waterfall
  registerListener('tools/pre-execute', async (exec, next) => {
    const guards = resolveGuards();
    const sessionId = getSessionIdFromExec(exec);
    const toolName = String(exec?.name || exec?.toolName || '');
    const args = exec?.arguments || exec?.args || {};
    const sessionWsRoot = resolveActualSessionWorkspace({ sessionId, agent: exec?.agent || null });
    const onecActive = checkOnecActive({ sessionId, agent: exec?.agent || null, workspaceRoot: sessionWsRoot });
    const wsRoot = sessionWsRoot || (onecActive ? getProjectRoot() : '');

    const lowerName = toolName.toLowerCase();
    const targetPath = extractTargetFilePath(lowerName, args, wsRoot);

    // P-04: Tool Loop Guard (universal + FileRevertGuard + ToolRepeatGuard + active-jobs lenient mode)
    if (guards.toolLoopGuard) {
      let activeBg = false;
      try {
        activeBg = Boolean(hasActiveBackgroundJobs(sessionId));
      } catch {
        activeBg = false;
      }
      const loopHit = loopTracker.checkBeforeCall(sessionId, toolName, args, {
        hasActiveBackgroundJobs: activeBg,
        targetPath,
      });
      if (loopHit?.blocked) {
        return { kind: 'deny', reason: loopHit.reason };
      }
      if (loopHit?.warn) {
        recordTurnActivity(sessionId, 'guard', loopHit.reason);
      }
    }

    // P-02: Search Guard on large 1C XML dumps (1C-only)
    if (onecActive && guards.searchGuard && wsRoot) {
      const searchHit = evaluateSearchGuard(toolName, args, wsRoot);
      if (searchHit?.blocked) {
        return { kind: 'deny', reason: searchHit.reason };
      }
    }

    if (WRITE_TOOL_NAMES.has(lowerName) && targetPath) {
      const callId = String(exec?.callId || exec?.id || '').trim();
      const normalizedTargetPath = stripNtfsAdsSuffix(targetPath);
      const targetExt = extname(normalizedTargetPath).toLowerCase();

      // P-05: Vendor Support Guard (ParentConfigurations.bin v6)
      if (onecActive && guards.supportGuard) {
        const supHit = checkVendorSupportGuard(normalizedTargetPath);
        if (supHit?.protected) {
          recordTurnActivity(sessionId, 'guard', `Замок поддержки поставщика: ${supHit.object || normalizedTargetPath}`);
          return { kind: 'deny', reason: supHit.reason };
        }
        if (supHit?.warning) {
          recordTurnActivity(sessionId, 'guard', supHit.warning);
        }
      }

      // P-33: Metadata XML / EDT Guard (`warn` | `deny` | `off`), independent of `dynamicRules: false`
      if (onecActive && guards.metadataXmlGuard !== 'off') {
        const metaHit = streamRules.evaluateMetadataXmlGuard(sessionId, lowerName, args, normalizedTargetPath, {
          mode: guards.metadataXmlGuard,
          workspaceRoot: wsRoot,
        });
        if (metaHit?.blocked) {
          recordTurnActivity(sessionId, 'guard', `Metadata XML Guard (${metaHit.mode}, ${metaHit.category}): ${normalizedTargetPath}`);
          return { kind: 'deny', reason: metaHit.reason };
        }
      }

      // Capture pre-write baseline snapshot for .bsl/.os (2 MiB cap for diff-scope; 16 MiB cap for edit pre-write gate)
      const isFullWriteTool = lowerName === 'write' || lowerName === 'write_file' || lowerName === 'create_file';
      let bslBeforeText = '';
      let bslExisted = false;
      let bslBeforeSha = '';
      let bslPreWriteText = null;
      let bslTooLargeForPreWrite = false;
      if (onecActive && BSL_EXTENSIONS.has(targetExt)) {
        const SNAPSHOT_MAX_BYTES = 2 * 1024 * 1024;
        const PRE_WRITE_MAX_BYTES = 16 * 1024 * 1024;
        if (existsSync(normalizedTargetPath)) {
          try {
            const st = statSync(normalizedTargetPath);
            if (st.isFile()) {
              if (st.size <= SNAPSHOT_MAX_BYTES) {
                bslBeforeText = readFileSync(normalizedTargetPath, 'utf8');
                bslPreWriteText = bslBeforeText;
                bslExisted = true;
                bslBeforeSha = createHash('sha256').update(Buffer.from(bslBeforeText, 'utf8')).digest('hex');
              } else if (!isFullWriteTool && guards.rejectInvalidBsl && st.size <= PRE_WRITE_MAX_BYTES) {
                bslPreWriteText = readFileSync(normalizedTargetPath, 'utf8');
              } else if (!isFullWriteTool && guards.rejectInvalidBsl && st.size > PRE_WRITE_MAX_BYTES) {
                bslTooLargeForPreWrite = true;
              }
            }
          } catch {
            // ignore unreadable pre-write snapshot
          }
        }
        const snapKey = makePreWriteSnapKey(sessionId, callId, normalizedTargetPath);
        preWriteSnapshots.set(snapKey, {
          existed: bslExisted,
          beforeText: bslBeforeText,
          beforeSha256: bslBeforeSha,
          createdAt: Date.now(),
        });
        if (preWriteSnapshots.size > 200) {
          const oldestKey = preWriteSnapshots.keys().next().value;
          preWriteSnapshots.delete(oldestKey);
        }
      }

      // P-36a: Optional real Rust pre-write BSL gate (OFF by default, opt-in)
      if (onecActive && guards.rejectInvalidBsl && BSL_EXTENSIONS.has(targetExt)) {
        if (!isFullWriteTool && bslTooLargeForPreWrite) {
          recordTurnActivity(sessionId, 'guard', `Pre-write BSL check unverified (file_too_large): ${basename(normalizedTargetPath)}`);
        } else {
          const currentTextForReconstruct = isFullWriteTool
            ? ''
            : (typeof bslPreWriteText === 'string' ? bslPreWriteText : (existsSync(normalizedTargetPath) ? null : ''));
          const reconstructed = reconstructProspectiveBslContentPure(
            currentTextForReconstruct,
            lowerName,
            args,
          );
          if (!reconstructed.ok) {
            recordTurnActivity(sessionId, 'guard', `Pre-write BSL check unverified (${reconstructed.reason || 'reconstruction_failed'}): ${basename(normalizedTargetPath)}`);
          } else if (typeof reconstructed.content === 'string') {
            let check = null;
            try {
              if (typeof preWriteBslChecker === 'function') {
                check = await preWriteBslChecker({
                  code: reconstructed.content,
                  fileName: basename(normalizedTargetPath),
                  filePath: normalizedTargetPath,
                  timeoutMs: 2500,
                });
              } else {
                const bslExe = resolveBslPath();
                check = await runPreWriteBslCheck({
                  code: reconstructed.content,
                  fileName: basename(normalizedTargetPath),
                  bslAnalyzerExe: bslExe,
                  execRunner: bslExecRunner,
                  rustBslEnabled: resolveToggles().rustBslEnabled,
                  timeoutMs: 2500,
                });
              }
            } catch {
              check = { status: 'unverified', reason: 'checker_error', verified: false, errors: [] };
            }

            if (check?.status === 'syntax_error' && Array.isArray(check.errors) && check.errors.length > 0) {
              preWriteSnapshots.delete(makePreWriteSnapKey(sessionId, callId, normalizedTargetPath));
              const topErrors = check.errors
                .slice(0, 5)
                .map((e) => `строка ${e.line || 1} [${e.code || 'ParseError'}]: ${e.message}`)
                .join('\n');
              recordTurnActivity(sessionId, 'guard', `Отклонена запись битого BSL (${normalizedTargetPath}): ${check.errors[0]?.code || 'ParseError'}`);
              return {
                kind: 'deny',
                reason: `[Проверка BSL] Запись в «${normalizedTargetPath}» отклонена из-за синтаксических ошибок BSL:\n${topErrors}`,
              };
            }
            if (check?.status === 'unverified') {
              recordTurnActivity(sessionId, 'guard', `Pre-write BSL check unverified (${check.reason || 'unavailable'}): ${basename(normalizedTargetPath)}`);
            }
          }
        }
      }

      // P-01: Record original BOM/CRLF state before write (1C-only so non-1C XML is never mutated)
      if (onecActive && guards.bomCrlf && BOM_GUARD_EXTENSIONS.has(extname(targetPath).toLowerCase())) {
        let snap = { existed: false, hadBom: false, hadCrlf: false, hadLfOnly: false };
        if (existsSync(targetPath)) {
          try {
            const rawBuf = readFileSync(targetPath);
            snap = { existed: true, ...inspectBufferEncoding(rawBuf) };
          } catch {
            // ignore unreadable pre-snapshot
          }
        }
        bomSnapshots.set(`${sessionId}::${targetPath.toLowerCase()}`, snap);
        // If tool arguments are extensible, pre-normalize EOL/BOM before dsh-tool-fs writes
        // so dsh-tool-fs itself records the exact final mtime/size in ObservedStateGate.
        if (args && typeof args === 'object' && !Object.isFrozen(args)) {
          try {
            const ext = extname(targetPath).toLowerCase();
            const rawContent = typeof args.content === 'string' ? args.content : '';
            const is1cXmlContent = (ext === '.xml' || ext === '.mdo')
              && /v8\.1c\.ru|<MetaDataObject\b|<Form\b|<SpreadsheetDocument\b|<DataCompositionSchema\b|<Rights\b|<CommandInterface\b|<Subsystem\b|<CommonTemplate\b/i.test(rawContent.slice(0, 600));
            const is1cNewFile = ext === '.bsl' || ext === '.os' || is1cXmlContent;
            const needCrlf = snap.existed ? snap.hadCrlf : is1cNewFile;
            const needBom = snap.existed ? snap.hadBom : is1cNewFile;
            if ((lowerName === 'write' || lowerName === 'write_file' || lowerName === 'create_file') && typeof args.content === 'string') {
              let nextText = args.content;
              if (needCrlf) nextText = nextText.replace(/\r?\n/g, '\r\n');
              if (needBom && !nextText.startsWith('\uFEFF')) nextText = `\uFEFF${nextText}`;
              if (nextText !== args.content) args.content = nextText;
            } else if ((lowerName === 'edit' || lowerName === 'edit_file' || lowerName === 'replace_file_content') && needCrlf) {
              for (const k of ['new_string', 'newString', 'newText', 'ReplacementContent']) {
                if (typeof args[k] === 'string' && /(?<!\r)\n/.test(args[k])) {
                  args[k] = args[k].replace(/\r?\n/g, '\r\n');
                }
              }
            }
          } catch {
            // frozen or read-only args — fallback to post-execute restoration
          }
        }
      }
    }

    return typeof next === 'function' ? next() : undefined;
  }, { prepend: true });

  // 2. tools/post-execute waterfall (prepend: true so BOM/CRLF restores before other hooks)
  registerListener('tools/post-execute', async (exec, result, next) => {
    const guards = resolveGuards();
    const toggles = resolveToggles();
    const sessionId = getSessionIdFromExec(exec);
    const toolName = String(exec?.name || exec?.toolName || '');
    const lowerName = toolName.toLowerCase();
    const args = exec?.arguments || exec?.args || {};
    const sessionWsRoot = resolveActualSessionWorkspace({ sessionId, agent: exec?.agent || null });
    const onecActive = checkOnecActive({ sessionId, agent: exec?.agent || null, workspaceRoot: sessionWsRoot });
    const wsRoot = sessionWsRoot || (onecActive ? getProjectRoot() : '');
    const targetPath = extractTargetFilePath(lowerName, args, wsRoot);
    const extraContexts = [];
    const callId = String(exec?.callId || exec?.id || '').trim();
    if (result?.isError && WRITE_TOOL_NAMES.has(lowerName) && targetPath) {
      preWriteSnapshots.delete(makePreWriteSnapKey(sessionId, callId, stripNtfsAdsSuffix(targetPath)));
    }

    if (!result?.isError) {
      // P-01: Restore UTF-8 BOM + CRLF on .bsl/.os/.xml/.mdo when pre-execute could not normalize (1C-only)
      if (onecActive && guards.bomCrlf && WRITE_TOOL_NAMES.has(lowerName) && targetPath && BOM_GUARD_EXTENSIONS.has(extname(targetPath).toLowerCase()) && existsSync(targetPath)) {
        const snapKey = `${sessionId}::${targetPath.toLowerCase()}`;
        const prior = bomSnapshots.get(snapKey) || null;
        bomSnapshots.delete(snapKey);
        try {
          const writtenBuf = readFileSync(targetPath);
          const applied = applyBomAndEolPolicy(writtenBuf, targetPath, prior);
          if (applied.changed) {
            writeFileSync(targetPath, applied.buffer);
            // Refresh native fs observation ONLY through real ctx.get('fs') service
            try {
              const fsSvc = typeof ctx?.get === 'function' ? ctx.get('fs') : (ctx?.fs || null);
              if (typeof fsSvc?.stat === 'function' && typeof fsSvc?.resolve === 'function' && typeof ctx.emit === 'function') {
                const resolvedTarget = await fsSvc.resolve(targetPath);
                const freshObs = await fsSvc.stat(resolvedTarget);
                if (resolvedTarget && freshObs) {
                  ctx.emit('fs/observed', resolvedTarget, freshObs, exec?.agent || exec);
                }
              }
            } catch {
              // ignore if fs service does not expose resolve/stat
            }
          }
        } catch {
          // non-fatal
        }
      }

      // Track modified file in Evidence Ledger, FileRevertGuard, Post-Compact tracker (1C-only) & Turn Activity
      if (WRITE_TOOL_NAMES.has(lowerName) && targetPath && existsSync(targetPath)) {
        const normalizedTargetPath = stripNtfsAdsSuffix(targetPath);
        const writtenExt = extname(normalizedTargetPath).toLowerCase();
        const isWrittenBsl = BSL_EXTENSIONS.has(writtenExt);
        let writtenText = null;
        let postChangeScope = null;
        let postScopeMode = 'full';

        if (isWrittenBsl) {
          const snapKeyWithCall = makePreWriteSnapKey(sessionId, callId, normalizedTargetPath);
          const snapKeyFallback = makePreWriteSnapKey(sessionId, '', normalizedTargetPath);
          const preSnap = preWriteSnapshots.get(snapKeyWithCall) || preWriteSnapshots.get(snapKeyFallback) || null;
          preWriteSnapshots.delete(snapKeyWithCall);
          if (snapKeyFallback !== snapKeyWithCall) preWriteSnapshots.delete(snapKeyFallback);

          try {
            const st = statSync(normalizedTargetPath);
            if (st.isFile() && st.size <= 2 * 1024 * 1024) {
              writtenText = readFileSync(normalizedTargetPath, 'utf8');
            }
          } catch {
            writtenText = null;
          }

          if (typeof writtenText === 'string' && preSnap?.existed && typeof preSnap.beforeText === 'string') {
            postChangeScope = computeBslChangeScope(preSnap.beforeText, writtenText, { mode: 'method' });
            postScopeMode = 'method';
            const afterSha256 = createHash('sha256').update(Buffer.from(writtenText, 'utf8')).digest('hex');
            const sfKey = makeSessionFileKey(sessionId, normalizedTargetPath);
            lastChangeScopeBySessionFile.set(sfKey, {
              afterSha256,
              changeScope: postChangeScope,
              updatedAt: Date.now(),
            });
            if (lastChangeScopeBySessionFile.size > 200) {
              const oldest = lastChangeScopeBySessionFile.keys().next().value;
              lastChangeScopeBySessionFile.delete(oldest);
            }
          }
        }

        if (guards.toolLoopGuard) {
          try {
            const textForHash = typeof writtenText === 'string' ? writtenText : readFileSync(normalizedTargetPath, 'utf8');
            loopTracker.recordFileWriteHash(sessionId, normalizedTargetPath, hashNormalizedText(textForHash));
          } catch {
            // non-fatal
          }
        }

        if (onecActive && guards.postCompactRestore) {
          const changedText = String(args?.new_string || args?.newString || args?.newText || args?.ReplacementContent || args?.content || '');
          compactTracker.recordFile(sessionId, normalizedTargetPath, {
            action: 'write',
            changedText,
            methods: postChangeScope?.touchedMethodNames || [],
          });
        }
        recordTurnActivity(sessionId, 'file', normalizedTargetPath);
        if (typeof fileModifiedHook === 'function') {
          try { fileModifiedHook(sessionId, normalizedTargetPath); } catch { /* ignore */ }
        }

        // Soft post-write Rust bsl-analyzer diagnostics on .bsl/.os (non-blocking, diff-scoped, 1C-only, respects sessionToggles)
        if (onecActive && isWrittenBsl) {
          if (toggles.rustBslEnabled) {
            try {
              const bslExe = resolveBslPath();
              if (typeof bslExecRunner === 'function' || (bslExe && existsSync(bslExe))) {
                const postBsl = await validateBslWithRustAnalyzer(normalizedTargetPath, bslExe, {
                  timeoutMs: 3000,
                  execRunner: bslExecRunner,
                });
                if (postBsl && Array.isArray(postBsl.errors) && postBsl.errors.length > 0) {
                  const scopedBsl = postChangeScope
                    ? filterDiagnosticsByScope(postBsl.errors, postChangeScope, { mode: postScopeMode })
                    : { inScope: postBsl.errors, outOfScopeCount: 0 };
                  if (scopedBsl.inScope.length > 0) {
                    const top = scopedBsl.inScope
                      .slice(0, 5)
                      .map((e) => `- строка ${e.line} [${e.code}]: ${e.message}`)
                      .join('\n');
                    const outNote = scopedBsl.outOfScopeCount > 0
                      ? `\n(+ ${scopedBsl.outOfScopeCount} существующих вне изменённых методов)`
                      : '';
                    extraContexts.push(
                      makeUserTextMessage(
                        `[Rust bsl-analyzer] В записанном файле «${basename(normalizedTargetPath)}» найдены синтаксические ошибки BSL (${scopedBsl.inScope.length}):\n${top}${outNote}\nИсправь ошибки и перепроверь через onec_check_bsl(path: "${normalizedTargetPath}").`,
                        'plugin:open-1c-ai-kit:post-write-bsl',
                      ),
                    );
                    recordTurnActivity(sessionId, 'guard', `Post-write bsl-analyzer нашёл ${scopedBsl.inScope.length} ошибок в ${basename(normalizedTargetPath)}`);
                  }
                }
              }
            } catch {
              // non-fatal soft diagnostic
            }
          }

          // Static check for `Новый ОписаниеОповещения("...")` missing `Экспорт`
          try {
            const bslText = typeof writtenText === 'string' ? writtenText : readFileSync(normalizedTargetPath, 'utf8');
            const { callbackNames, missingExport } = checkNotifyDescriptionExports(bslText);
            if (missingExport.length > 0) {
              extraContexts.push(
                makeUserTextMessage(
                  `[1С ОписаниеОповещения] Обработчики без модификатора «Экспорт» в «${basename(normalizedTargetPath)}»: ${missingExport.join(', ')}. В 1С обработчик ОписаниеОповещения обязан быть «Экспорт». Также сверь точное количество параметров каждого обработчика (${callbackNames.join(', ')}) со справкой платформы через mcp__onec_lite__platform_search → platform_get_document.`,
                  'plugin:open-1c-ai-kit:notify-export-check',
                ),
              );
            }
          } catch {
            // ignore read failure
          }
        }

        // Optional post-write external lint diagnostics on .bsl/.os/.xml (diff-scoped for BSL, 1C-only, respects sessionToggles)
        if (onecActive && toggles.devLintEnabled && typeof lintChecker === 'function' && (isWrittenBsl || writtenExt === '.xml')) {
          try {
            const devLint = await lintChecker({
              filePath: normalizedTargetPath,
              workspaceRoot: wsRoot || sessionWsRoot || getProjectRoot() || '',
              sessionId,
            });
            const rawFindings = Array.isArray(devLint?.findings) ? devLint.findings : [];
            const scopedFindings = (isWrittenBsl && postChangeScope)
              ? filterDiagnosticsByScope(rawFindings, postChangeScope, { mode: postScopeMode })
              : { inScope: rawFindings, outOfScopeCount: 0 };
            const findings = scopedFindings.inScope;
            const blocking = findings.filter((f) => f.blocking || isSyntaxFatalDiagnostic(f));
            const warnings = findings.filter((f) => !f.blocking && !isSyntaxFatalDiagnostic(f));
            const important = blocking.length > 0 ? blocking : warnings.filter((f) => /^(?:FORM_|QUERY_|XML_)/.test(String(f.rule || '')));
            if (important.length > 0) {
              let sessCounts = lintRepeatBySession.get(sessionId);
              if (!sessCounts) {
                sessCounts = new Map();
                lintRepeatBySession.set(sessionId, sessCounts);
              }
              const repeated = [];
              for (const f of important) {
                const fp = `${f.rule}|${basename(String(f.path || normalizedTargetPath)).toLowerCase()}|${String(f.symbol || '').toLowerCase()}`;
                const nextCount = (sessCounts.get(fp) || 0) + 1;
                sessCounts.set(fp, nextCount);
                if (nextCount >= 2) repeated.push(`${f.rule}${f.symbol ? ` (${f.symbol})` : ''} ×${nextCount}`);
              }
              const top = important.slice(0, 6).map((f) => {
                const sev = (f.blocking || isSyntaxFatalDiagnostic(f)) ? 'ERROR' : 'WARN';
                const hint = f.hint && !String(f.message || '').includes(f.hint) ? ` — подсказка: ${f.hint}` : '';
                const fix = f.fix ? ` [автофикс: ${f.fix.old} → ${f.fix.new}]` : '';
                return `- строка ${f.line || 1} [${sev} ${f.rule}]: ${f.message}${hint}${fix}`;
              }).join('\n');
              const outScopeNote = scopedFindings.outOfScopeCount > 0
                ? `\n(+ ${scopedFindings.outOfScopeCount} диагностик вне изменённых методов)`
                : '';
              const repeatWarn = repeated.length > 0
                ? `\n⚠ ПОВТОР ОШИБКИ (${repeated.slice(0, 3).join(', ')}): НЕ правь вслепую — сначала проверь точное имя/сигнатуру через onec_lite (platform_search / platform_get_document) или прочитай исходный XML объекта/формы!`
                : '';
              const metaNote = devLint?.indexState ? ` (индекс: ${devLint.indexState}, ${devLint.durationMs ?? 0} мс)` : '';
              extraContexts.push(
                makeUserTextMessage(
                  `[1C External Lint] В «${basename(normalizedTargetPath)}» найдены проблемы (${blocking.length} блок., ${warnings.length} предупр.)${metaNote}:\n${top}${outScopeNote}${repeatWarn}`,
                  'plugin:open-1c-ai-kit:post-write-lint',
                ),
              );
              recordTurnActivity(sessionId, 'guard', `External Lint нашёл ${blocking.length} блок. / ${warnings.length} предупр. в ${basename(normalizedTargetPath)}`);
            }
          } catch {
            // non-fatal soft diagnostic
          }
        }
      } else if (READ_TOOL_NAMES.has(lowerName) && targetPath) {
        if (onecActive && guards.postCompactRestore) compactTracker.recordFile(sessionId, targetPath, { action: 'read' });
      }

      // Track skill invocation (P-03 & P-33)
      if (lowerName === 'skill' || lowerName === 'load_skill') {
        const skillName = String(args?.name || args?.skill || '');
        if (skillName) {
          if (onecActive) compactTracker.recordSkill(sessionId, skillName);
          streamRules.markSkillUsed(sessionId, skillName);
        }
      }

      // P-33: Dynamic context-triggered rules (1C builtin rules only when onecActive; custom project rules stay scoped to current session)
      if (guards.dynamicRules) {
        const isOnecLiteTool = isOnecLiteToolName(lowerName);
        const isShellTool = SHELL_TOOL_NAMES.has(lowerName);
        const isFileTool = WRITE_TOOL_NAMES.has(lowerName) || READ_TOOL_NAMES.has(lowerName);
        const effectivePath = targetPath
          || (isOnecLiteTool ? String(args?.path || args?.module || args?.object || args?.fqn || '').trim() : '');
        const commandText = isShellTool ? String(args?.command || args?.CommandLine || args?.cmd || args?.script || '').slice(0, 2000) : '';
        let contentHint = '';
        if (isFileTool) {
          contentHint = String(args?.content || args?.new_string || args?.newText || args?.ReplacementContent || '').slice(0, 4000);
          if (!contentHint && READ_TOOL_NAMES.has(lowerName)) {
            contentHint = extractToolResultText(result, 4000);
          }
        } else if (isOnecLiteTool) {
          contentHint = extractToolResultText(result, 4000);
        } else if (!isShellTool) {
          try {
            contentHint = JSON.stringify(args || {}).slice(0, 1500);
          } catch {
            contentHint = '';
          }
        }
        const rules = streamRules.collectMatchingRules(sessionId, {
          filePath: effectivePath,
          contentHint,
          toolName,
          commandText,
          workspaceRoot: onecActive ? wsRoot : sessionWsRoot,
          projectRoot: onecActive ? getProjectRoot() : '',
          localRulesDir: onecActive ? getLocalRulesDir() : '',
          teamRulesDir: onecActive ? getTeamRulesDir() : '',
          includeBuiltin1c: onecActive,
        });
        for (const r of rules) {
          extraContexts.push(makeUserTextMessage(r.text, `plugin:open-1c-ai-kit:stream-rule:${r.id}`));
        }
      }
    }

    const baseDecision = typeof next === 'function' ? await next() : result;
    if (extraContexts.length > 0 && baseDecision && baseDecision.kind === 'accept') {
      return {
        ...baseDecision,
        additionalContexts: [...(baseDecision.additionalContexts || []), ...extraContexts],
      };
    }
    return baseDecision;
  }, { prepend: true });

  // 3. tools/result observer (P-04 loop tracker & evidence recorder)
  registerListener('tools/result', (exec, result) => {
    const guards = resolveGuards();
    const sessionId = getSessionIdFromExec(exec);
    const toolName = String(exec?.name || exec?.toolName || '');
    const args = exec?.arguments || exec?.args || {};
    if (guards.toolLoopGuard) {
      loopTracker.recordResult(sessionId, toolName, args, result);
    }
    if (typeof onToolEvidence === 'function') {
      try { onToolEvidence(sessionId, toolName, args, result); } catch { /* ignore */ }
    }
  });

  // 4. session/event listener (P-03 compaction/end detection, turn/end hook, closed session cleanup)
  registerListener('session/event', (session, event) => {
    const guards = resolveGuards();
    const sid = String(session?.id || 'default');
    if (event?.type === 'session/closed' || event?.type === 'session/deleted') {
      evictSession(sid);
      return;
    }
    if (event?.type === 'compaction/end') {
      const compactOk = !event?.error && event?.ok !== false;
      if (compactOk) {
        loopTracker.onCompacted(sid);
        if (guards.postCompactRestore) {
          const ws = resolveActualSessionWorkspace({ sessionId: sid });
          if (checkOnecActive({ sessionId: sid, workspaceRoot: ws })) {
            compactTracker.markCompacted(sid);
          }
        }
      }
    }
    if (event?.type === 'user/message' && event?.source === 'user') {
      loopTracker.onNewUserTurn(sid);
    }
    if (event?.type === 'turn/end' && typeof onTurnEnd === 'function') {
      const act = turnActivityBySession.get(sid);
      if (act && (act.files.size > 0 || act.guardNotes.length > 0)) {
        turnActivityBySession.delete(sid);
        try {
          onTurnEnd(sid, {
            files: [...act.files],
            guardNotes: [...act.guardNotes],
          });
        } catch {
          // non-fatal
        }
      }
    }
  });

  registerListener('session/closed', (session) => {
    evictSession(session?.id || session);
  });
  registerListener('session/deleted', (session) => {
    evictSession(session?.id || session);
  });

  // 5. llm/stream middleware (P-03 compaction directive + post-compact restore + P-33 prompt-triggered dynamic rules)
  registerListener('llm/stream', function onecGuardsLlmStream(llmOpts, next) {
    if (!llmOpts || typeof llmOpts !== 'object' || llmScope.isReentry(llmOpts)) {
      return typeof next === 'function' ? next() : undefined;
    }
    const guards = resolveGuards();
    const currentOpts = llmScope.getEffective(llmOpts);
    const sid = String(currentOpts.sessionId || currentOpts.agent?.session?.id || 'default');
    const llmWsRoot = resolveActualSessionWorkspace({
      sessionId: sid,
      agent: currentOpts.agent || null,
      fallback: String(currentOpts.agent?.cwd || currentOpts.cwd || ''),
    });
    const onecActive = checkOnecActive({ sessionId: sid, agent: currentOpts.agent || null, workspaceRoot: llmWsRoot });
    let patch = null;

    if (onecActive && guards.postCompactRestore && currentOpts.purpose === 'compaction') {
      compactTracker.markCompacted(sid);
      if (typeof currentOpts.system === 'string') {
        if (!currentOpts.system.includes('КРИТИЧЕСКИ ВАЖНО (1С)')) {
          patch = { system: `${currentOpts.system}\n\n${COMPACTION_1C_DIRECTIVE}` };
        }
      } else if (Array.isArray(currentOpts.messages)) {
        const already = currentOpts.messages.some((m) => extractMessageText(m).includes('КРИТИЧЕСКИ ВАЖНО (1С)'));
        if (!already) {
          let insertIdx = 0;
          while (insertIdx < currentOpts.messages.length && currentOpts.messages[insertIdx]?.role === 'system') {
            insertIdx += 1;
          }
          const directiveMsg = makeUserTextMessage(COMPACTION_1C_DIRECTIVE, 'plugin:open-1c-ai-kit:compaction-directive');
          patch = {
            messages: [
              ...currentOpts.messages.slice(0, insertIdx),
              directiveMsg,
              ...currentOpts.messages.slice(insertIdx),
            ],
          };
        }
      }
    } else if (currentOpts.purpose !== 'compaction' && currentOpts.purpose !== 'auto-review') {
      let sessionDecision = null;
      if (typeof resolveSessionContext === 'function') {
        try {
          sessionDecision = resolveSessionContext({
            sessionId: sid,
            agent: currentOpts.agent || null,
            workspaceRoot: llmWsRoot,
          });
        } catch {
          sessionDecision = null;
        }
      }

      const systemParts = [];
      if (typeof currentOpts.system === 'string' && currentOpts.system) {
        systemParts.push(currentOpts.system);
      }
      if (Array.isArray(currentOpts.messages)) {
        for (const m of currentOpts.messages) {
          if (m?.role === 'system') {
            const txt = extractMessageText(m);
            if (txt) systemParts.push(txt);
          }
        }
      }
      const roleSyncReminder = buildSessionRoleSyncReminder(sessionDecision, systemParts.join('\n'));

      const injectedTexts = [];
      if (onecActive && guards.postCompactRestore) {
        const restored = compactTracker.consumeRestoreContext(sid);
        if (restored) injectedTexts.push(restored);
      }
      if (guards.dynamicRules && Array.isArray(currentOpts.messages)) {
        let lastUserText = '';
        for (let i = currentOpts.messages.length - 1; i >= 0; i -= 1) {
          const msg = currentOpts.messages[i];
          if (msg?.role !== 'user') continue;
          const srcKind = String(msg?.source?.kind || '');
          if (srcKind.startsWith('plugin:')) continue;
          lastUserText = extractMessageText(msg).trim();
          if (lastUserText) break;
        }
        if (lastUserText) {
          const promptRules = streamRules.collectMatchingRules(sid, {
            promptText: lastUserText.slice(0, 6000),
            workspaceRoot: onecActive ? (llmWsRoot || getProjectRoot() || '') : llmWsRoot,
            projectRoot: onecActive ? getProjectRoot() : '',
            localRulesDir: onecActive ? getLocalRulesDir() : '',
            teamRulesDir: onecActive ? getTeamRulesDir() : '',
            maxTotalChars: 8000,
            includeBuiltin1c: onecActive,
          });
          for (const r of promptRules) {
            injectedTexts.push(r.text);
          }
        }
      }

      let nextMessages = Array.isArray(currentOpts.messages) ? currentOpts.messages : null;
      let nextSystem = typeof currentOpts.system === 'string' ? currentOpts.system : null;
      let mutatedMessages = false;
      let mutatedSystem = false;

      if (roleSyncReminder) {
        if (nextMessages && nextMessages.length > 0) {
          const alreadyInjected = nextMessages.some(
            (m) => m?.source?.kind === 'plugin:open-1c-ai-kit:role-switch' && extractMessageText(m) === roleSyncReminder,
          );
          if (!alreadyInjected) {
            let lastHumanUserIdx = -1;
            for (let i = nextMessages.length - 1; i >= 0; i -= 1) {
              const m = nextMessages[i];
              if (m?.role !== 'user') continue;
              const srcKind = String(m?.source?.kind || '');
              if (srcKind.startsWith('plugin:')) continue;
              lastHumanUserIdx = i;
              break;
            }
            const roleMsg = makeUserTextMessage(roleSyncReminder, 'plugin:open-1c-ai-kit:role-switch');
            nextMessages = lastHumanUserIdx >= 0
              ? [...nextMessages.slice(0, lastHumanUserIdx), roleMsg, ...nextMessages.slice(lastHumanUserIdx)]
              : [...nextMessages, roleMsg];
            mutatedMessages = true;
          }
        } else if (nextSystem !== null) {
          nextSystem = `${nextSystem}\n\n${roleSyncReminder}`;
          mutatedSystem = true;
        }
      }

      if (injectedTexts.length > 0) {
        const combinedBlock = injectedTexts.join('\n\n');
        if (nextSystem !== null) {
          nextSystem = `${nextSystem}\n\n${combinedBlock}`;
          mutatedSystem = true;
        } else if (nextMessages) {
          nextMessages = [
            ...nextMessages,
            makeUserTextMessage(combinedBlock, 'plugin:open-1c-ai-kit:dynamic-context'),
          ];
          mutatedMessages = true;
        }
      }

      if (mutatedMessages || mutatedSystem) {
        patch = {
          ...(mutatedMessages ? { messages: nextMessages } : {}),
          ...(mutatedSystem ? { system: nextSystem } : {}),
        };
      }
    }

    if (patch) {
      const applied = llmScope.applyPatch(llmOpts, patch, { llmRuntime: this, ctx });
      if (applied.ok && applied.mode === 'stream_reentry' && typeof applied.dispatch === 'function') {
        return applied.dispatch();
      }
    }
    return typeof next === 'function' ? next() : undefined;
  });

  const disposeAll = () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      try { fn?.(); } catch { /* ignore */ }
    }
    try { llmScope.dispose(); } catch { /* ignore */ }
    bomSnapshots.clear();
    preWriteSnapshots.clear();
    lastChangeScopeBySessionFile.clear();
    turnActivityBySession.clear();
    lintRepeatBySession.clear();
  };

  if (typeof ctx?.effect === 'function') {
    ctx.effect(() => disposeAll);
  }

  const inspectCatalog = () => streamRules.inspectCatalog({
    workspaceRoot: typeof getWorkspaceRoot === 'function' ? getWorkspaceRoot() : '',
    projectRoot: typeof getProjectRoot === 'function' ? getProjectRoot() : '',
    localRulesDir: typeof getLocalRulesDir === 'function' ? getLocalRulesDir() : '',
    teamRulesDir: typeof getTeamRulesDir === 'function' ? getTeamRulesDir() : '',
  });

  const refreshRules = () => {
    if (typeof getKitRulesDir === 'function') {
      const dir = getKitRulesDir();
      if (dir) streamRules.setRulesDir(dir);
    }
    return inspectCatalog();
  };

  return {
    refreshRules,
    inspectCatalog,
    evictSession,
    getRuleCount: () => {
      const cat = inspectCatalog();
      return cat.builtinCount + cat.customCount;
    },
    getBslAnalyzerExe: resolveBslPath,
    getBslAnalyzerPath: resolveBslPath,
    trackers: {
      loopTracker,
      compactTracker,
      streamRules,
      getBslAnalyzerPath: resolveBslPath,
      getLastChangeScope,
    },
    dispose: disposeAll,
  };
}
