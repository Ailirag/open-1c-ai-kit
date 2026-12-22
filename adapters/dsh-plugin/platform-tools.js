// Clean-room MIT 1C platform helpers: version priority, ibcmd/1cv8 builder, XML integrity, CheckConfig parser, and conf.cfg guard.
import { execFile } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, extname, join, relative, resolve } from 'node:path';
import { promisify } from 'node:util';
import { inspectBuildOutput, snapshotBuildOutput } from './build-output-check.js';
import { writeLockedFile } from './file-acl.js';
import { withInfobaseWriteLock } from './infobase-lock.js';

const execFileAsync = promisify(execFile);

function parseVersionTuple(ver) {
  return String(ver || '')
    .split('.')
    .map((p) => Number.parseInt(p, 10))
    .map((n) => (Number.isFinite(n) ? n : 0));
}

function compareDescTuple(a, b) {
  const ta = parseVersionTuple(a);
  const tb = parseVersionTuple(b);
  const len = Math.max(ta.length, tb.length);
  for (let i = 0; i < len; i += 1) {
    const diff = (tb[i] || 0) - (ta[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function platformRank(ver) {
  const s = String(ver || '');
  if (s.startsWith('8.3.27')) return 0;
  if (s.startsWith('8.3.')) return 1;
  if (s.startsWith('8.4.')) return 2;
  if (s.startsWith('8.5.')) return 4;
  return 3;
}

export function sortPlatformsByPriority(platforms = []) {
  return [...platforms].sort((a, b) => {
    const ra = platformRank(a?.version);
    const rb = platformRank(b?.version);
    if (ra !== rb) return ra - rb;
    return compareDescTuple(a?.version, b?.version);
  });
}

/**
 * Enriches detected 1C platforms with paths to 1cv8, 1cv8c, ibcmd, and ibsrv.
 * Accepts both `{ path }` and `{ binDir }` shapes and preserves both.
 */
export function detectPlatformTooling(detectedPlatforms = []) {
  const exeExt = process.platform === 'win32' ? '.exe' : '';
  return (Array.isArray(detectedPlatforms) ? detectedPlatforms : []).map((p) => {
    const binDir = String(p?.binDir || p?.path || '').trim();
    const v8Path = binDir ? join(binDir, `1cv8${exeExt}`) : '';
    const thinPath = binDir ? join(binDir, `1cv8c${exeExt}`) : '';
    const ibcmdPath = binDir ? join(binDir, `ibcmd${exeExt}`) : '';
    const ibsrvPath = binDir ? join(binDir, `ibsrv${exeExt}`) : '';
    const has1cv8 = Boolean(v8Path && existsSync(v8Path));
    const has1cv8c = Boolean(thinPath && existsSync(thinPath));
    const hasIbcmd = Boolean(ibcmdPath && existsSync(ibcmdPath));
    const hasIbsrv = Boolean(ibsrvPath && existsSync(ibsrvPath));
    return {
      ...p,
      version: String(p?.version || ''),
      binDir,
      path: binDir,
      hbkCount: Number(p?.hbkCount || 0),
      has1cv8,
      has1cv8c,
      hasIbcmd,
      hasIbsrv,
      v8Path: has1cv8 ? v8Path : '',
      thinPath: has1cv8c ? thinPath : '',
      ibcmdPath: hasIbcmd ? ibcmdPath : '',
      ibsrvPath: hasIbsrv ? ibsrvPath : '',
    };
  });
}

/**
 * Selects preferred 1C platform entry:
 * 1) Exact version match or prefix match (e.g. "8.3.27" -> max "8.3.27.*") for preferredVersion.
 * 2) Otherwise prefers 8.3.27.*, then newest 8.3.*, then 8.4.*, then others, then 8.5.*.
 */
export function selectPreferredPlatformEntry(platforms = [], preferredVersion = '') {
  const list = Array.isArray(platforms) ? detectPlatformTooling(platforms) : [];
  if (list.length === 0) return null;
  const pref = String(preferredVersion || '').trim();
  if (pref) {
    const exact = list.find((p) => p?.version === pref);
    if (exact) return exact;
    const prefixDot = pref.endsWith('.') ? pref : `${pref}.`;
    const byPrefix = [...list]
      .filter((p) => p?.version === pref || String(p?.version || '').startsWith(prefixDot) || String(p?.version || '').startsWith(pref))
      .sort((a, b) => compareDescTuple(a?.version, b?.version))[0];
    if (byPrefix) return byPrefix;
  }
  return sortPlatformsByPriority(list)[0] || null;
}

/**
 * Resolves 1cv8 / 1cv8c executable with stand.platform priority over global explicitExe.
 */
export function resolvePreferred1cExecutable(detectedPlatforms = [], {
  preferredVersion = '',
  stand = null,
  explicitExe = '',
  exeName = '1cv8',
} = {}) {
  const exeExt = process.platform === 'win32' ? '.exe' : '';
  const effPreferred = String(preferredVersion || stand?.platform || '').trim();
  const cleanExplicit = String(explicitExe || '').trim();

  // Stand / explicit preferredVersion takes priority over global explicitExe
  if (!effPreferred && cleanExplicit && existsSync(cleanExplicit)) {
    if (exeName === '1cv8c') {
      const thin = join(dirname(cleanExplicit), `1cv8c${exeExt}`);
      if (existsSync(thin)) return thin;
    }
    return cleanExplicit;
  }

  const ordered = [];
  const chosen = selectPreferredPlatformEntry(detectedPlatforms, effPreferred);
  if (chosen) ordered.push(chosen);
  for (const p of sortPlatformsByPriority(detectPlatformTooling(detectedPlatforms))) {
    if (!ordered.some((x) => x.binDir === p.binDir)) ordered.push(p);
  }
  for (const p of ordered) {
    if (!p?.binDir) continue;
    const primary = join(p.binDir, `${exeName}${exeExt}`);
    if (existsSync(primary)) return primary;
    if (exeName === '1cv8c' && p.v8Path && existsSync(p.v8Path)) return p.v8Path;
  }

  if (cleanExplicit && existsSync(cleanExplicit)) {
    if (exeName === '1cv8c') {
      const thin = join(dirname(cleanExplicit), `1cv8c${exeExt}`);
      if (existsSync(thin)) return thin;
    }
    return cleanExplicit;
  }
  return '';
}

export function resolvePreferredIbcmd(detectedPlatforms = [], custom1cv8Exe = '', preferredVersion = '') {
  const exeExt = process.platform === 'win32' ? '.exe' : '';
  const pref = String(preferredVersion || '').trim();
  if (!pref && custom1cv8Exe && existsSync(custom1cv8Exe)) {
    const sibling = join(dirname(custom1cv8Exe), `ibcmd${exeExt}`);
    if (existsSync(sibling)) return sibling;
  }
  const chosen = selectPreferredPlatformEntry(detectedPlatforms, pref);
  if (chosen?.hasIbcmd && chosen.ibcmdPath) return chosen.ibcmdPath;
  if (pref && custom1cv8Exe && existsSync(custom1cv8Exe)) {
    const sibling = join(dirname(custom1cv8Exe), `ibcmd${exeExt}`);
    if (existsSync(sibling)) return sibling;
  }
  const enriched = sortPlatformsByPriority(detectPlatformTooling(detectedPlatforms));
  const firstWithIbcmd = enriched.find((p) => p.hasIbcmd);
  return firstWithIbcmd?.ibcmdPath || '';
}

export function decode1cLogBuffer(buf) {
  if (!buf || buf.length === 0) return '';
  if (typeof buf === 'string') return buf;
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return bytes.subarray(3).toString('utf8');
  }
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    return bytes.subarray(2).toString('utf16le');
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    try {
      return new TextDecoder('windows-1251').decode(bytes);
    } catch {
      return bytes.toString('utf8');
    }
  }
}

export async function writeLocked1cParamFile(argsList = [], prefix = 'onec-1c-args') {
  const quote1c = (v, idx) => {
    const s = String(v ?? '').replace(/[\r\n\0]/g, ' ').replace(/"/g, '""');
    if (idx === 0 || /^[/-][A-Za-zА-Яа-я0-9+_-]+$/.test(s)) return s;
    return `"${s}"`;
  };
  const paramFile = join(tmpdir(), `${prefix}-${process.pid}-${randomUUID().slice(0, 8)}.txt`);
  const content = `\uFEFF${argsList.map((v, idx) => quote1c(v, idx)).join(' ')}`;
  await writeLockedFile(paramFile, content, 'utf8');
  return paramFile;
}

function normalizeBuildAction(action = '') {
  const raw = String(action || '').trim().toLowerCase();
  const map = {
    'build-epf': 'compile_epf',
    compile_epf: 'compile_epf',
    'build-erf': 'compile_erf',
    compile_erf: 'compile_erf',
    'dump-epf': 'dump_epf',
    dump_epf: 'dump_epf',
    'dump-erf': 'dump_erf',
    dump_erf: 'dump_erf',
    'build-cf': 'compile_cf',
    compile_cf: 'compile_cf',
    'build-cfe': 'compile_cfe',
    compile_cfe: 'compile_cfe',
    'check-config': 'check_config',
    check_config: 'check_config',
    'check-integrity': 'check_integrity',
    check_integrity: 'check_integrity',
  };
  return map[raw] || '';
}

/**
 * Builds ibcmd arguments for a file-based infobase (headless, no Designer GUI).
 * Returns null if the action is not supported by ibcmd (caller falls back to 1cv8 DESIGNER).
 */
export function buildIbcmdArgsForAction({
  action,
  dbPath,
  sourcePath = '',
  outputPath = '',
  extensionName = '',
  user = '',
  password = '',
  dataDir = '',
} = {}) {
  const normAction = normalizeBuildAction(action);
  const cleanDb = String(dbPath || '').trim();
  if (!cleanDb || !normAction) return null;
  const authArgs = [];
  if (String(user || '').trim()) authArgs.push('--user', String(user).trim());
  if (String(password || '')) authArgs.push('--password', String(password));
  const dataArgs = String(dataDir || '').trim() ? [`--data=${resolve(String(dataDir).trim())}`] : [];

  if ((normAction === 'compile_epf' || normAction === 'compile_erf') && sourcePath && outputPath) {
    const absSrc = resolve(sourcePath);
    const srcDir = extname(absSrc).toLowerCase() === '.xml' ? dirname(absSrc) : absSrc;
    return [[
      'infobase',
      'config',
      'import',
      srcDir,
      `--out=${resolve(outputPath)}`,
      `--db-path=${cleanDb}`,
      ...dataArgs,
      ...authArgs,
    ]];
  }
  if (normAction === 'compile_cf' && sourcePath) {
    return [
      ['infobase', 'config', 'import', `--db-path=${cleanDb}`, ...dataArgs, ...authArgs, resolve(sourcePath)],
      ...(outputPath ? [['infobase', 'config', 'save', `--db-path=${cleanDb}`, ...dataArgs, ...authArgs, resolve(outputPath)]] : []),
    ];
  }
  if (normAction === 'compile_cfe' && sourcePath && extensionName) {
    return [
      ['infobase', 'config', 'import', `--db-path=${cleanDb}`, ...dataArgs, ...authArgs, `--extension=${extensionName}`, resolve(sourcePath)],
      ...(outputPath ? [['infobase', 'config', 'save', `--db-path=${cleanDb}`, ...dataArgs, ...authArgs, `--extension=${extensionName}`, resolve(outputPath)]] : []),
    ];
  }
  if (normAction === 'check_config') {
    return [[
      'infobase',
      'config',
      'check',
      `--db-path=${cleanDb}`,
      ...dataArgs,
      ...authArgs,
      ...(extensionName ? [`--extension=${extensionName}`] : []),
    ]];
  }
  return null;
}

/**
 * Fast static XML source integrity check (no 1C platform launch required):
 * 1. Git merge conflict markers (<<<<<<< / ======= / >>>>>>>) in Configuration.xml, metadata XMLs, and .bsl
 * 2. Valid <MetaDataObject> root and <ChildObjects>
 * 3. Duplicate declarations in Configuration.xml
 * 4. Declared in Configuration.xml but missing on disk (missing_object_file)
 * 5. File exists on disk but not declared in Configuration.xml (orphan_object_file)
 * 6. Duplicate UUIDs across metadata objects and subordinate elements (Form/Template/Attribute/TabularSection/Command)
 */
export function check1cXmlSourceIntegrity(sourceDir, { maxFiles = 20000 } = {}) {
  const root = resolve(String(sourceDir || '').trim());
  if (!root || !existsSync(root)) {
    return { ok: false, root, error: `Каталог выгрузки не найден: ${root}` };
  }
  const configXmlPath = join(root, 'Configuration.xml');
  if (!existsSync(configXmlPath)) {
    return { ok: false, root, error: `В каталоге ${root} не найден Configuration.xml (укажите корень XML-выгрузки, например src/).` };
  }

  const errors = [];
  const warnings = [];
  const conflictRe = /^(<{7}\s|={7}\r?$|>{7}\s)/m;

  const configRaw = readFileSync(configXmlPath, 'utf8');
  if (conflictRe.test(configRaw)) {
    errors.push({ kind: 'merge_conflict', file: 'Configuration.xml', message: 'Обнаружены маркеры конфликта слияния Git в Configuration.xml' });
  }
  if (!/<MetaDataObject\b/.test(configRaw) || !/<\/MetaDataObject>/.test(configRaw)) {
    errors.push({ kind: 'invalid_xml', file: 'Configuration.xml', message: 'Configuration.xml не содержит корректного корневого элемента <MetaDataObject>' });
  }

  const childMatch = configRaw.match(/<ChildObjects\b[^>]*>([\s\S]*?)<\/ChildObjects>/);
  const declaredByKind = new Map();
  const declaredCount = new Map();
  let totalDeclared = 0;

  if (childMatch) {
    const tagRe = /<([A-Za-z0-9_]+)>([^<]+)<\/\1>/g;
    let m;
    while ((m = tagRe.exec(childMatch[1])) !== null) {
      const kind = m[1];
      const objName = m[2].trim();
      if (!objName) continue;
      totalDeclared += 1;
      const key = `${kind}:${objName}`;
      declaredCount.set(key, (declaredCount.get(key) || 0) + 1);
      if (!declaredByKind.has(kind)) declaredByKind.set(kind, new Set());
      declaredByKind.get(kind).add(objName);
    }
  } else {
    warnings.push({ kind: 'no_child_objects', file: 'Configuration.xml', message: 'Секция <ChildObjects> пуста или отсутствует' });
  }

  for (const [key, count] of declaredCount.entries()) {
    if (count > 1) {
      errors.push({ kind: 'duplicate_declaration', file: 'Configuration.xml', message: `Дубль объявления в Configuration.xml: ${key} (${count} раз)` });
    }
  }

  const kindByDir = new Map();
  const dirsByKind = new Map();
  const filesByKind = new Map();
  const uuidRegistry = new Map();
  let scannedXmlCount = 0;
  let scannedBslCount = 0;

  const trackUuidInXml = (xmlText, relPath) => {
    const objUuidRx = /<(?:Configuration|Catalog|Document|CommonModule|InformationRegister|AccumulationRegister|AccountingRegister|CalculationRegister|DataProcessor|Report|Enum|ChartOfCharacteristicTypes|ChartOfAccounts|ChartOfCalculationTypes|ExchangePlan|BusinessProcess|Task|Constant|CommonForm|CommonCommand|CommonTemplate|Role|Subsystem|HTTPService|WebService|EventSubscription|ScheduledJob|FunctionalOption|DefinedType|Form|Template|Attribute|TabularSection|Command)\b[^>]*\buuid="([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"/gi;
    let um;
    while ((um = objUuidRx.exec(xmlText)) !== null) {
      const uid = um[1].toLowerCase();
      if (uid === '00000000-0000-0000-0000-000000000000') continue;
      const firstFile = uuidRegistry.get(uid);
      if (firstFile) {
        errors.push({
          kind: 'duplicate_uuid',
          file: relPath,
          uuid: uid,
          duplicateOf: firstFile,
          message: `Дубликат UUID ${uid} в ${relPath} (уже используется в ${firstFile})`,
        });
      } else {
        uuidRegistry.set(uid, relPath);
      }
    }
  };
  trackUuidInXml(configRaw, 'Configuration.xml');

  const topEntries = readdirSync(root, { withFileTypes: true });
  for (const ent of topEntries) {
    if (!ent.isDirectory() || ent.name === 'Ext' || ent.name.startsWith('.')) continue;
    const subDir = join(root, ent.name);
    let subEntries;
    try {
      subEntries = readdirSync(subDir, { withFileTypes: true });
    } catch {
      continue;
    }
    const xmlFiles = subEntries
      .filter((e) => e.isFile() && e.name.toLowerCase().endsWith('.xml'))
      .sort((a, b) => a.name.localeCompare(b.name));
    if (xmlFiles.length === 0) continue;

    let detectedKind = '';
    for (const xf of xmlFiles) {
      if (scannedXmlCount >= maxFiles) break;
      scannedXmlCount += 1;
      const fullPath = join(subDir, xf.name);
      const relPath = relative(root, fullPath).replace(/\\/g, '/');
      const content = readFileSync(fullPath, 'utf8');
      if (conflictRe.test(content)) {
        errors.push({ kind: 'merge_conflict', file: relPath, message: `Маркер конфликта слияния Git в ${relPath}` });
      }
      const rootM = content.match(/<MetaDataObject\b[^>]*>[\s\S]*?<([A-Za-z0-9_]+)\b/);
      if (!rootM || !/<\/MetaDataObject>/.test(content)) {
        errors.push({ kind: 'invalid_xml', file: relPath, message: `Некорректный XML метаданных в ${relPath}` });
        continue;
      }
      trackUuidInXml(content, relPath);
      const fileKind = rootM[1];
      if (!detectedKind) detectedKind = fileKind;
      const objName = xf.name.slice(0, -4);
      if (!filesByKind.has(fileKind)) filesByKind.set(fileKind, new Set());
      filesByKind.get(fileKind).add(objName);
    }

    if (detectedKind) {
      kindByDir.set(ent.name, detectedKind);
      if (!dirsByKind.has(detectedKind)) dirsByKind.set(detectedKind, []);
      dirsByKind.get(detectedKind).push(ent.name);
    }
  }

  const walkBsl = (dir) => {
    if (scannedBslCount >= maxFiles) return;
    let items;
    try {
      items = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const it of items) {
      if (scannedBslCount >= maxFiles) return;
      if (it.name === '.git' || it.name === 'node_modules') continue;
      const full = join(dir, it.name);
      if (it.isDirectory()) {
        walkBsl(full);
      } else if (it.isFile() && it.name.toLowerCase().endsWith('.bsl')) {
        scannedBslCount += 1;
        const txt = readFileSync(full, 'utf8');
        if (conflictRe.test(txt)) {
          const relPath = relative(root, full).replace(/\\/g, '/');
          errors.push({ kind: 'merge_conflict', file: relPath, message: `Маркер конфликта слияния Git в ${relPath}` });
        }
      }
    }
  };
  walkBsl(root);

  for (const [kind, declaredSet] of declaredByKind.entries()) {
    const diskSet = filesByKind.get(kind) || new Set();
    for (const name of declaredSet) {
      if (!diskSet.has(name)) {
        errors.push({
          kind: 'missing_object_file',
          file: `${kind}/${name}.xml`,
          message: `Объект ${kind}.${name} объявлен в Configuration.xml, но файл не найден на диске`,
        });
      }
    }
  }
  for (const [kind, diskSet] of filesByKind.entries()) {
    const declaredSet = declaredByKind.get(kind) || new Set();
    for (const name of diskSet) {
      if (!declaredSet.has(name)) {
        errors.push({
          kind: 'orphan_object_file',
          file: `${kind}/${name}.xml`,
          message: `Файл ${kind}.${name} есть на диске, но не объявлен в Configuration.xml (молчаливая потеря объекта)`,
        });
      }
    }
  }

  return {
    ok: errors.length === 0,
    root,
    totalDeclared,
    scannedXmlCount,
    scannedBslCount,
    errorCount: errors.length,
    warningCount: warnings.length,
    errors: errors.slice(0, 100),
    warnings: warnings.slice(0, 50),
  };
}

/**
 * Clean-room parser for 1C Designer `/CheckConfig` / `/CheckModules` and `ibcmd infobase config check` logs.
 * Extracts structured problem rows `{ object, module, line, column, severity, code, message, raw }`.
 */
export function parse1cCheckConfigProblems(logText = '') {
  const raw = String(logText || '').replace(/^\uFEFF/, '');
  if (!raw.trim()) return [];
  const lines = raw.split(/\r?\n/);
  const problems = [];

  // Format A1 (1C Designer): {ОбщийМодуль.МойМодуль.Модуль(42,15)}: Переменная не определена (...)
  const braceFullRx = /^\{([^{}()]+)\((\d+)(?:,\s*(\d+))?\)\}\s*:?\s*(.+)$/;
  // Format A2 (variant): {ОбщийМодуль.МойМодуль.Модуль}(42, 15): Переменная не определена
  const braceOuterRx = /^\{([^{}]+)\}\((\d+)(?:,\s*(\d+))?\)\s*:?\s*(.+)$/;
  // Format B (header + indented message): {(42,15)}: Переменная не определена
  const braceShortRx = /^\s*\{\((\d+)(?:,\s*(\d+))?\)\}\s*:?\s*(.+)$/;
  const objHeaderRx = /^([А-ЯЁA-Z][А-ЯЁа-яёA-Za-z0-9_]+\.[А-ЯЁа-яёA-Za-z0-9_.]+)\s*$/;
  // Format C (ibcmd / config check): [Error] Документ.Заказ: ... / Ошибка: ...
  const ibcmdLineRx = /^(?:\[(Error|Warning|Ошибка|Предупреждение)\]|(Ошибка|Предупреждение|Error|Warning)\s*:)\s*(.+)$/i;
  // Format D (colon path): Объект:42:15: msg
  const colonLineRx = /^([А-ЯЁA-Za-z0-9_.]+):(\d+)(?::(\d+))?:\s*(.+)$/;

  const classifyCode = (msg) => {
    const m = String(msg || '');
    if (/Переменная не определена|Variable is not defined/i.test(m)) return 'UNDEFINED_VARIABLE';
    if (/Процедура или функция с указанным именем не определена|Procedure or function with specified name is not defined/i.test(m)) return 'UNDEFINED_PROCEDURE';
    if (/Ожидается|Expected|Синтаксическая ошибка|Syntax error/i.test(m)) return 'SYNTAX_ERROR';
    if (/Недостаточно фактических параметров|Слишком много фактических параметров|Too many|Not enough actual parameters/i.test(m)) return 'WRONG_ARG_COUNT';
    if (/Обращение к процедуре объекта как к функции|Calling a procedure as a function/i.test(m)) return 'PROC_AS_FUNC';
    if (/Несоответствие типов|Type mismatch/i.test(m)) return 'TYPE_MISMATCH';
    if (/Ссылка на несуществующий объект|Unresolved reference/i.test(m)) return 'BROKEN_REFERENCE';
    if (/Предупреждение|Warning/i.test(m)) return 'WARNING';
    return 'CHECK_CONFIG_ERROR';
  };

  const splitObjectAndModule = (fullTarget) => {
    const clean = String(fullTarget || '').trim();
    const parts = clean.split('.');
    if (parts.length <= 2) return { object: clean, module: '' };
    return {
      object: parts.slice(0, 2).join('.'),
      module: parts.slice(2).join('.'),
    };
  };

  let currentHeaderObj = '';
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line) continue;

    const mFull = line.match(braceFullRx) || line.match(braceOuterRx);
    if (mFull) {
      const { object, module } = splitObjectAndModule(mFull[1]);
      const message = mFull[4].trim();
      const severity = /Предупреждение|Warning/i.test(message) ? 'warning' : 'error';
      problems.push({
        object,
        module,
        line: Number(mFull[2]),
        column: mFull[3] ? Number(mFull[3]) : null,
        severity,
        code: classifyCode(message),
        message,
        raw: line,
      });
      continue;
    }

    const mShort = line.match(braceShortRx);
    if (mShort && currentHeaderObj) {
      const { object, module } = splitObjectAndModule(currentHeaderObj);
      const message = mShort[3].trim();
      const severity = /Предупреждение|Warning/i.test(message) ? 'warning' : 'error';
      problems.push({
        object,
        module,
        line: Number(mShort[1]),
        column: mShort[2] ? Number(mShort[2]) : null,
        severity,
        code: classifyCode(message),
        message,
        raw: `${currentHeaderObj}: ${line}`,
      });
      continue;
    }

    const mHdr = line.match(objHeaderRx);
    if (mHdr) {
      currentHeaderObj = mHdr[1];
      continue;
    }

    const mIb = line.match(ibcmdLineRx);
    if (mIb) {
      const tag = String(mIb[1] || mIb[2] || '').toLowerCase();
      const body = mIb[3].trim();
      const objPrefix = body.match(/^([А-ЯЁA-Z][А-ЯЁа-яёA-Za-z0-9_]+\.[А-ЯЁа-яёA-Za-z0-9_.]+)\s*[:—-]\s*(.+)$/);
      const { object, module } = objPrefix ? splitObjectAndModule(objPrefix[1]) : { object: currentHeaderObj || '', module: '' };
      const message = objPrefix ? objPrefix[2].trim() : body;
      problems.push({
        object,
        module,
        line: null,
        column: null,
        severity: (tag === 'warning' || tag === 'предупреждение') ? 'warning' : 'error',
        code: classifyCode(message),
        message,
        raw: line,
      });
      continue;
    }

    const mCol = line.match(colonLineRx);
    if (mCol) {
      const { object, module } = splitObjectAndModule(mCol[1]);
      const message = mCol[4].trim();
      const severity = /Предупреждение|Warning/i.test(message) ? 'warning' : 'error';
      problems.push({
        object: object || currentHeaderObj,
        module,
        line: Number(mCol[2]),
        column: mCol[3] ? Number(mCol[3]) : null,
        severity,
        code: classifyCode(message),
        message,
        raw: line,
      });
    }
  }

  return problems;
}

export async function build1cExternalArtifact({
  action = 'build-epf',
  sourcePath = '',
  outputPath = '',
  extensionName = '',
  platformPath = '',
  detectedPlatforms = [],
  preferredVersion = '',
  stand = null,
  engine = 'auto',
  threads = 3,
  timeoutSec = 300,
  execRunner = execFileAsync,
} = {}) {
  const normAction = normalizeBuildAction(action);
  if (!normAction) {
    throw new Error(`Unsupported action: ${action}`);
  }
  if (normAction === 'check_integrity') {
    const absSrc = resolve(String(sourcePath || '').trim());
    const resolvedTarget = existsSync(join(absSrc, 'Configuration.xml'))
      ? absSrc
      : (existsSync(join(absSrc, 'src', 'Configuration.xml')) ? join(absSrc, 'src') : absSrc);
    return check1cXmlSourceIntegrity(resolvedTarget);
  }

  const exeExt = process.platform === 'win32' ? '.exe' : '';
  const effPrefVer = String(preferredVersion || stand?.platform || '').trim();
  let exe1cv8 = '';
  let ibcmdExe = '';
  if (platformPath) {
    const binDir = resolve(String(platformPath));
    exe1cv8 = join(binDir, `1cv8${exeExt}`);
    ibcmdExe = join(binDir, `ibcmd${exeExt}`);
  } else if (Array.isArray(detectedPlatforms) && detectedPlatforms.length > 0) {
    exe1cv8 = resolvePreferred1cExecutable(detectedPlatforms, { preferredVersion: effPrefVer, stand, exeName: '1cv8' });
    ibcmdExe = resolvePreferredIbcmd(detectedPlatforms, exe1cv8, effPrefVer);
  }

  const enginePref = ['auto', 'ibcmd', 'designer'].includes(String(engine || 'auto').trim().toLowerCase())
    ? String(engine || 'auto').trim().toLowerCase()
    : 'auto';
  const has1cv8 = Boolean(exe1cv8 && existsSync(exe1cv8));
  const hasIbcmd = Boolean(ibcmdExe && existsSync(ibcmdExe));
  if (!has1cv8 && (!hasIbcmd || enginePref === 'designer')) {
    throw new Error(`1cv8 executable not found${platformPath ? ` in ${resolve(String(platformPath))}` : ''}`);
  }

  const timeoutMs = Math.max(15, Math.min(1800, Number(timeoutSec) || 300)) * 1000;
  const absSrc = sourcePath ? resolve(String(sourcePath)) : '';
  const absOut = outputPath ? resolve(String(outputPath)) : '';
  const extName = String(extensionName || '').trim();

  let tempDir = '';
  let tempIbDir = '';
  let ibcmdDataDir = '';
  let paramFile = '';
  const logFile = join(tmpdir(), `onec-build-${Date.now()}-${randomBytes(4).toString('hex')}.log`);

  const standFileCheck = String(stand?.file_path || stand?.filePath || '').trim();
  const standServerCheck = String(stand?.server || '').trim();
  const standRefCheck = String(stand?.ref || '').trim();
  const isMutatingStandOp = Boolean(
    stand
    && (standFileCheck || (standServerCheck && standRefCheck))
    && (normAction === 'compile_cf' || normAction === 'compile_cfe'),
  );

  const runBuildCore = async () => {
  try {
    const standFile = String(stand?.file_path || stand?.filePath || '').trim();
    const standServer = String(stand?.server || '').trim();
    const standRef = String(stand?.ref || '').trim();
    const standAuth = String(stand?.auth_mode || stand?.authMode || '').trim().toLowerCase();
    const isOsAuth = standAuth === 'windows' || standAuth === 'os';
    const standUser = String(stand?.user || '').trim();
    const standPwd = stand?.password
      ? String(stand.password)
      : (stand?.password_env ? String(process.env[stand.password_env] || '') : '');

    let targetFileDbPath = '';
    if (stand && (standFile || (standServer && standRef))) {
      if (standFile) targetFileDbPath = resolve(standFile);
    } else {
      if (normAction === 'check_config' || normAction === 'compile_cf') {
        throw new Error(`${normAction} requires a configured target infobase (stand); ephemeral temp infobase is not supported.`);
      }
      tempDir = await mkdtemp(join(tmpdir(), 'onec-temp-ib-'));
      tempIbDir = join(tempDir, 'ib');
      targetFileDbPath = tempIbDir;
      if (hasIbcmd) {
        await execRunner(ibcmdExe, ['infobase', 'create', `--db-path=${tempIbDir}`], { timeoutMs: 60000, timeout: 60000 });
      } else {
        await execRunner(exe1cv8, ['CREATEINFOBASE', `File="${tempIbDir}";`], { timeoutMs: 60000, timeout: 60000 });
      }
    }

    if ((normAction === 'compile_epf' || normAction === 'compile_erf' || normAction === 'compile_cf' || normAction === 'compile_cfe') && absOut) {
      await mkdir(dirname(absOut), { recursive: true });
    } else if ((normAction === 'dump_epf' || normAction === 'dump_erf') && absOut) {
      await mkdir(absOut, { recursive: true });
    }

    const isCompileOut = normAction === 'compile_epf' || normAction === 'compile_erf' || normAction === 'compile_cf' || normAction === 'compile_cfe';
    const outBefore = (isCompileOut && absOut) ? snapshotBuildOutput(absOut) : null;

    let ibcmdFallback = false;
    const ibcmdLogParts = [];
    const canUseIbcmd = Boolean(targetFileDbPath && hasIbcmd && enginePref !== 'designer');
    if (canUseIbcmd) {
      if (normAction === 'compile_epf' || normAction === 'compile_erf') {
        ibcmdDataDir = join(tmpdir(), `onec-ibcmd-data-${process.pid}-${randomBytes(4).toString('hex')}`);
        mkdirSync(ibcmdDataDir, { recursive: true });
      }
      const ibcmdSteps = buildIbcmdArgsForAction({
        action: normAction,
        dbPath: targetFileDbPath,
        sourcePath: absSrc,
        outputPath: absOut,
        extensionName: extName,
        user: isOsAuth ? '' : standUser,
        password: isOsAuth ? '' : standPwd,
        dataDir: ibcmdDataDir,
        threads,
      });
      if (ibcmdSteps && ibcmdSteps.length > 0) {
        let ibFailed = false;
        let ibExitCode = 0;
        for (const stepArgs of ibcmdSteps) {
          try {
            const res = await execRunner(ibcmdExe, stepArgs, { timeoutMs, timeout: timeoutMs });
            const outText = [
              Buffer.isBuffer(res?.stdout) ? decode1cLogBuffer(res.stdout) : String(res?.stdout || ''),
              Buffer.isBuffer(res?.stderr) ? decode1cLogBuffer(res.stderr) : String(res?.stderr || ''),
            ].filter(Boolean).join('\n').trim();
            if (outText) ibcmdLogParts.push(outText);
          } catch (err) {
            ibFailed = true;
            ibExitCode = Number(err?.code || 1);
            const errOut = [
              Buffer.isBuffer(err?.stdout) ? decode1cLogBuffer(err.stdout) : String(err?.stdout || ''),
              Buffer.isBuffer(err?.stderr) ? decode1cLogBuffer(err.stderr) : String(err?.stderr || ''),
              String(err?.message || ''),
            ].filter(Boolean).join('\n').trim();
            if (errOut) ibcmdLogParts.push(errOut);
            break;
          }
        }
        const outCheck = (!ibFailed && isCompileOut && absOut) ? inspectBuildOutput(absOut, outBefore) : { ok: true, sizeBytes: null };
        const outputSizeBytes = (isCompileOut && absOut && existsSync(absOut)) ? statSync(absOut).size : null;
        const missingOrEmptyOutput = !ibFailed && isCompileOut && Boolean(absOut) && !outCheck.ok;

        if (!ibFailed && !missingOrEmptyOutput) {
          const logText = ibcmdLogParts.join('\n').trim();
          const problems = normAction === 'check_config' ? parse1cCheckConfigProblems(logText) : [];
          const checkErrors = problems.filter((p) => String(p?.severity || '').toLowerCase() === 'error').length;
          const checkWarnings = problems.filter((p) => String(p?.severity || '').toLowerCase() === 'warning').length;
          const checkOk = normAction !== 'check_config' || checkErrors === 0;
          return {
            ok: checkOk,
            exitCode: checkOk ? 0 : 1,
            engine: 'ibcmd',
            action,
            outputPath: absOut,
            ...(outputSizeBytes !== null ? { outputSizeBytes } : {}),
            usedTempIb: Boolean(tempIbDir),
            log: logText,
            problems,
            ...(normAction === 'check_config' ? { errorsCount: checkErrors, warningsCount: checkWarnings } : {}),
            ...(!checkOk ? { error: `Проверка конфигурации (ibcmd) обнаружила ошибок: ${checkErrors}.` } : {}),
          };
        }

        const allowFallback = enginePref === 'auto' && has1cv8;
        if (allowFallback) {
          ibcmdFallback = true;
          // Clean up any partial file created by a failed ibcmd run when no prior output existed.
          if (isCompileOut && absOut && !outBefore && existsSync(absOut)) {
            await rm(absOut, { force: true }).catch(() => {});
          }
        } else {
          const logText = ibcmdLogParts.join('\n').trim();
          const problems = normAction === 'check_config' ? parse1cCheckConfigProblems(logText) : [];
          return {
            ok: false,
            exitCode: ibFailed ? ibExitCode : 1,
            engine: 'ibcmd',
            action,
            outputPath: absOut,
            ...(outputSizeBytes !== null ? { outputSizeBytes } : {}),
            ...(missingOrEmptyOutput ? { error: `ibcmd завершился с кодом 0, но ${outCheck.error}` } : {}),
            usedTempIb: Boolean(tempIbDir),
            log: logText,
            problems,
          };
        }
      }
    }

    // Snapshot immediately before Designer starts so partial leftover output from failed ibcmd cannot pass.
    const designerOutBefore = (isCompileOut && absOut) ? snapshotBuildOutput(absOut) : null;
    const args = ['DESIGNER'];
    if (targetFileDbPath) {
      args.push('/F', targetFileDbPath);
    } else {
      args.push('/S', `${standServer}\\${standRef}`);
    }

    if (isOsAuth) {
      args.push('/WA+');
    } else if (standUser) {
      args.push('/N', standUser);
      if (standPwd) args.push('/P', standPwd);
    }
    if (stand?.unlockCode || stand?.unlock_code) {
      args.push('/UC', String(stand.unlockCode || stand.unlock_code).trim());
    }

    const opSteps = [];
    if (normAction === 'compile_epf' || normAction === 'compile_erf') {
      opSteps.push(['/LoadExternalDataProcessorOrReportFromFiles', absSrc, absOut]);
    } else if (normAction === 'dump_epf' || normAction === 'dump_erf') {
      opSteps.push(['/DumpExternalDataProcessorOrReportToFiles', absOut, absSrc]);
    } else if (normAction === 'compile_cf') {
      opSteps.push(['/LoadConfigFromFiles', absSrc]);
      if (absOut) opSteps.push(['/DumpCfg', absOut]);
    } else if (normAction === 'compile_cfe') {
      if (!extName) throw new Error('compile_cfe requires extensionName.');
      opSteps.push(['/LoadConfigFromFiles', absSrc, '-Extension', extName]);
      if (absOut) opSteps.push(['/DumpCfg', absOut, '-Extension', extName]);
    } else if (normAction === 'check_config') {
      opSteps.push(extName ? ['/CheckConfig', '-Extension', extName] : ['/CheckConfig', '-ThinClient', '-WebClient', '-Server']);
    }

    let exitCode = 0;
    const designerLogs = [];
    for (const step of opSteps) {
      const fullArgs = [...args, ...step, '/DisableStartupDialogs', '/DisableStartupMessages', '/Out', logFile];
      let runArgs = fullArgs;
      if (fullArgs.includes('/P')) {
        paramFile = await writeLocked1cParamFile(fullArgs, 'onec-1c-build');
        runArgs = ['/@', paramFile];
      }
      try {
        await execRunner(exe1cv8, runArgs, { timeoutMs, timeout: timeoutMs });
      } catch (err) {
        exitCode = Number(err?.code || 1);
      } finally {
        if (paramFile) {
          await rm(paramFile, { force: true }).catch(() => {});
          paramFile = '';
        }
      }
      if (existsSync(logFile)) {
        const txt = decode1cLogBuffer(await readFile(logFile)).trim();
        if (txt) designerLogs.push(txt);
        await rm(logFile, { force: true }).catch(() => {});
      }
      if (exitCode !== 0) break;
    }

    const logText = [...(ibcmdFallback ? ibcmdLogParts : []), ...designerLogs].filter(Boolean).join('\n').trim();
    const problems = normAction === 'check_config' ? parse1cCheckConfigProblems(logText) : [];
    const checkErrors = problems.filter((p) => String(p?.severity || '').toLowerCase() === 'error').length;
    const checkWarnings = problems.filter((p) => String(p?.severity || '').toLowerCase() === 'warning').length;
    const designerOutCheck = (exitCode === 0 && isCompileOut && absOut) ? inspectBuildOutput(absOut, designerOutBefore) : { ok: true, sizeBytes: null };
    const outputSizeBytes = (isCompileOut && absOut && existsSync(absOut)) ? statSync(absOut).size : null;
    const ok = exitCode === 0
      && (!isCompileOut || !absOut || designerOutCheck.ok)
      && (normAction !== 'check_config' || checkErrors === 0);
    return {
      ok,
      exitCode: ok ? 0 : (exitCode || 1),
      engine: 'designer',
      ...(ibcmdFallback ? { ibcmdFallback: true } : {}),
      action,
      outputPath: absOut,
      ...(outputSizeBytes !== null ? { outputSizeBytes } : {}),
      usedTempIb: Boolean(tempIbDir),
      log: logText,
      problems,
      ...(normAction === 'check_config' ? { errorsCount: checkErrors, warningsCount: checkWarnings } : {}),
      ...(!ok && normAction === 'check_config' && checkErrors > 0 ? { error: `Проверка конфигурации (1cv8) обнаружила ошибок: ${checkErrors}.` } : {}),
      ...(!ok && exitCode === 0 && isCompileOut && absOut && !designerOutCheck.ok ? { error: `1cv8 завершился с кодом 0, но ${designerOutCheck.error}` } : {}),
      ...(!ok && exitCode === 0 && isCompileOut && absOut && !designerOutCheck.ok ? { error: `1cv8.exe завершился с кодом 0, но ${designerOutCheck.error}` } : {}),
    };
  } finally {
    if (paramFile) await rm(paramFile, { force: true }).catch(() => {});
    await rm(logFile, { force: true }).catch(() => {});
    if (ibcmdDataDir) await rm(ibcmdDataDir, { recursive: true, force: true }).catch(() => {});
    if (tempDir) await rm(tempDir, { recursive: true, force: true }).catch(() => {});
  }
  }; // end runBuildCore

  if (isMutatingStandOp) {
    return withInfobaseWriteLock(
      standFileCheck
        ? { kind: 'file', filePath: resolve(standFileCheck) }
        : { kind: 'server', server: standServerCheck, ref: standRefCheck },
      runBuildCore,
      { op: `onec_build_artifact (${normAction})` },
    );
  }
  return runBuildCore();
}

export const DEFAULT_UNSAFE_ACTION_PROTECTION_REGEX = '.*(test|dev|daily|copy|preprod|mini|smoke|sandbox|temp|onec-temp).*';

const PROD_UNSAFE_ACTION_SAMPLES = Object.freeze([
  'prod',
  'production',
  'prd',
  'live',
  'master_prod',
  'прод',
  'erp_prod',
  'Srvr="app-prod";Ref="prod";',
  'Srvr="1c-production";Ref="erp_prod";',
  'Srvr="srv-live";Ref="live";',
  'Документооборот',
  'Управление торговлей',
  'Бухгалтерия предприятия',
]);

function escapeRegexLiteral(str) {
  return String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function normalizeDevStandsForConf(devKit = null) {
  const dk = devKit && typeof devKit === 'object' ? devKit : {};
  const rawList = Array.isArray(dk.stands) ? dk.stands : [];
  const out = [];
  for (const item of rawList) {
    if (!item || typeof item !== 'object') continue;
    const role = String(item.role || 'dev').trim().toLowerCase();
    if (role !== 'dev' && role !== 'test') continue;
    const id = String(item.id || '').trim();
    if (!id) continue;
    const kindRaw = String(item.kind || '').trim().toLowerCase();
    const filePath = String(item.filePath || item.file_path || '').trim();
    const server = String(item.server || '').trim();
    const kind = ['file', 'server', 'http'].includes(kindRaw)
      ? kindRaw
      : (filePath ? 'file' : (server ? 'server' : 'http'));
    out.push({
      id,
      name: String(item.name || id).trim(),
      kind,
      filePath,
      server,
      ref: String(item.ref || '').trim(),
      disableUnsafeActionProtection: Boolean(item.disableUnsafeActionProtection),
    });
  }
  return out;
}

export function resolveUser1cClientConfPath() {
  if (process.platform === 'win32') {
    const appData = String(process.env.APPDATA || '').trim() || join(homedir(), 'AppData', 'Roaming');
    return join(appData, '1C', '1cv8', 'conf', 'conf.cfg');
  }
  return join(homedir(), '.1cv8', '1C', '1cv8', 'conf', 'conf.cfg');
}

export function resolveDefault1cClientConfPath(platformBinDir = '') {
  if (process.platform === 'win32') {
    const cleanBin = String(platformBinDir || '').trim();
    if (cleanBin) {
      const binConf = join(cleanBin, 'conf', 'conf.cfg');
      if (existsSync(binConf)) {
        try {
          const raw = readFileSync(binConf, 'utf8').replace(/^\uFEFF/, '');
          const m = raw.match(/^\s*ConfLocation\s*=\s*(.+)\s*$/im);
          if (m && m[1]) {
            const loc = m[1].trim().replace(/^["']|["']$/g, '');
            if (loc) return join(loc, 'conf.cfg');
          }
        } catch { /* ignore */ }
      }
    }
    const progFiles = String(process.env.ProgramFiles || 'C:\\Program Files').trim();
    const progData = String(process.env.ProgramData || 'C:\\ProgramData').trim();
    const candidates = [
      join(progFiles, '1cv8', 'conf', 'conf.cfg'),
      join(progData, '1C', '1cv8', 'conf', 'conf.cfg'),
    ];
    for (const c of candidates) {
      if (existsSync(c)) return c;
    }
    const appData = String(process.env.APPDATA || '').trim() || join(homedir(), 'AppData', 'Roaming');
    return join(appData, '1C', '1cv8', 'conf', 'conf.cfg');
  }
  return join(homedir(), '.1cv8', '1C', '1cv8', 'conf', 'conf.cfg');
}

/**
 * Validates that a `DisableUnsafeActionProtection` regex is syntactically valid
 * and NEVER matches production 1C infobases or acts as an unrestricted wildcard.
 */
export function validateUnsafeActionRegex(rawPattern) {
  const pattern = String(rawPattern ?? '').trim();
  if (!pattern) {
    return { ok: false, error: 'Укажите непустое регулярное выражение для тестовых/dev баз.' };
  }
  if (pattern.length > 600) {
    return { ok: false, error: 'Регулярное выражение слишком длинное (максимум 600 символов).' };
  }
  if (/[\r\n]/.test(pattern)) {
    return { ok: false, error: 'Регулярное выражение не может содержать переносы строк.' };
  }
  if (/^\^?(?:\.\*|\.\+|\*|\(\.\*\)|\(\.\+\))\$?$/.test(pattern) || pattern === '^' || pattern === '$') {
    return { ok: false, error: 'Запрещено отключать защиту от опасных действий для всех баз (шаблон «.*»). Укажите шаблон только для тестовых/dev/временных баз.' };
  }
  let rx;
  try {
    rx = new RegExp(pattern, 'i');
  } catch (err) {
    return { ok: false, error: `Некорректное регулярное выражение: ${err?.message || err}` };
  }
  const matchedProd = PROD_UNSAFE_ACTION_SAMPLES.filter((sample) => rx.test(sample));
  if (matchedProd.length > 0) {
    return {
      ok: false,
      matchedProdSamples: matchedProd,
      error: `Шаблон запрещён: совпадает с продовыми базами/серверами (${matchedProd.slice(0, 4).join(', ')}). Отключать предупреждение безопасности можно только для тестовых/dev/временных баз.`,
    };
  }
  return { ok: true, pattern };
}

export function buildEffectiveUnsafeActionRegex(devKit = null) {
  const dk = devKit && typeof devKit === 'object' ? devKit : {};
  const cfg = dk.unsafeActionProtection && typeof dk.unsafeActionProtection === 'object'
    ? dk.unsafeActionProtection
    : {};
  const stands = normalizeDevStandsForConf(dk);
  const standTokens = [];
  const seenTokens = new Set();
  const enabledStands = [];

  for (const st of stands) {
    if (!st.disableUnsafeActionProtection) continue;
    if (st.kind === 'http') continue;
    enabledStands.push(st.id);

    const primaryChecks = [];
    if (st.kind === 'server') {
      if (st.server) primaryChecks.push(st.server);
      if (st.ref) primaryChecks.push(st.ref);
    } else if (st.kind === 'file' && st.filePath) {
      primaryChecks.push(st.filePath);
      const base = basename(st.filePath.replace(/[\\/]+$/, ''));
      if (base && base.length >= 3) primaryChecks.push(base);
    }
    for (const rawPrimary of primaryChecks) {
      const tok = String(rawPrimary || '').trim();
      if (!tok || tok.length < 3) continue;
      const primaryCheck = validateUnsafeActionRegex(`.*${escapeRegexLiteral(tok)}.*`);
      if (!primaryCheck.ok) {
        return {
          ok: false,
          active: false,
          regex: '',
          standIds: enabledStands,
          error: `Отключение предупреждения безопасности запрещено для продовой базы «${st.name || st.ref || st.id}»: ${primaryCheck.error}`,
          matchedProdSamples: primaryCheck.matchedProdSamples,
        };
      }
    }

    const candidates = [];
    if (st.kind === 'server' && st.ref) {
      candidates.push(st.ref);
    } else if (st.kind === 'file' && st.filePath) {
      const base = basename(st.filePath.replace(/[\\/]+$/, ''));
      if (base && base.length >= 3) candidates.push(base);
      else candidates.push(st.filePath);
    }
    if (st.name && st.name.length >= 3 && !/^(?:база|тест|1с)$/i.test(st.name)) {
      candidates.push(st.name);
    }
    for (const rawTok of candidates) {
      const tok = String(rawTok || '').trim();
      if (!tok || tok.length < 3) continue;
      const singleCheck = validateUnsafeActionRegex(`.*${escapeRegexLiteral(tok)}.*`);
      if (!singleCheck.ok) continue;
      const esc = escapeRegexLiteral(tok);
      const key = esc.toLowerCase();
      if (!seenTokens.has(key)) {
        seenTokens.add(key);
        standTokens.push(esc);
      }
    }
  }

  const globalEnabled = Boolean(cfg.enabled);
  const globalRaw = String(cfg.regex ?? '').trim();
  const parts = [];

  if (globalEnabled) {
    const check = validateUnsafeActionRegex(globalRaw || DEFAULT_UNSAFE_ACTION_PROTECTION_REGEX);
    if (!check.ok) {
      return {
        ok: false,
        active: false,
        regex: '',
        standIds: enabledStands,
        error: check.error,
        matchedProdSamples: check.matchedProdSamples,
      };
    }
    parts.push(check.pattern);
  }

  if (standTokens.length > 0) {
    parts.push(`.*(${standTokens.join('|')}).*`);
  }

  if (parts.length === 0) {
    return {
      ok: true,
      active: false,
      regex: '',
      standIds: enabledStands,
      globalEnabled,
    };
  }

  const combined = parts.length === 1 ? parts[0] : parts.map((p) => `(${p})`).join('|');
  const finalCheck = validateUnsafeActionRegex(combined);
  if (!finalCheck.ok) {
    return {
      ok: false,
      active: false,
      regex: '',
      standIds: enabledStands,
      error: finalCheck.error,
      matchedProdSamples: finalCheck.matchedProdSamples,
    };
  }
  return {
    ok: true,
    active: true,
    regex: finalCheck.pattern,
    standIds: enabledStands,
    globalEnabled,
  };
}

export function inspect1cClientConfCfg(confPath = resolveDefault1cClientConfPath()) {
  const target = resolve(String(confPath || resolveDefault1cClientConfPath()));
  if (!existsSync(target)) {
    return {
      confPath: target,
      exists: false,
      hasDirective: false,
      currentRegex: '',
      linesCount: 0,
    };
  }
  try {
    const raw = readFileSync(target, 'utf8').replace(/^\uFEFF/, '');
    const lines = raw.split(/\r?\n/);
    let currentRegex = '';
    let hasDirective = false;
    for (const line of lines) {
      const m = line.match(/^\s*DisableUnsafeActionProtection\s*=\s*(.*)\s*$/i);
      if (m) {
        hasDirective = true;
        currentRegex = String(m[1] || '').trim();
      }
    }
    return {
      confPath: target,
      exists: true,
      hasDirective,
      currentRegex,
      linesCount: lines.filter((l) => l.trim().length > 0).length,
    };
  } catch (err) {
    return {
      confPath: target,
      exists: true,
      hasDirective: false,
      currentRegex: '',
      error: String(err?.message || err),
    };
  }
}

export function syncUnsafeActionProtectionConfCfg({
  devKit = null,
  confPath = resolveUser1cClientConfPath(),
  dryRun = false,
} = {}) {
  const target = resolve(String(confPath || resolveUser1cClientConfPath()));
  const eff = buildEffectiveUnsafeActionRegex(devKit);
  if (!eff.ok) {
    return {
      ok: false,
      confPath: target,
      error: eff.error,
      matchedProdSamples: eff.matchedProdSamples,
    };
  }
  const existed = existsSync(target);
  const origRaw = existed ? readFileSync(target, 'utf8').replace(/^\uFEFF/, '') : '';
  const origLines = existed ? origRaw.split(/\r?\n/) : [];
  const keptLines = origLines.filter((l) => !/^\s*DisableUnsafeActionProtection\s*=/i.test(l));
  while (keptLines.length > 0 && keptLines[keptLines.length - 1] === '') {
    keptLines.pop();
  }

  if (!eff.active) {
    if (!existed) {
      return { ok: true, changed: false, active: false, regex: '', standIds: eff.standIds, confPath: target };
    }
    const nextRaw = keptLines.length > 0 ? `${keptLines.join('\r\n')}\r\n` : '';
    const changed = nextRaw !== origRaw;
    if (changed && !dryRun) {
      try {
        if (!existsSync(`${target}.bak-onec`)) writeFileSync(`${target}.bak-onec`, origRaw, 'utf8');
        writeFileSync(target, nextRaw, 'utf8');
      } catch (err) {
        return {
          ok: false,
          confPath: target,
          error: `Нет прав на изменение ${target}: ${err?.message || err}`,
        };
      }
    }
    return { ok: true, changed, active: false, regex: '', standIds: eff.standIds, confPath: target };
  }

  const nextLines = [...keptLines, `DisableUnsafeActionProtection=${eff.regex}`];
  const nextRaw = `${nextLines.join('\r\n')}\r\n`;
  const changed = !existed || nextRaw !== origRaw;
  if (changed && !dryRun) {
    try {
      mkdirSync(dirname(target), { recursive: true });
      if (existed && !existsSync(`${target}.bak-onec`)) {
        writeFileSync(`${target}.bak-onec`, origRaw, 'utf8');
      }
      writeFileSync(target, nextRaw, 'utf8');
    } catch (err) {
      return {
        ok: false,
        confPath: target,
        error: `Нет прав на изменение ${target} (для системного conf.cfg требуются права администратора): ${err?.message || err}`,
      };
    }
  }
  return {
    ok: true,
    changed,
    active: true,
    regex: eff.regex,
    standIds: eff.standIds,
    confPath: target,
  };
}
