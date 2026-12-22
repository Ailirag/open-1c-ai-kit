// Clean-room MIT Vanessa Automation (BDD) runner for 1C dev/test infobases.
// Uses official GitHub release artifacts with mandatory SHA-256 verification,
// 1C `conf.cfg` DisableUnsafeActionProtection check + startup watchdog (NO OS UI auto-clicker),
// inter-process infobase write locking on extension install/flags, and JUnit XML aggregation.
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { inflateRawSync } from 'node:zlib';
import { withInfobaseWriteLock } from './infobase-lock.js';
import { createOnecOps, standAddress } from './onec-ext-ops.js';
import {
  DEFAULT_TEST_CLIENT_PORT,
  DEFAULT_VANESSA_EXTENSION,
  DEFAULT_VANESSA_FEATURES_DIR,
  VANESSA_EPF_FILE,
  VANESSA_EPF_GITHUB_ZIP_SHA256,
  VANESSA_EPF_GITHUB_ZIP_URL,
  VANESSA_EPF_ZIP_ENTRY,
  VANESSA_KNOWN_SHA256,
  VA_EXTENSION_CFE_FILE,
  VA_EXTENSION_GITHUB_URL,
} from './vanessa-defaults.js';
import {
  DEFAULT_PRECHECK_TIMEOUT_SEC,
  canAgentInstallYaxunit,
  createDefaultParamFileWriter,
  decode1cLogBuffer,
  defaultHttpsFetch,
  findMissingExtensions,
  isProdTestTarget,
  parseJUnitReport,
} from './yaxunit-runner.js';

export { DEFAULT_TEST_CLIENT_PORT, DEFAULT_VANESSA_EXTENSION };
export const DEFAULT_VANESSA_TIMEOUT_SEC = 1800;
export const DEFAULT_VANESSA_STARTUP_TIMEOUT_SEC = 240;
export const VANESSA_RELEASES_PAGE = 'https://github.com/Pr-Mex/vanessa-automation/releases';
export const VANESSA_TEST_CLIENT_NAME = 'Open1C TestClient';

export const VANESSA_STATUS_MEANING = Object.freeze({
  0: 'ошибок нет',
  1: 'есть упавшие сценарии',
  2: 'ошибка подключения клиента тестирования или контекста',
  3: 'сценарии не найдены',
  4: 'не удалась тихая установка VanessaExt',
});

const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');
const normalizeSha256 = (v) => {
  const s = String(v || '').trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(s) ? s : '';
};
const cleanList = (v) => (Array.isArray(v) ? v : (v ? [v] : []))
  .map((x) => String(x ?? '').trim())
  .filter(Boolean);
const standFilePathOf = (stand) => String(stand?.filePath || stand?.file_path || '').trim();
const isOsAuth = (stand) => stand?.authMode === 'os' || stand?.auth_mode === 'windows';

/** Cache directory for downloaded Vanessa Automation files: `~/.onec-ai/vanessa` (`ONEC_VANESSA_CACHE_DIR`). */
export function defaultVanessaCacheDir() {
  return process.env.ONEC_VANESSA_CACHE_DIR || join(homedir(), '.onec-ai', 'vanessa');
}

const FILE_KINDS = Object.freeze({
  epf: {
    ext: /\.epf$/i,
    cacheRe: /^vanessa-automation.*\.epf$/i,
    pinnedName: VANESSA_EPF_FILE,
    title: 'обработка Vanessa Automation (.epf)',
    argName: 'vanessaEpfPath',
    pathSetting: 'vanessaEpfPath',
    urlSetting: 'vanessaEpfUrl',
    shaSetting: 'vanessaEpfSha256',
    builtIn: [
      { url: VANESSA_EPF_GITHUB_ZIP_URL, source: 'github', zip: { entry: VANESSA_EPF_ZIP_ENTRY, sha256: VANESSA_EPF_GITHUB_ZIP_SHA256 } },
    ],
  },
  cfe: {
    ext: /\.cfe$/i,
    cacheRe: /^VAExtension.*\.cfe$/i,
    pinnedName: VA_EXTENSION_CFE_FILE,
    title: 'расширение VAExtension (.cfe)',
    argName: 'vanessaExtensionCfePath',
    pathSetting: 'vanessaExtensionCfePath',
    urlSetting: 'vanessaExtensionCfeUrl',
    shaSetting: 'vanessaExtensionCfeSha256',
    builtIn: [
      { url: VA_EXTENSION_GITHUB_URL, source: 'github' },
    ],
  },
});

/** Extract a single file from a ZIP buffer in memory (methods 0=store and 8=deflate). */
export function extractZipEntry(zipBuf, entryName) {
  const buf = Buffer.isBuffer(zipBuf) ? zipBuf : Buffer.from(zipBuf);
  const want = String(entryName || '').toLowerCase();
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('это не zip-архив (нет оглавления)');
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  for (let n = 0; n < count; n += 1) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw new Error('оглавление zip повреждено');
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localOff = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString('utf8');
    p += 46 + nameLen + extraLen + commentLen;
    if (name.split('/').pop().toLowerCase() !== want) continue;
    if (buf.readUInt32LE(localOff) !== 0x04034b50) throw new Error(`запись ${name} в zip повреждена`);
    const start = localOff + 30 + buf.readUInt16LE(localOff + 26) + buf.readUInt16LE(localOff + 28);
    const data = buf.subarray(start, start + compSize);
    let out;
    if (method === 0) out = Buffer.from(data);
    else if (method === 8) out = inflateRawSync(data);
    else throw new Error(`метод сжатия ${method} для ${name} не поддерживается`);
    if (out.length !== size) throw new Error(`размер ${name} после распаковки не совпал`);
    return out;
  }
  throw new Error(`в архиве нет файла ${entryName}`);
}

/**
 * Resolve Vanessa `.epf` or `VAExtension.cfe` with mandatory SHA-256 verification.
 * Order: argument -> setting path -> local cache -> custom HTTPS URL -> official GitHub release.
 */
export async function resolveVanessaFile(kind, { argPath = '', settingPath = '', settingUrl = '', settingSha256 = '' } = {}, deps = {}) {
  const k = FILE_KINDS[kind];
  if (!k) return { ok: false, error: `Неизвестный тип файла VA: ${kind}` };
  const cacheDir = deps.cacheDir || defaultVanessaCacheDir();
  const pinnedSha = normalizeSha256(settingSha256);
  if (String(settingSha256 || '').trim() && !pinnedSha) {
    return { ok: false, error: `${k.shaSetting}: нужен SHA-256 из 64 шестнадцатеричных символов, получено «${String(settingSha256).trim()}».` };
  }
  const expectedFor = (name) => pinnedSha || VANESSA_KNOWN_SHA256[basename(String(name || ''))] || '';
  const hint = `Нужна ${k.title}. Варианты: путь в аргументе ${k.argName}, файл ${k.pinnedName} в ${cacheDir}, либо https-адрес ${k.urlSetting} + ${k.shaSetting}. Релизы: ${VANESSA_RELEASES_PAGE}`;

  for (const [p, source, label] of [[argPath, 'argument', k.argName], [settingPath, 'setting', `настройка ${k.pathSetting}`]]) {
    const v = String(p || '').trim();
    if (!v) continue;
    const abs = resolve(v);
    if (!existsSync(abs) || !k.ext.test(abs)) {
      return { ok: false, error: `Файл не найден или имеет неверное расширение: ${abs} (${label}).`, hint };
    }
    const sha256 = sha256Hex(readFileSync(abs));
    const expected = expectedFor(abs);
    if (!expected) {
      return { ok: false, error: `Для ${abs} не задан SHA-256 (${k.shaSetting}), файл без проверки не используется.`, hint };
    }
    if (sha256 !== expected) {
      return { ok: false, error: `SHA-256 файла ${abs} (${sha256}) не совпадает с ожидаемым (${expected}). Запуск остановлен.`, hint };
    }
    return { ok: true, path: abs, source, sha256, sha256Verified: true };
  }

  const attempts = [];
  try {
    const cached = readdirSync(cacheDir)
      .filter((n) => k.cacheRe.test(n))
      .map((n) => ({ n, p: join(cacheDir, n), t: statSync(join(cacheDir, n)).mtimeMs }))
      .sort((a, b) => (Number(b.n === k.pinnedName) - Number(a.n === k.pinnedName)) || (b.t - a.t));
    for (const c of cached) {
      const expected = expectedFor(c.n);
      if (!expected) { attempts.push(`${c.n} в кэше: неизвестный SHA-256, пропущен`); continue; }
      const sha256 = sha256Hex(readFileSync(c.p));
      if (sha256 !== expected) { attempts.push(`${c.n} в кэше: SHA-256 не совпал, пропущен`); continue; }
      return { ok: true, path: c.p, source: 'cache', sha256, sha256Verified: true };
    }
  } catch { /* cache absent */ }

  const timeoutMs = Number(deps.timeoutMs) || 180000;
  const fetchFn = deps.fetchFn || ((u, opts) => defaultHttpsFetch(u, { headers: opts?.headers, timeoutMs }));
  const candidates = [];
  const customUrl = String(settingUrl || '').trim();
  if (customUrl) {
    const isZipUrl = /\.zip$/i.test(customUrl.split('?')[0]);
    candidates.push({
      url: customUrl,
      source: 'url',
      ...(isZipUrl && kind === 'epf' ? { zip: { entry: VANESSA_EPF_ZIP_ENTRY, sha256: customUrl === VANESSA_EPF_GITHUB_ZIP_URL ? VANESSA_EPF_GITHUB_ZIP_SHA256 : '' } } : {}),
    });
  }
  candidates.push(...k.builtIn);
  const seen = new Set();
  for (const cand of candidates) {
    if (seen.has(cand.url)) continue;
    seen.add(cand.url);
    if (!/^https:\/\//i.test(cand.url)) { attempts.push(`${cand.url}: нужен адрес https://`); continue; }
    let urlName = '';
    try { urlName = decodeURIComponent(basename(new URL(cand.url).pathname)); } catch { /* ignore */ }
    const fileName = !cand.zip && k.ext.test(urlName) && k.cacheRe.test(urlName) ? urlName : k.pinnedName;
    const expected = cand.source === 'url' ? expectedFor(fileName) : VANESSA_KNOWN_SHA256[k.pinnedName];
    if (!expected) { attempts.push(`${cand.url}: не задан SHA-256 (${k.shaSetting}), скачивание без проверки не выполняется`); continue; }
    const headers = { 'User-Agent': 'open-1c-ai-kit' };
    let buf;
    try {
      const r = await fetchFn(cand.url, { headers, redirect: 'follow' });
      if (!r?.ok) {
        attempts.push(`${cand.url}: HTTP ${r?.status ?? '?'}`);
        continue;
      }
      buf = Buffer.from(await r.arrayBuffer());
    } catch (err) {
      attempts.push(`${cand.url}: ${String(err?.message || err)}`);
      continue;
    }
    if (!buf || buf.length === 0) { attempts.push(`${cand.url}: пустой ответ`); continue; }
    if (cand.zip) {
      if (cand.zip.sha256) {
        const zipSha = sha256Hex(buf);
        if (zipSha !== cand.zip.sha256) { attempts.push(`${cand.url}: SHA-256 архива ${zipSha} не совпал с ${cand.zip.sha256}`); continue; }
      }
      try {
        buf = extractZipEntry(buf, cand.zip.entry);
      } catch (err) {
        attempts.push(`${cand.url}: ${String(err?.message || err)}`);
        continue;
      }
    }
    const sha256 = sha256Hex(buf);
    if (sha256 !== expected) { attempts.push(`${cand.url}: SHA-256 ${sha256} не совпал с ожидаемым ${expected}`); continue; }
    const target = join(cacheDir, fileName);
    try {
      mkdirSync(cacheDir, { recursive: true });
      writeFileSync(`${target}.part`, buf);
      renameSync(`${target}.part`, target);
    } catch (err) {
      return { ok: false, error: `${k.title} скачана, но не сохранена в ${cacheDir}: ${String(err?.message || err)}` };
    }
    return { ok: true, path: target, source: cand.source, url: cand.url, sha256, sha256Verified: true, ...(attempts.length ? { attempts } : {}) };
  }
  return {
    ok: false,
    error: `Не удалось получить ${k.title}: ${attempts.join('; ') || 'источники не заданы'}.`,
    hint,
  };
}

/** Locate thin client `1cv8c` alongside `1cv8` in the same platform `bin` directory. */
export function findThinClientNear(exePath) {
  if (!exePath) return '';
  const p = join(dirname(exePath), process.platform === 'win32' ? '1cv8c.exe' : '1cv8c');
  return existsSync(p) ? p : '';
}

export function buildInfobaseConnectionString(stand) {
  const q = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  return stand?.kind === 'file' ? `File=${q(standFilePathOf(stand))};` : `Srvr=${q(stand?.server)};Ref=${q(stand?.ref)};`;
}

export function buildTestClientExtraParams(stand, { password = '' } = {}) {
  const q = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const parts = [];
  if (!isOsAuth(stand) && stand?.user) {
    parts.push(`/N${q(stand.user)}`);
    if (password) parts.push(`/P${q(password)}`);
  }
  if (stand?.unlockCode) parts.push(`/UC${q(stand.unlockCode)}`);
  return parts.join(' ');
}

export function buildVAParams({
  featuresDir,
  workDir,
  stand,
  password = '',
  tags,
  excludeTags,
  scenarios,
  testClientPort = DEFAULT_TEST_CLIENT_PORT,
} = {}) {
  const junitDir = join(workDir, 'junit');
  const params = {
    'КаталогФич': featuresDir,
    'ВыполнитьСценарии': true,
    'ЗавершитьРаботуСистемы': true,
    'ЗакрытьTestClientПослеЗапускаСценариев': true,
    'ЗакрыватьКлиентТестированияПринудительно': true,
    'ТаймаутПередПринудительнымЗакрытиемКлиентаТестирования': 10,
    'МодальноеОкноПриЗапускеКлиентаТестированияЭтоОшибка': true,
    'ВыгрузитьPIDTestManager': true,
    'ИмяФайлаPIDTestManager': join(workDir, 'testmanager.pid'),
    'ДелатьОтчетВФорматеjUnit': true,
    'КаталогOutputjUnit': junitDir,
    'КаталогВыгрузкиJUnit': junitDir,
    'ВыгружатьСтатусВыполненияСценариевВФайл': true,
    'ПутьКФайлуДляВыгрузкиСтатусаВыполненияСценариев': join(workDir, 'status.txt'),
    'ДелатьЛогВыполненияСценариевВТекстовыйФайл': true,
    'ИмяФайлаЛогВыполненияСценариев': join(workDir, 'va.log'),
    'КлиентыТестирования': [{
      'Имя': VANESSA_TEST_CLIENT_NAME,
      'Синоним': 'Клиент тестирования Open 1C AI Kit',
      'ПутьКИнфобазе': buildInfobaseConnectionString(stand),
      'ПортЗапускаТестКлиента': Number(testClientPort) || DEFAULT_TEST_CLIENT_PORT,
      'ДопПараметры': buildTestClientExtraParams(stand, { password }),
      'ТипКлиента': 'Тонкий',
      'ИмяКомпьютера': 'localhost',
      'АктивизироватьСтроку': true,
    }],
  };
  const tg = cleanList(tags);
  const ex = cleanList(excludeTags);
  const sc = cleanList(scenarios);
  if (tg.length) params['СписокТеговОтбор'] = tg;
  if (ex.length) params['СписокТеговИсключение'] = ex;
  if (sc.length) params['СписокСценариевДляВыполнения'] = sc;
  return params;
}

export function parseVanessaStatus(text) {
  const clean = String(text ?? '').replace(/^\uFEFF/, '').trim();
  if (!/^-?\d+$/.test(clean)) return null;
  const code = Number(clean);
  return Number.isSafeInteger(code) ? code : null;
}

export function checkUnsafeActionProtection(conf, stand) {
  if (!conf || typeof conf !== 'object') return { known: false };
  const connection = buildInfobaseConnectionString(stand);
  const regex = String(conf.currentRegex || '').trim();
  if (!conf.hasDirective || !regex) return { known: true, covered: false, connection, confPath: conf.confPath || '', regex: '' };
  const parts = [regex, ...regex.split(';').map((x) => x.trim()).filter(Boolean)];
  const covered = parts.some((part) => {
    try { return new RegExp(part, 'i').test(connection); } catch { return false; }
  });
  return { known: true, covered, connection, confPath: conf.confPath || '', regex };
}

export function findPortOwnerDefault(port) {
  if (process.platform !== 'win32') return null;
  const n = Number(port);
  if (!Number.isInteger(n) || n <= 0) return null;
  try {
    const ns = spawnSync('netstat', ['-ano', '-p', 'TCP'], { encoding: 'utf8', windowsHide: true, timeout: 15000 });
    let pid = 0;
    for (const line of String(ns.stdout || '').split(/\r?\n/)) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 5 || !/^TCP$/i.test(cols[0])) continue;
      if (!new RegExp(`:${n}$`).test(cols[1]) || !/:0$/.test(cols[2])) continue;
      pid = Number(cols[cols.length - 1]) || 0;
      if (pid) break;
    }
    if (!pid) return null;
    const tl = spawnSync('tasklist', ['/FI', `PID eq ${pid}`, '/FO', 'CSV', '/NH'], { encoding: 'utf8', windowsHide: true, timeout: 15000 });
    const m = /^"([^"]+)","(\d+)"/m.exec(String(tl.stdout || ''));
    return { pid, image: m && Number(m[2]) === pid ? m[1] : '' };
  } catch {
    return null;
  }
}

function parseConnectionTarget(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  const fileM = /(?:^|[\s;])(?:File\s*=\s*(?:"([^"]+)"|'([^']+)'|([^;\s]+))|\/F\s+(?:"([^"]+)"|'([^']+)'|(\S+)))/i.exec(s);
  if (fileM) {
    const p = (fileM[1] || fileM[2] || fileM[3] || fileM[4] || fileM[5] || fileM[6] || '')
      .trim()
      .replace(/\//g, '\\')
      .replace(/\\+$/, '')
      .toLowerCase();
    return p ? { kind: 'file', path: p } : null;
  }
  const srvM = /Srvr\s*=\s*(?:"([^"]+)"|'([^']+)'|([^;\s]+))/i.exec(s);
  const refM = /Ref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^;\s]+))/i.exec(s);
  if (srvM && refM) {
    const server = (srvM[1] || srvM[2] || srvM[3] || '').trim().toLowerCase();
    const ref = (refM[1] || refM[2] || refM[3] || '').trim().toLowerCase();
    return server && ref ? { kind: 'server', server, ref } : null;
  }
  const slashFlagM = /(?:^|\s)\/S\s+(?:"([^"]+)"|'([^']+)'|(\S+))/i.exec(s);
  if (slashFlagM) {
    const spec = (slashFlagM[1] || slashFlagM[2] || slashFlagM[3] || '').trim();
    const sepIdx = Math.max(spec.indexOf('\\'), spec.indexOf('/'));
    if (sepIdx > 0) {
      const server = spec.slice(0, sepIdx).trim().toLowerCase();
      const ref = spec.slice(sepIdx + 1).trim().toLowerCase();
      if (server && ref) return { kind: 'server', server, ref };
    }
  }
  if (/^[a-z]:[\\/]|^\\\\/i.test(s)) {
    return { kind: 'file', path: s.replace(/\//g, '\\').replace(/\\+$/, '').toLowerCase() };
  }
  const bareServerRef = /^([^\\/\s;"]+)\\([^\\/\s;"]+)$/.exec(s) || /^([^\\/\s;"]+)\/([^\\/\s;"]+)$/.exec(s);
  if (bareServerRef) {
    return { kind: 'server', server: bareServerRef[1].trim().toLowerCase(), ref: bareServerRef[2].trim().toLowerCase() };
  }
  return { kind: 'ref', ref: s.toLowerCase() };
}

export function infobaseProcessKey(connection) {
  const c = String(connection || '');
  const file = /File\s*=\s*"?([^";]+)"?/i.exec(c);
  if (file) return file[1].trim().replace(/[\\/]+$/, '');
  const srv = /Srvr\s*=\s*"?([^";]+)"?/i.exec(c);
  const ref = /Ref\s*=\s*"?([^";]+)"?/i.exec(c);
  if (srv && ref) return `${srv[1].trim()}\\${ref[1].trim()}`;
  return ref ? ref[1].trim() : '';
}

export function filterTestClientProcesses(list, { sinceMs = 0, infobaseKey = '', connection = '', testClientPort = null } = {}) {
  const target = parseConnectionTarget(connection || infobaseKey);
  if (!target) return [];
  const wantedPort = Number(testClientPort);
  const hasWantedPort = Number.isInteger(wantedPort) && wantedPort > 0;
  return (list || []).filter((p) => {
    if (!p || !p.pid) return false;
    const cmd = String(p.cmd || '');
    if (!/\/TESTCLIENT\b/i.test(cmd)) return false;
    if (Number(p.created || 0) < Number(sinceMs || 0) - 2000) return false;

    const portM = /(?:^|\s)[-/]TPort(?:\s+|=)(\d+)(?=\s|$)/i.exec(cmd);
    if (hasWantedPort) {
      if (!portM || Number(portM[1]) !== wantedPort) return false;
    }

    const procTarget = parseConnectionTarget(cmd);
    if (!procTarget) return false;
    if (target.kind === 'file') {
      return procTarget.kind === 'file' && procTarget.path === target.path;
    }
    if (target.kind === 'server') {
      return procTarget.kind === 'server'
        && procTarget.server === target.server
        && procTarget.ref === target.ref;
    }
    if (target.kind === 'ref') {
      return procTarget.kind === 'server' && procTarget.ref === target.ref;
    }
    return false;
  });
}

export function findTestClientsDefault({ sinceMs = 0, infobaseKey = '', connection = '', testClientPort = null } = {}) {
  if (process.platform !== 'win32' || (!infobaseKey && !connection)) return [];
  try {
    const ps = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; @(Get-CimInstance Win32_Process -Filter \"Name='1cv8c.exe' OR Name='1cv8.exe'\" | ForEach-Object { [pscustomobject]@{ pid = [int]$_.ProcessId; created = [long]([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds(); cmd = [string]$_.CommandLine } }) | ConvertTo-Json -Compress";
    const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8', windowsHide: true, timeout: 30000 });
    const raw = String(r.stdout || '').trim();
    if (!raw) return [];
    const list = [].concat(JSON.parse(raw));
    return filterTestClientProcesses(list, { sinceMs, infobaseKey, connection, testClientPort });
  } catch {
    return [];
  }
}

export function killPidTreeDefault(pid) {
  if (!pid) return { ok: false };
  try {
    if (process.platform === 'win32') {
      const r = spawnSync('taskkill', ['/F', '/T', '/PID', String(pid)], { encoding: 'utf8', windowsHide: true, timeout: 30000 });
      return { ok: r.status === 0 };
    }
    process.kill(pid, 'SIGTERM');
    return { ok: true };
  } catch {
    return { ok: false };
  }
}

const isOnecClientImage = (image) => /^1cv8c?\.exe$/i.test(String(image || ''));

export function countFeatureFiles(dir, limit = 100000) {
  let n = 0;
  const walk = (d, depth) => {
    if (depth > 12 || n >= limit) return;
    let entries = [];
    try { entries = readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.isDirectory()) {
        if (e.name.startsWith('.') || e.name === 'node_modules') continue;
        walk(join(d, e.name), depth + 1);
      } else if (/\.feature$/i.test(e.name)) {
        n += 1;
      }
    }
  };
  walk(dir, 0);
  return n;
}

export function collectJUnitDir(junitDir) {
  const sum = { total: 0, passed: 0, failed: 0, errors: 0, skipped: 0, durationSec: 0, suites: 0, failures: [], reportFiles: [] };
  let files = [];
  try { files = readdirSync(junitDir).filter((n) => /\.xml$/i.test(n)).sort(); } catch { return sum; }
  for (const f of files) {
    const p = join(junitDir, f);
    let r;
    try { r = parseJUnitReport(readFileSync(p, 'utf8')); } catch { continue; }
    sum.reportFiles.push(p);
    for (const key of ['total', 'passed', 'failed', 'errors', 'skipped', 'durationSec', 'suites']) sum[key] += r[key] || 0;
    for (const fl of r.failures) if (sum.failures.length < 30) sum.failures.push({ ...fl, file: f });
  }
  sum.durationSec = Math.round(sum.durationSec * 1000) / 1000;
  return sum;
}

export function resolveFeaturesDir({ argDir = '', settingDir = '', projectRoot = '' } = {}) {
  const abs = (d) => resolve(projectRoot && !/^([a-z]:[\\/]|[\\/])/i.test(d) ? join(projectRoot, d) : d);
  const arg = String(argDir || '').trim();
  if (arg) return abs(arg);
  const setting = String(settingDir || '').trim();
  if (setting && (setting !== DEFAULT_VANESSA_FEATURES_DIR || existsSync(abs(setting)))) return abs(setting);
  const root = String(projectRoot || '').trim();
  if (!root) return '';
  for (const rel of ['features', join('tests', 'features')]) {
    const p = join(root, rel);
    if (existsSync(p)) return p;
  }
  return '';
}

/**
 * Execute Vanessa Automation BDD scenarios on a dev/test 1C infobase.
 * Relies cleanly on 1C `conf.cfg` (`DisableUnsafeActionProtection`) + startup watchdog; never clicks OS dialogs.
 */
export async function runVanessaTests({
  exePath,
  thinClientPath = '',
  stand,
  password = '',
  isBaseB = false,
  isBaseA = false,
  featuresDir = '',
  tags,
  excludeTags,
  scenarios,
  installVanessaExtension = false,
  vanessaExtensionName = DEFAULT_VANESSA_EXTENSION,
  requireVanessaExtension = true,
  epf = {},
  cfe = {},
  testClientPort = DEFAULT_TEST_CLIENT_PORT,
  timeoutSec = DEFAULT_VANESSA_TIMEOUT_SEC,
  precheckTimeoutSec = DEFAULT_PRECHECK_TIMEOUT_SEC,
  workDir = '',
  keepArtifacts = false,
  unsafeActionConf = null,
  startupTimeoutSec = DEFAULT_VANESSA_STARTUP_TIMEOUT_SEC,
} = {}, deps = {}) {
  if (!stand || typeof stand !== 'object') {
    return { ok: false, phase: 'stand', error: 'Тестовый стенд 1С не задан.' };
  }
  if (isProdTestTarget(stand)) {
    return { ok: false, phase: 'stand', code: 'PROD_WRITE_FORBIDDEN', error: `Прогон Vanessa Automation на продовой базе запрещён (${standAddress(stand)}).` };
  }
  if (stand.kind !== 'file' && stand.kind !== 'server') {
    return { ok: false, phase: 'stand', error: `База «${stand.id || stand.name || '?'}» не поддерживает запуск 1cv8c (нужна файловая или серверная ИБ).` };
  }
  if (stand.kind === 'file' && !standFilePathOf(stand)) {
    return { ok: false, phase: 'stand', error: `У файловой базы «${stand.id || '?'}» не указан путь.` };
  }
  if (stand.kind === 'server' && !(stand.server && stand.ref)) {
    return { ok: false, phase: 'stand', error: `У серверной базы «${stand.id || '?'}» не указаны server и ref.` };
  }
  if (!exePath) {
    return { ok: false, phase: 'platform', error: 'Не найден исполняемый файл платформы 1cv8.' };
  }

  const dir = workDir || join(tmpdir(), `onec-vanessa-${process.pid}-${randomBytes(4).toString('hex')}`);
  mkdirSync(dir, { recursive: true });
  const steps = [];
  const timeoutMs = Math.max(60, Math.min(14400, Number(timeoutSec) || DEFAULT_VANESSA_TIMEOUT_SEC)) * 1000;
  const precheckTimeoutMs = Math.max(5, Math.min(timeoutMs / 1000, Number(precheckTimeoutSec) || DEFAULT_PRECHECK_TIMEOUT_SEC)) * 1000;
  const opsDeps = {
    ...deps,
    writeParamFile: deps.writeParamFile || createDefaultParamFileWriter(dir),
    decodeLog: deps.decodeLog || decode1cLogBuffer,
  };
  const ops = createOnecOps({
    exePath,
    stand,
    password,
    dir,
    steps,
    timeoutMs,
    precheckTimeoutMs,
    isBaseB,
    canRewriteBase: (s) => canAgentInstallYaxunit(s, isBaseB, isBaseA),
  }, opsDeps);
  const vaParamsPath = join(dir, 'VAParams.json');
  const statusPath = join(dir, 'status.txt');
  const vaLogPath = join(dir, 'va.log');
  const junitDir = join(dir, 'junit');
  const extName = String(vanessaExtensionName || DEFAULT_VANESSA_EXTENSION).trim() || DEFAULT_VANESSA_EXTENSION;
  const canInstallHere = canAgentInstallYaxunit(stand, isBaseB, isBaseA);
  const isProd = Boolean(stand) && isProdTestTarget(stand);
  const denyCode = isProd ? 'PROD_WRITE_FORBIDDEN' : isBaseA ? 'BASE_A_FORBIDDEN' : 'TEST_STAND_ROLE_REQUIRED';
  const denyText = isProd
    ? `База «${stand?.name || stand?.id}» (${standAddress(stand)}) продовая.`
    : isBaseA
      ? `База «${stand?.name || stand?.id}» (${standAddress(stand)}) привязана к хранилищу (База А).`
      : `У базы «${stand?.name || stand?.id}» (${standAddress(stand)}) не задана роль dev/test.`;
  const targetLabel = `${isBaseB ? 'Базу Б' : 'тестовую базу'} «${stand?.name || stand?.id}» (${standAddress(stand)})`;
  const preWarnings = [];
  let vanessaExtension = null;

  const executeBody = async () => {
    try {
      const fDir = String(featuresDir || '').trim();
      if (!fDir || !existsSync(fDir)) {
        return {
          ok: false,
          phase: 'features',
          error: fDir ? `Каталог фич не найден: ${fDir}.` : 'Каталог фич (.feature) не задан и не найден в корне проекта.',
          hint: 'Передайте featuresDir с путём к каталогу .feature-файлов.',
        };
      }
      const featureCount = countFeatureFiles(fDir);
      if (featureCount === 0) {
        return { ok: false, phase: 'features', error: `В каталоге ${fDir} нет файлов .feature.` };
      }
      if (installVanessaExtension && !canInstallHere) {
        return {
          ok: false,
          phase: 'install_vanessa_extension',
          code: denyCode,
          error: `Установка ${extName} запрещена. ${denyText}`,
        };
      }
      const thin = String(thinClientPath || '').trim() || (deps.findThinClient ? deps.findThinClient(exePath) : findThinClientNear(exePath));
      if (!thin) {
        return { ok: false, phase: 'platform', error: `Не найден тонкий клиент 1cv8c рядом с ${exePath}.` };
      }

      const unsafe = checkUnsafeActionProtection(unsafeActionConf, stand);
      if (unsafe.known && !unsafe.covered) {
        preWarnings.push(`Для базы ${standAddress(stand)} в conf.cfg не отключена защита от опасных действий (${unsafe.regex ? `шаблон «${unsafe.regex}» не совпадает с ${unsafe.connection}` : 'нет DisableUnsafeActionProtection'}): настройте conf.cfg через onec_kit_configure(action="set_unsafe_action_protection"), иначе 1С может остановить прогон на окне предупреждения безопасности.`);
      }

      const fileDeps = { fetchFn: deps.fetchFn, cacheDir: deps.vanessaCacheDir, timeoutMs: deps.downloadTimeoutMs };
      const epfRes = await resolveVanessaFile('epf', epf, fileDeps);
      if (!epfRes.ok) {
        return { ok: false, phase: 'vanessa_epf', error: epfRes.error, ...(epfRes.hint ? { hint: epfRes.hint } : {}) };
      }
      steps.push({ step: 'vanessa-epf', ok: true, path: epfRes.path, source: epfRes.source, ...(epfRes.url ? { url: epfRes.url } : {}), sha256: epfRes.sha256, sha256Verified: epfRes.sha256Verified });
      if (epfRes.url) preWarnings.push(`Обработка Vanessa Automation скачана: ${epfRes.url} → ${epfRes.path} (SHA-256 проверен).`);

      if (requireVanessaExtension || installVanessaExtension) {
        const { listRes, installed: firstInstalled } = await ops.listExtensions('check-extensions');
        const listSoftFail = !listRes.ok && !listRes.timedOut && !installVanessaExtension;
        if (listSoftFail) {
          const tail = String(listRes.log || listRes.error || '').trim().slice(-400);
          steps.push({ ...listRes, command: 'DESIGNER /DumpDBCfgList -AllExtensions', skipped: true });
          preWarnings.push(`Список расширений базы получить не удалось (код ${listRes.exitCode}${tail ? `: ${tail}` : ''}). Проверка ${extName} пропущена.`);
        } else if (!listRes.ok) {
          steps.push({ ...listRes, command: 'DESIGNER /DumpDBCfgList -AllExtensions' });
          return {
            ok: false,
            phase: 'check_extensions',
            error: listRes.timedOut
              ? `Конфигуратор не вернул список расширений за ${Math.round(precheckTimeoutMs / 1000)} с.`
              : `Не удалось получить список расширений базы (код ${listRes.exitCode}).`,
            hint: 'Если база точно готова, повторите вызов с requireVanessaExtension=false.',
            steps,
          };
        }
        if (!listSoftFail) {
          let installed = firstInstalled;
          let missing = findMissingExtensions(installed, [extName]);
          steps.push({ step: 'check-extensions', ok: missing.length === 0, command: 'DESIGNER /DumpDBCfgList -AllExtensions', installedExtensions: installed, ...(missing.length ? { missingExtensions: missing } : {}) });
          if (missing.length > 0 && installVanessaExtension) {
            const cfeRes = await resolveVanessaFile('cfe', cfe, fileDeps);
            if (!cfeRes.ok) {
              steps.push({ step: 'install-vanessa-extension', ok: false, error: cfeRes.error });
              return { ok: false, phase: 'install_vanessa_extension', error: cfeRes.error, ...(cfeRes.hint ? { hint: cfeRes.hint } : {}), steps };
            }
            const info = { cfePath: cfeRes.path, cfeSource: cfeRes.source, ...(cfeRes.url ? { cfeUrl: cfeRes.url } : {}), cfeSha256: cfeRes.sha256, cfeSha256Verified: cfeRes.sha256Verified };
            const loadRes = await ops.loadExtensionAndUpdate(['/LoadCfg', cfeRes.path, '-Extension', extName], extName, 'install-vanessa-extension');
            steps.push({ ...loadRes, command: `LoadCfg ${basename(cfeRes.path)} -Extension ${extName} + UpdateDBCfg -Extension ${extName}`, ...info });
            if (!loadRes.ok) {
              return { ok: false, phase: 'install_vanessa_extension', error: `Не удалось установить ${extName} в ${targetLabel}: код ${loadRes.exitCode}.`, vanessaExtension: info, steps };
            }
            const flags = await ops.fixExtensionFlags([extName]);
            if (!flags.ok) {
              return {
                ok: false,
                phase: 'extension_flags',
                ...(flags.code ? { code: flags.code } : {}),
                error: `${extName} загружен, но снять «Безопасный режим» не удалось: ${flags.error}`,
                hint: `Снимите флаги у ${extName} вручную в Конфигураторе и повторите вызов.`,
                ...(flags.backupDt ? { backupDt: flags.backupDt } : {}),
                vanessaExtension: { ...info, safeModeOff: false },
                steps,
              };
            }
            vanessaExtension = { ...info, installed: true, safeModeOff: true, flagsMethod: flags.method, ...(flags.restored != null ? { restored: flags.restored } : {}) };
            const again = await ops.listExtensions('recheck-extensions');
            if (!again.listRes.ok) {
              steps.push({ ...again.listRes, command: 'DESIGNER /DumpDBCfgList -AllExtensions' });
              return { ok: false, phase: 'check_extensions', error: `${extName} загружен, но повторная проверка расширений не удалась.`, vanessaExtension, steps };
            }
            installed = again.installed;
            missing = findMissingExtensions(installed, [extName]);
            steps.push({ step: 'recheck-extensions', ok: missing.length === 0, command: 'DESIGNER /DumpDBCfgList -AllExtensions', installedExtensions: installed, ...(missing.length ? { missingExtensions: missing } : {}) });
          } else if (missing.length === 0 && installVanessaExtension) {
            const flags = await ops.fixExtensionFlags([extName]);
            if (flags.ok) {
              vanessaExtension = { alreadyInstalled: true, safeModeOff: true, flagsMethod: flags.method, ...(flags.restored != null ? { restored: flags.restored } : {}) };
            } else if (flags.flagsOn || flags.code) {
              return { ok: false, phase: 'extension_flags', ...(flags.code ? { code: flags.code } : {}), error: `${flags.error}`, ...(flags.backupDt ? { backupDt: flags.backupDt } : {}), steps };
            } else {
              vanessaExtension = { alreadyInstalled: true, safeModeOff: null, safeModeUnverified: true };
              preWarnings.push(`Проверить флаги у ${extName} не удалось (${flags.error}). Сценарии запущены.`);
            }
          }
          if (missing.length > 0) {
            const needsUserConsent = !installVanessaExtension && canInstallHere;
            const hint = needsUserConsent
              ? `Уточните согласие пользователя установить ${extName} в ${targetLabel}, затем повторите вызов с installVanessaExtension=true (или запустите с requireVanessaExtension=false).`
              : (!canInstallHere
                ? `${denyText} Выберите тестовую базу (standId) или запустите с requireVanessaExtension=false.`
                : `${extName} после установки не виден в базе. Укажите vanessaExtensionName при другом имени.`);
            return {
              ok: false,
              phase: 'check_extensions',
              error: `В базе нет расширения ${extName}. Установлены: ${installed.join(', ') || 'ни одного'}.`,
              hint,
              ...(needsUserConsent ? { needsUserConsent: true } : {}),
              installedExtensions: installed,
              missingExtensions: missing,
              ...(vanessaExtension ? { vanessaExtension } : {}),
              steps,
            };
          }
        }
      }

      const vaParams = buildVAParams({ featuresDir: resolve(fDir), workDir: dir, stand, password, tags, excludeTags, scenarios, testClientPort });
      mkdirSync(junitDir, { recursive: true });
      writeFileSync(vaParamsPath, `\uFEFF${JSON.stringify(vaParams, null, 2)}`, 'utf8');
      const command = `StartFeaturePlayer;QuietInstallVanessaExt;VAParams=${vaParamsPath}`;
      const port = Number(testClientPort) || DEFAULT_TEST_CLIENT_PORT;
      const findPortOwner = deps.findPortOwner || findPortOwnerDefault;
      const killPidTree = deps.killPidTree || killPidTreeDefault;
      const findTestClients = deps.findTestClients || findTestClientsDefault;
      const busy = findPortOwner(port);
      if (busy?.pid) {
        return {
          ok: false,
          phase: 'test_client_port',
          code: 'TEST_CLIENT_PORT_BUSY',
          error: `Порт клиента тестирования ${port} уже занят процессом ${busy.image || '?'} (PID ${busy.pid}).`,
          hint: isOnecClientImage(busy.image)
            ? 'Закройте оставшийся клиент тестирования 1С или передайте другой testClientPort.'
            : 'Передайте другой свободный testClientPort.',
        };
      }
      const pidPath = join(dir, 'testmanager.pid');
      const startupMs = Math.max(1, Number(startupTimeoutSec) || DEFAULT_VANESSA_STARTUP_TIMEOUT_SEC) * 1000;
      const runStartedAt = Date.now();
      const runRes = await ops.run1c([...ops.conn, '/TestManager', '/Execute', epfRes.path, '/C', command], 'run-vanessa', timeoutMs, {
        exe: thin,
        startupProbe: {
          timeoutMs: startupMs,
          pollMs: deps.startupPollMs,
          isReady: () => existsSync(pidPath) || existsSync(vaLogPath) || existsSync(statusPath),
        },
      });
      steps.push({ ...runRes, command: `1cv8c /TestManager /Execute ${basename(epfRes.path)} /C StartFeaturePlayer;QuietInstallVanessaExt;VAParams=…` });

      const connStr = buildInfobaseConnectionString(stand);
      const leftovers = new Map();
      const matchedClients = findTestClients({ sinceMs: runStartedAt, infobaseKey: infobaseProcessKey(connStr), connection: connStr, testClientPort: port });
      for (const p of matchedClients) {
        if (!leftovers.has(p.pid)) {
          const portM = /(?:^|\s)[-/]TPort(?:\s+|=)(\d+)/i.exec(String(p.cmd || ''));
          leftovers.set(p.pid, portM ? `порт ${portM[1]}` : 'клиент тестирования');
        }
      }
      const portOwner = findPortOwner(port);
      if (portOwner?.pid && isOnecClientImage(portOwner.image) && !leftovers.has(portOwner.pid)) {
        const ownerVerified = portOwner.cmd
          ? filterTestClientProcesses([portOwner], { sinceMs: runStartedAt, connection: connStr, testClientPort: port }).length > 0
          : false;
        if (ownerVerified) {
          leftovers.set(portOwner.pid, `порт ${port}`);
        } else {
          preWarnings.push(`Порт тестирования ${port} занят процессом ${portOwner.image} (PID ${portOwner.pid}), принадлежность к этому прогону не подтверждена — процесс не завершался принудительно.`);
        }
      }
      for (const [pid, where] of leftovers) {
        const killed = killPidTree(pid);
        steps.push({ step: 'close-testclient', ok: Boolean(killed?.ok), pid, command: `kill ${pid}` });
        preWarnings.push(killed?.ok
          ? `Клиент тестирования (PID ${pid}, ${where}) не закрылся сам — остановлен принудительно.`
          : `Клиент тестирования (PID ${pid}, ${where}) остался открытым — закройте окно вручную.`);
      }

      let status = null;
      try { if (existsSync(statusPath)) status = parseVanessaStatus(readFileSync(statusPath, 'utf8')); } catch { /* ignore */ }
      let vaLog = '';
      try { if (existsSync(vaLogPath)) vaLog = opsDeps.decodeLog(readFileSync(vaLogPath)).trim().slice(-4000); } catch { /* ignore */ }
      const summary = collectJUnitDir(junitDir);
      const statusInfo = status === null ? {} : { vanessaStatus: status, vanessaStatusMeaning: VANESSA_STATUS_MEANING[status] || 'неизвестный код' };
      const base = {
        featuresDir: resolve(fDir),
        featureFiles: featureCount,
        ...statusInfo,
        ...(vanessaExtension ? { vanessaExtension } : {}),
        ...(preWarnings.length ? { warning: preWarnings.join(' ') } : {}),
      };
      const failSteps = () => steps.map((s) => {
        if (s.ok && s.step !== 'close-testclient') return { step: s.step, ok: true, ...(s.command ? { command: s.command } : {}) };
        const { fullLog: _fullLog, ...rest } = s;
        return rest;
      });

      if (runRes.stalledAtStartup) {
        return {
          ok: false,
          phase: 'startup_blocked',
          code: 'VANESSA_START_BLOCKED',
          error: `Vanessa Automation не начала работу за ${Math.round(startupMs / 1000)} с: менеджер тестирования 1С не открыл обработку, процессы остановлены.`,
          hint: `Настройте DisableUnsafeActionProtection в conf.cfg${unsafe.confPath ? ` (${unsafe.confPath})` : ''} через onec_kit_configure(action="set_unsafe_action_protection") или отключите защиту от опасных действий у пользователя тестовой базы.`,
          ...base,
          steps: failSteps(),
        };
      }
      if (runRes.timedOut) {
        return {
          ok: false,
          phase: 'timeout',
          error: `Vanessa Automation не завершилась за ${Math.round(timeoutMs / 1000)} с (процессы 1С остановлены).`,
          ...base,
          ...(summary.reportFiles.length ? { partial: summary } : {}),
          vanessaLog: vaLog,
          steps: failSteps(),
        };
      }
      if (status === 2 || status === 4) {
        return {
          ok: false,
          phase: status === 2 ? 'test_client' : 'vanessa_ext',
          error: status === 2
            ? `Клиент тестирования не подключился (статус VA 2). Проверьте учётные данные базы и свободный порт ${testClientPort}.`
            : 'Vanessa Automation не смогла тихо установить компоненту VanessaExt (статус VA 4).',
          ...base,
          vanessaLog: vaLog,
          steps: failSteps(),
        };
      }
      if (status === 3) {
        return { ok: false, phase: 'no_scenarios', error: `Сценарии не найдены (статус VA 3) в ${resolve(fDir)}.`, ...base, vanessaLog: vaLog, steps: failSteps() };
      }
      if (summary.reportFiles.length === 0) {
        return {
          ok: false,
          phase: 'no_report',
          error: `Отчёт jUnit Vanessa Automation не создан (код завершения 1С ${runRes.exitCode}${status !== null ? `, статус VA ${status}` : ''}).`,
          ...base,
          vanessaLog: vaLog,
          steps: failSteps(),
        };
      }

      const { reportFiles, ...counts } = summary;
      const broken = counts.failed + counts.errors;
      const processOk = Boolean(runRes.ok) && !runRes.timedOut && !runRes.stalledAtStartup;
      if (!processOk) {
        return {
          ok: false,
          testsPassed: false,
          phase: 'process_failed',
          code: 'VANESSA_PROCESS_FAILED',
          error: `Процесс 1С Vanessa Automation завершился с ошибкой (exitCode=${runRes.exitCode}${status !== null ? `, статус VA ${status}` : ''}). Частичный отчёт jUnit нельзя считать успешным прогоном.`,
          ...base,
          ...counts,
          reportDir: junitDir,
          reportFiles,
          vanessaLog: vaLog,
          steps: failSteps(),
        };
      }
      if (status === null) {
        return {
          ok: false,
          testsPassed: false,
          phase: 'incomplete',
          code: 'VANESSA_STATUS_MISSING',
          error: 'Vanessa Automation не записала файл статуса завершения (status.txt). Прогон нельзя считать завершённым.',
          ...base,
          ...counts,
          reportDir: junitDir,
          reportFiles,
          vanessaLog: vaLog,
          steps: failSteps(),
        };
      }

      const testsPassed = processOk && status === 0 && counts.total > 0 && counts.passed > 0 && broken === 0;
      let warning = '';
      if (counts.total === 0) warning = 'Сценариев в отчёте нет: проверьте теги и список scenarios.';
      else if (broken > 0) warning = `Упало сценариев: ${broken} из ${counts.total}.`;
      else if (!testsPassed) warning = `VA вернула статус ${status} (${VANESSA_STATUS_MEANING[status] || 'неизвестный код'}).`;
      if (preWarnings.length) warning = [warning, ...preWarnings].filter(Boolean).join(' ');

      return {
        ok: true,
        testsPassed,
        phase: 'done',
        ...base,
        ...counts,
        ...(warning ? { warning } : {}),
        reportDir: junitDir,
        reportFiles,
        vanessaLog: testsPassed ? '' : vaLog,
        steps: failSteps(),
      };
    } finally {
      if (password || !keepArtifacts) { try { rmSync(vaParamsPath, { force: true }); } catch { /* ignore */ } }
      if (!keepArtifacts) ops.removeLogs();
    }
  };

  if (installVanessaExtension) {
    return withInfobaseWriteLock(stand, executeBody, {
      ...(deps.lockRoot ? { lockRoot: deps.lockRoot } : {}),
      op: 'onec_run_vanessa (VAExtension)',
    });
  }
  return executeBody();
}
