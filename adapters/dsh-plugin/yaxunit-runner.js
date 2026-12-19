// Clean-room MIT YAxUnit unit test runner for 1C infobases with SHA-256 verified artifact download,
// ibcmd/filecopy/COM safe-mode management, inter-process infobase write locking, and JUnit parsing.
import { spawn as nodeSpawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { TextDecoder } from 'node:util';
import { withInfobaseWriteLock } from './infobase-lock.js';

export const DEFAULT_TESTS_EXTENSION = 'tests';
export const DEFAULT_YAXUNIT_EXTENSION = 'YAXUNIT';
export const DEFAULT_PRECHECK_TIMEOUT_SEC = 180;
export const YAXUNIT_RELEASES_PAGE = 'https://github.com/bia-technologies/yaxunit/releases';
export const YAXUNIT_PINNED_VERSION = '25.12';
export const YAXUNIT_PINNED_SHA256 = '805a2277c997a3c24be0b0d080696479e91e4a15ed7e27aaf3991a7346522d70';
export const YAXUNIT_KNOWN_SHA256 = Object.freeze({ [YAXUNIT_PINNED_VERSION]: YAXUNIT_PINNED_SHA256 });
export const YAXUNIT_GITHUB_PINNED_URL = `https://github.com/bia-technologies/yaxunit/releases/download/${YAXUNIT_PINNED_VERSION}/YAxUnit-${YAXUNIT_PINNED_VERSION}.cfe`;

/**
 * Decode 1C /Out or ibcmd log buffer (handles UTF-8 BOM, UTF-16LE BOM, valid UTF-8, and Windows-1251).
 */
export function decode1cLogBuffer(buf) {
  if (!buf) return '';
  if (typeof buf === 'string') return buf;
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  if (b.length === 0) return '';
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) {
    return b.subarray(3).toString('utf8');
  }
  if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) {
    return b.subarray(2).toString('utf16le');
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(b);
  } catch {
    try {
      return new TextDecoder('windows-1251').decode(b);
    } catch {
      return b.toString('utf8');
    }
  }
}

/**
 * Create a temporary 1cv8 `/@` parameter file so `/P` passwords never appear on the OS command line.
 */
export function createDefaultParamFileWriter(baseDir) {
  return (argsList = []) => {
    const filePath = join(baseDir, `params-${process.pid}-${randomBytes(4).toString('hex')}.txt`);
    const lines = argsList.map((a) => {
      const s = String(a ?? '');
      return /[\s"]/u.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    });
    writeFileSync(filePath, `\uFEFF${lines.join('\r\n')}\r\n`, 'utf8');
    return filePath;
  };
}

/**
 * Download binary over HTTPS (up to 5 redirects; strictly https://; strips Authorization headers cross-host).
 */
export function defaultHttpsFetch(urlStr, { headers = {}, timeoutMs = 60000 } = {}, hops = 0) {
  return new Promise((resolveReq, rejectReq) => {
    if (hops > 5) {
      rejectReq(new Error('Слишком много редиректов (>5)'));
      return;
    }
    let parsed;
    try {
      parsed = new URL(urlStr);
    } catch (err) {
      rejectReq(err);
      return;
    }
    if (parsed.protocol !== 'https:') {
      rejectReq(new Error(`Ожидался протокол https://, получен ${parsed.protocol}`));
      return;
    }
    const req = https.get(parsed, { headers, rejectUnauthorized: true }, (res) => {
      const status = res.statusCode || 0;
      if ([301, 302, 303, 307, 308].includes(status) && res.headers.location) {
        res.resume();
        let nextUrl;
        try {
          nextUrl = new URL(res.headers.location, parsed).toString();
        } catch (err) {
          rejectReq(err);
          return;
        }
        const nextHeaders = { ...headers };
        try {
          if (new URL(nextUrl).host.toLowerCase() !== parsed.host.toLowerCase()) {
            delete nextHeaders.Authorization;
            delete nextHeaders.authorization;
            delete nextHeaders['PRIVATE-TOKEN'];
          }
        } catch {
          delete nextHeaders.Authorization;
          delete nextHeaders.authorization;
          delete nextHeaders['PRIVATE-TOKEN'];
        }
        defaultHttpsFetch(nextUrl, { headers: nextHeaders, timeoutMs }, hops + 1).then(resolveReq, rejectReq);
        return;
      }
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        resolveReq({
          ok: status >= 200 && status < 300,
          status,
          arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
        });
      });
      res.on('error', rejectReq);
    });
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`Таймаут загрузки (${Math.round(timeoutMs / 1000)} с)`));
    });
    req.on('error', rejectReq);
  });
}

const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');
const normalizeSha256 = (v) => {
  const s = String(v || '').trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(s) ? s : '';
};

/** Cache directory for downloaded YAxUnit `.cfe` files: `~/.onec-ai/yaxunit` (override via `ONEC_YAXUNIT_CACHE_DIR`). */
export function defaultYaxunitCacheDir() {
  return process.env.ONEC_YAXUNIT_CACHE_DIR || join(homedir(), '.onec-ai', 'yaxunit');
}

const versionFromName = (s) => (/(\d+(?:\.\d+){1,3})/.exec(String(s || '')) || [])[1] || '';

/**
 * Resolve YAxUnit `.cfe` artifact with mandatory SHA-256 verification for pinned/downloaded versions.
 * Order: explicit argument -> configured path -> local cache -> custom HTTPS URL -> official GitHub release.
 */
export async function resolveYaxunitCfe({ cfePath = '', settingPath = '', settingUrl = '', settingSha256 = '' } = {}, deps = {}) {
  const cacheDir = deps.cacheDir || defaultYaxunitCacheDir();
  const pinnedSha = normalizeSha256(settingSha256);
  if (String(settingSha256 || '').trim() && !pinnedSha) {
    return { ok: false, error: `yaxunitCfeSha256 должен быть 64 шестнадцатеричных символа, получено: «${String(settingSha256).trim()}».` };
  }
  const expectedFor = (version) => pinnedSha || YAXUNIT_KNOWN_SHA256[version] || '';
  const checkFile = (abs, version) => {
    const sha256 = sha256Hex(readFileSync(abs));
    const expected = expectedFor(version);
    return { sha256, expected, verified: Boolean(expected), mismatch: Boolean(expected) && sha256 !== expected };
  };
  const placeHint = () => `Положите YAxUnit-${YAXUNIT_PINNED_VERSION}.cfe в ${cacheDir} или укажите путь yaxunitCfePath; свой https-адрес задаётся вместе с yaxunitCfeSha256. Релизы: ${YAXUNIT_RELEASES_PAGE}`;

  for (const [p, source] of [[cfePath, 'argument'], [settingPath, 'setting']]) {
    const v = String(p || '').trim();
    if (!v) continue;
    const abs = resolve(v);
    if (!existsSync(abs) || !/\.cfe$/i.test(abs)) {
      return { ok: false, error: `Файл YAxUnit не найден или это не .cfe: ${abs} (${source}).` };
    }
    const version = versionFromName(basename(abs));
    const chk = checkFile(abs, version);
    if (chk.mismatch) {
      return {
        ok: false,
        error: `SHA-256 файла ${abs} не совпадает с ожидаемым: ${chk.sha256} вместо ${chk.expected}. Установка остановлена.`,
        hint: `Скачайте YAxUnit-${version || YAXUNIT_PINNED_VERSION}.cfe заново или задайте ожидаемый SHA-256 в yaxunitCfeSha256.`,
      };
    }
    return { ok: true, path: abs, source, version, sha256: chk.sha256, sha256Verified: chk.verified };
  }

  const skippedCache = [];
  try {
    const cached = readdirSync(cacheDir)
      .filter((n) => /\.cfe$/i.test(n))
      .map((n) => ({ p: join(cacheDir, n), t: statSync(join(cacheDir, n)).mtimeMs }))
      .sort((a, b) => b.t - a.t);
    for (const c of cached) {
      const version = versionFromName(basename(c.p));
      const chk = checkFile(c.p, version);
      if (chk.mismatch) { skippedCache.push(`${basename(c.p)} в кэше: SHA-256 не совпал`); continue; }
      return { ok: true, path: c.p, source: 'cache', version, sha256: chk.sha256, sha256Verified: chk.verified };
    }
  } catch { /* cache absent */ }

  const timeoutMs = Number(deps.timeoutMs) || 60000;
  const fetchFn = deps.fetchFn || ((url, opts) => defaultHttpsFetch(url, { headers: opts?.headers, timeoutMs }));
  const attempts = [...skippedCache];
  const candidates = [];
  const customUrl = String(settingUrl || '').trim();
  if (customUrl) candidates.push({ url: customUrl, source: 'url' });
  candidates.push({ url: YAXUNIT_GITHUB_PINNED_URL, source: 'github' });

  const seen = new Set();
  for (const cand of candidates) {
    if (seen.has(cand.url)) continue;
    seen.add(cand.url);
    if (!/^https:\/\//i.test(cand.url)) { attempts.push(`${cand.url}: нужен адрес https://`); continue; }
    let fileName = `YAxUnit-${YAXUNIT_PINNED_VERSION}.cfe`;
    try {
      const base = decodeURIComponent(basename(new URL(cand.url).pathname));
      if (base) fileName = base;
    } catch { /* ignore */ }
    const version = versionFromName(fileName);
    const expected = cand.source === 'url' ? (pinnedSha || YAXUNIT_KNOWN_SHA256[version] || '') : (YAXUNIT_KNOWN_SHA256[version] || '');
    if (!expected) {
      attempts.push(`${cand.url}: не задан SHA-256 (yaxunitCfeSha256), скачивание без проверки не выполняется`);
      continue;
    }
    if (typeof fetchFn !== 'function') { attempts.push(`${cand.url}: fetch недоступен`); continue; }
    const headers = { 'User-Agent': 'open-1c-ai-kit' };
    let buf;
    try {
      const signal = typeof AbortSignal?.timeout === 'function' ? { signal: AbortSignal.timeout(timeoutMs) } : {};
      const r = await fetchFn(cand.url, { headers, redirect: 'follow', ...signal });
      if (!r?.ok) {
        attempts.push(`${cand.url}: HTTP ${r?.status ?? '?'}`);
        continue;
      }
      buf = Buffer.from(await r.arrayBuffer());
    } catch (err) {
      attempts.push(`${cand.url}: ${String(err?.message || err)}`);
      continue;
    }
    if (!buf || buf.length === 0) { attempts.push(`${cand.url}: пустой файл`); continue; }
    const sha256 = sha256Hex(buf);
    if (sha256 !== expected) { attempts.push(`${cand.url}: SHA-256 ${sha256} не совпал с ожидаемым ${expected}`); continue; }
    const target = join(cacheDir, fileName);
    try {
      mkdirSync(cacheDir, { recursive: true });
      const tmp = `${target}.part`;
      writeFileSync(tmp, buf);
      renameSync(tmp, target);
    } catch (err) {
      return { ok: false, error: `YAxUnit скачан, но не сохранён в ${cacheDir}: ${String(err?.message || err)}` };
    }
    return { ok: true, path: target, source: cand.source, url: cand.url, version, sha256, sha256Verified: true };
  }
  return {
    ok: false,
    error: `Не удалось скачать YAxUnit: ${attempts.join('; ')}. ${placeHint()}`,
    hint: placeHint(),
  };
}

/** Locate `ibcmd` alongside `1cv8` in the same platform `bin` directory. */
export function findIbcmdNear(exePath) {
  if (!exePath) return '';
  const p = join(dirname(exePath), process.platform === 'win32' ? 'ibcmd.exe' : 'ibcmd');
  return existsSync(p) ? p : '';
}

const standFilePathOf = (stand) => String(stand?.filePath || stand?.file_path || '').trim();
const isOsAuth = (stand) => stand?.authMode === 'os' || stand?.auth_mode === 'windows';
const standAddress = (stand) => (stand?.kind === 'server' ? `${stand.server}\\${stand.ref}` : standFilePathOf(stand) || stand?.id || '');

/** Parse extension names from Designer `/DumpDBCfgList -AllExtensions` output. */
export function parseExtensionList(log) {
  return String(log ?? '').replace(/^\uFEFF/, '').split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

const cleanList = (v) => (Array.isArray(v) ? v : (v ? [v] : []))
  .map((x) => String(x ?? '').trim())
  .filter(Boolean);

/** Return required extensions missing from the installed list (case-insensitive). */
export function findMissingExtensions(installed, required) {
  const have = new Set(cleanList(installed).map((n) => n.toLowerCase()));
  return cleanList(required).filter(
    (n, i, all) => all.findIndex((x) => x.toLowerCase() === n.toLowerCase()) === i && !have.has(n.toLowerCase()),
  );
}

const PROD_TARGET_RE = /(^|[^a-z0-9])(prod|production|prd)([^a-z0-9]|$)/i;

/** Returns true if a stand looks like a production target (never allow test runs or writes on prod). */
export function isProdTestTarget(stand) {
  if (!stand) return false;
  const role = String(stand.role || '').trim().toLowerCase();
  if (role === 'prod' || role === 'production' || role === 'prd' || role === 'live') return true;
  const hay = [stand.server, stand.ref, standFilePathOf(stand), stand.url].map((v) => String(v || '')).join(' ');
  return PROD_TARGET_RE.test(hay);
}

/**
 * Returns true if the agent is permitted to install extensions / toggle safe-mode flags on `stand`.
 * Only dev/test stands (or explicit sandbox Base B); never production and never CR Base A.
 */
export function canAgentInstallYaxunit(stand, isBaseB = false, isBaseA = false) {
  if (!stand || isProdTestTarget(stand) || isBaseA === true) return false;
  if (isBaseB === true) return true;
  const role = String(stand.explicitRole ?? stand.role ?? '').trim().toLowerCase();
  return role === 'dev' || role === 'test';
}

export function testStandLabel(stand, isBaseB = false) {
  return isBaseB ? `Базу Б ${standAddress(stand)}` : `тестовую базу «${stand?.name || stand?.id}» (${standAddress(stand)})`;
}

/** Build 1cv8 connection arguments (without launch mode). */
export function buildConnectionArgs(stand, { password = '' } = {}) {
  const args = [];
  if (stand.kind === 'file') args.push('/F', standFilePathOf(stand));
  else args.push('/S', `${stand.server}\\${stand.ref}`);
  if (isOsAuth(stand)) {
    args.push('/WA+');
  } else {
    if (stand.user) args.push('/N', stand.user);
    if (password) args.push('/P', password);
  }
  if (stand.unlockCode) args.push('/UC', stand.unlockCode);
  return args;
}

/** Build COM connector connection string (always pass via child env, never CLI args). */
export function buildComConnectionString(stand, { password = '' } = {}) {
  const q = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  let s = stand.kind === 'file'
    ? `File=${q(standFilePathOf(stand))};`
    : `Srvr=${q(stand.server)};Ref=${q(stand.ref)};`;
  if (!isOsAuth(stand) && stand.user) s += `Usr=${q(stand.user)};Pwd=${q(password)};`;
  if (stand.unlockCode) s += `UC=${q(stand.unlockCode)};`;
  return s;
}

export const YAXUNIT_SAFE_MODE_COM_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
  '$conn = $env:ONEC_YAX_CONN; $ext = $env:ONEC_YAX_EXT; $progId = $env:ONEC_YAX_PROGID',
  'Remove-Item Env:ONEC_YAX_CONN -ErrorAction SilentlyContinue',
  "if (-not $progId) { $progId = 'V83.COMConnector' }",
  'function Invoke-M($o, $n, $a) { [System.__ComObject].InvokeMember($n, [Reflection.BindingFlags]::InvokeMethod, $null, $o, $a) }',
  'function Get-P($o, $n) { [System.__ComObject].InvokeMember($n, [Reflection.BindingFlags]::GetProperty, $null, $o, $null) }',
  'function Set-P($o, $n, $v) { [void][System.__ComObject].InvokeMember($n, [Reflection.BindingFlags]::SetProperty, $null, $o, @($v)) }',
  'function Find-Ext($exts) { foreach ($e in @(Invoke-M $exts \'Get\' @())) { if ((Get-P $e \'Name\') -ieq $ext) { return $e } }; return $null }',
  'try {',
  '  $cc = New-Object -ComObject $progId',
  '  $v8 = $cc.Connect($conn)',
  "  $exts = Get-P $v8 'ConfigurationExtensions'",
  '  $e = Find-Ext $exts',
  '  if ($null -eq $e) { Write-Output "RESULT NOT_FOUND $ext"; exit 3 }',
  "  Set-P $e 'SafeMode' $false",
  "  $p = Invoke-M $v8 'NewObject' @('UnsafeOperationProtectionDescription')",
  "  Set-P $p 'UnsafeOperationWarnings' $false",
  "  Set-P $e 'UnsafeActionProtection' $p",
  "  [void](Invoke-M $e 'Write' @())",
  '  $chk = Find-Ext $exts',
  "  $safe = [bool](Get-P $chk 'SafeMode')",
  "  $warn = [bool](Get-P (Get-P $chk 'UnsafeActionProtection') 'UnsafeOperationWarnings')",
  '  if ($safe -or $warn) { Write-Output "RESULT VERIFY_FAILED safeMode=$safe unsafeActionWarnings=$warn"; exit 4 }',
  '  Write-Output "RESULT OK safeMode=$safe unsafeActionWarnings=$warn"',
  '} catch {',
  '  $m = $_.Exception.Message; if ($_.Exception.InnerException) { $m = $_.Exception.InnerException.Message }',
  '  Write-Output ("RESULT ERROR " + ($m -replace "[\\r\\n]+", " "))',
  '  exit 2',
  '}',
].join('\r\n');

export function powershellForPlatform(exePath) {
  const root = process.env.SystemRoot || 'C:\\Windows';
  const x86 = /program files \(x86\)/i.test(String(exePath || ''));
  return join(root, x86 ? 'SysWOW64' : 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
}

export function parseSafeModeComOutput(out) {
  const lines = String(out || '').replace(/^\uFEFF/, '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const last = [...lines].reverse().find((l) => l.startsWith('RESULT ')) || '';
  const m = /^RESULT (OK|NOT_FOUND|VERIFY_FAILED|ERROR)\s*(.*)$/.exec(last);
  if (!m) return { status: 'NO_RESULT', detail: lines.slice(-3).join(' ').slice(0, 500) };
  return { status: m[1], detail: m[2].slice(0, 800) };
}

/** Parse extension safe-mode / unsafe-action-protection flags from `ibcmd infobase config extension info`. */
export function parseExtensionFlags(out) {
  const text = String(out || '');
  const get = (key) => {
    const m = new RegExp(`^\\s*${key}\\s*:\\s*(\\S+)`, 'mi').exec(text);
    return m ? m[1].replace(/"/g, '').toLowerCase() : '';
  };
  const safe = get('safe-mode');
  const prot = get('unsafe-action-protection');
  if (!safe && !prot) return null;
  return { safeMode: safe === 'yes', unsafeActionProtection: prot === 'yes' };
}

export function isExclusiveLockError(text) {
  return /монопольн|exclusive/i.test(String(text || ''));
}

/** Build YAxUnit JSON config for `1cv8 ENTERPRISE /C RunUnitTests=<config.json>`. */
export function buildYaxunitConfig({ extensions, modules, tests, tags, reportPath, exitCodePath, logPath } = {}) {
  const ext = cleanList(extensions);
  const filter = { extensions: ext.length > 0 ? ext : [DEFAULT_TESTS_EXTENSION] };
  const mods = cleanList(modules);
  const tst = cleanList(tests);
  const tg = cleanList(tags);
  if (mods.length > 0) filter.modules = mods;
  if (tst.length > 0) filter.tests = tst;
  if (tg.length > 0) filter.tags = tg;
  const cfg = {
    filter,
    reportFormat: 'jUnit',
    reportPath,
    closeAfterTests: true,
    showReport: false,
    exitCode: exitCodePath,
  };
  if (logPath) cfg.logging = { file: logPath, level: 'info' };
  return cfg;
}

const decodeXmlEntities = (s) => String(s ?? '')
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'")
  .replace(/&#(\d+);/g, (_m, d) => String.fromCodePoint(Number(d)))
  .replace(/&#x([0-9a-f]+);/gi, (_m, h) => String.fromCodePoint(parseInt(h, 16)))
  .replace(/&amp;/g, '&');

const readAttr = (attrs, name) => {
  const m = new RegExp(`(?:^|\\s)${name}\\s*=\\s*("([^"]*)"|'([^']*)')`, 'i').exec(attrs || '');
  return m ? decodeXmlEntities(m[2] ?? m[3] ?? '') : '';
};

/** Parse a JUnit XML test report produced by YAxUnit or Vanessa Automation. */
export function parseJUnitReport(xmlText, { maxFailures = 30 } = {}) {
  const xml = String(xmlText ?? '').replace(/^\uFEFF/, '');
  const res = { total: 0, passed: 0, failed: 0, errors: 0, skipped: 0, durationSec: 0, suites: 0, failures: [] };
  const caseRe = /<testcase\b([^>]*?)(\/>|>([\s\S]*?)<\/testcase>)/gi;
  const suiteRe = /<testsuite\b([^>]*)>([\s\S]*?)<\/testsuite>|<testsuite\b([^>]*)\/>/gi;
  const handleCases = (body, suiteName) => {
    let m;
    caseRe.lastIndex = 0;
    while ((m = caseRe.exec(body)) !== null) {
      const attrs = m[1];
      const inner = m[3] || '';
      res.total += 1;
      const t = Number(readAttr(attrs, 'time'));
      if (Number.isFinite(t)) res.durationSec += t;
      const fail = /<failure\b([^>]*)(?:\/>|>([\s\S]*?)<\/failure>)/i.exec(inner);
      const err = /<error\b([^>]*)(?:\/>|>([\s\S]*?)<\/error>)/i.exec(inner);
      const skip = /<skipped\b/i.test(inner);
      if (fail || err) {
        if (fail) res.failed += 1; else res.errors += 1;
        const hit = fail || err;
        if (res.failures.length < maxFailures) {
          const text = decodeXmlEntities((hit[2] || '').replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')).trim();
          res.failures.push({
            kind: fail ? 'failure' : 'error',
            suite: suiteName || readAttr(attrs, 'classname'),
            name: readAttr(attrs, 'name'),
            message: (readAttr(hit[1], 'message') || text.split('\n')[0] || '').slice(0, 500),
            details: text.slice(0, 1500),
          });
        }
      } else if (skip) {
        res.skipped += 1;
      } else {
        res.passed += 1;
      }
    }
  };
  let sm;
  let anySuite = false;
  while ((sm = suiteRe.exec(xml)) !== null) {
    anySuite = true;
    res.suites += 1;
    if (sm[2] !== undefined) handleCases(sm[2], readAttr(sm[1], 'name'));
  }
  if (!anySuite) handleCases(xml, '');
  res.durationSec = Math.round(res.durationSec * 1000) / 1000;
  return res;
}

/**
 * Execute YAxUnit tests on a dev/test 1C infobase and parse the JUnit XML report.
 */
export async function runYaxunitTests({
  exePath,
  stand,
  password = '',
  extensions,
  modules,
  tests,
  tags,
  loadTestsFrom = '',
  testsExtensionName = '',
  timeoutSec = 900,
  checkExtensions = true,
  yaxunitExtensionName = DEFAULT_YAXUNIT_EXTENSION,
  precheckTimeoutSec = DEFAULT_PRECHECK_TIMEOUT_SEC,
  isBaseB = false,
  isBaseA = false,
  installYaxunit = false,
  yaxunitCfePath = '',
  yaxunitCfeSettingPath = '',
  yaxunitCfeUrl = '',
  yaxunitCfeSha256 = '',
  workDir = '',
  extensionFlagsVia = 'auto',
  fixExtensionFlags = false,
  keepArtifacts = false,
} = {}, deps = {}) {
  if (!stand || typeof stand !== 'object') {
    return { ok: false, phase: 'stand', error: 'Тестовый стенд 1С не задан.' };
  }
  if (isProdTestTarget(stand)) {
    return { ok: false, phase: 'stand', code: 'PROD_FORBIDDEN', error: `Прогон автотестов на продовой базе запрещён (${standAddress(stand)}).` };
  }
  if (stand.kind !== 'file' && stand.kind !== 'server') {
    return { ok: false, phase: 'stand', error: `База «${stand.id || stand.name || '?'}» не поддерживает запуск 1cv8 (нужна файловая или серверная ИБ).` };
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

  const spawnFn = deps.spawnFn || nodeSpawn;
  const dir = workDir || join(tmpdir(), `onec-yaxunit-${process.pid}-${randomBytes(4).toString('hex')}`);
  mkdirSync(dir, { recursive: true });
  const writeParamFile = deps.writeParamFile || createDefaultParamFileWriter(dir);
  const decodeLog = deps.decodeLog || decode1cLogBuffer;
  const reportPath = join(dir, 'junit.xml');
  const exitCodePath = join(dir, 'exit-code.txt');
  const logPath = join(dir, 'yaxunit.log');
  const configPath = join(dir, 'yaxunit-config.json');
  const timeoutMs = Math.max(30, Math.min(7200, Number(timeoutSec) || 900)) * 1000;
  const conn = buildConnectionArgs(stand, { password });
  const steps = [];
  const precheckTimeoutMs = Math.max(5, Math.min(timeoutMs / 1000, Number(precheckTimeoutSec) || DEFAULT_PRECHECK_TIMEOUT_SEC)) * 1000;

  const run1c = (argsRaw, label, stepTimeoutMs = timeoutMs) => new Promise((resolveStep) => {
    const outFile = join(dir, `${label}.out.log`);
    const fullArgs = [...argsRaw, '/DisableStartupDialogs', '/DisableStartupMessages', '/Out', outFile];
    let paramFile = '';
    const spawnArgs = fullArgs.includes('/P') && writeParamFile ? ['/@', (paramFile = writeParamFile(fullArgs))] : fullArgs;
    const cleanup = () => { if (paramFile) { try { rmSync(paramFile, { force: true }); } catch { /* ignore */ } } };
    let child;
    try {
      child = spawnFn(exePath, spawnArgs, { windowsHide: true });
    } catch (err) {
      cleanup();
      resolveStep({ step: label, ok: false, exitCode: -1, error: String(err?.message || err), log: '' });
      return;
    }
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        if (process.platform === 'win32' && child?.pid) {
          const killer = nodeSpawn('taskkill', ['/F', '/T', '/PID', String(child.pid)], { windowsHide: true, stdio: 'ignore' });
          killer.on?.('error', () => { try { child.kill('SIGTERM'); } catch { /* ignore */ } });
          killer.on?.('close', (kc) => { if (kc !== 0) { try { child.kill('SIGTERM'); } catch { /* ignore */ } } });
        } else {
          child.kill('SIGTERM');
        }
      } catch { try { child.kill('SIGTERM'); } catch { /* ignore */ } }
    }, stepTimeoutMs);
    child.on('error', (err) => {
      clearTimeout(timer);
      cleanup();
      resolveStep({ step: label, ok: false, exitCode: -1, error: String(err?.message || err), log: '' });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      cleanup();
      let fullLog = '';
      try { if (existsSync(outFile)) fullLog = decodeLog(readFileSync(outFile)).trim(); } catch { /* ignore */ }
      resolveStep({ step: label, ok: !timedOut && code === 0, exitCode: code, timedOut, log: fullLog.slice(0, 4000), fullLog });
    });
  });

  const runIbcmd = (ibcmdPath, args, stepTimeoutMs, extraOpts = {}) => new Promise((resolveStep) => {
    let child;
    try {
      child = spawnFn(ibcmdPath, args, { windowsHide: true, ...extraOpts });
    } catch (err) {
      resolveStep({ ok: false, exitCode: -1, error: String(err?.message || err), log: '' });
      return;
    }
    const chunks = [];
    child.stdout?.on?.('data', (d) => chunks.push(Buffer.from(d)));
    child.stderr?.on?.('data', (d) => chunks.push(Buffer.from(d)));
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; try { child.kill('SIGTERM'); } catch { /* ignore */ } }, stepTimeoutMs);
    child.on('error', (err) => { clearTimeout(timer); resolveStep({ ok: false, exitCode: -1, error: String(err?.message || err), log: '' }); });
    child.on('close', (code) => {
      clearTimeout(timer);
      let log = '';
      try { log = decodeLog(Buffer.concat(chunks)).trim(); } catch { /* ignore */ }
      resolveStep({ ok: !timedOut && code === 0, exitCode: code, timedOut, log: log.slice(0, 2000) });
    });
  });

  const listExtensions = async (label) => {
    const listRes = await run1c(['DESIGNER', ...conn, '/DumpDBCfgList', '-AllExtensions'], label, precheckTimeoutMs);
    return { listRes, installed: listRes.ok ? parseExtensionList(listRes.fullLog ?? listRes.log) : [] };
  };

  const useCom = String(extensionFlagsVia || '').trim().toLowerCase() === 'com';
  const ibcmdAuthArgs = () => [
    ...(!isOsAuth(stand) && stand.user ? [`--user=${stand.user}`] : []),
    ...(!isOsAuth(stand) && password ? [`--password=${password}`] : []),
  ];

  const disableYaxunitSafeMode = async (yaxName) => {
    const manual = `Снимите вручную у расширения ${yaxName} флаги «Безопасный режим» и «Защита от опасных действий» в Конфигураторе и повторите вызов.`;
    const failures = [];
    let flagsOn = false;
    if (stand.kind === 'file') {
      const ibcmdPath = deps.findIbcmd ? deps.findIbcmd(exePath) : findIbcmdNear(exePath);
      if (ibcmdPath) {
        const ibArgs = ['infobase', 'config', 'extension', 'update', `--name=${yaxName}`, '--safe-mode=no', '--unsafe-action-protection=no', `--db-path=${standFilePathOf(stand)}`, ...ibcmdAuthArgs()];
        const r = await runIbcmd(ibcmdPath, ibArgs, precheckTimeoutMs);
        steps.push({ step: 'yaxunit-safe-mode', ok: r.ok, method: 'ibcmd', exitCode: r.exitCode, ...(r.ok ? {} : { log: r.log, error: r.error }), command: `ibcmd infobase config extension update --name=${yaxName} --safe-mode=no --unsafe-action-protection=no` });
        if (r.ok) return { ok: true, method: 'ibcmd' };
        failures.push(`ibcmd: код ${r.exitCode}${r.timedOut ? ' (таймаут)' : ''}${r.log ? ` — ${r.log.slice(0, 300)}` : ''}`);
      } else {
        failures.push('ibcmd рядом с 1cv8 не найден');
      }
    }
    if (!useCom) {
      if (stand.kind !== 'file') return { ok: true, deferred: true, method: 'filecopy' };
      return {
        ok: false,
        flagsOn: false,
        failures,
        error: `YAxUnit загружен в ${standAddress(stand)}, но снять «Безопасный режим» и «Защиту от опасных действий» через ibcmd не удалось (${failures.join('; ')}).`,
        hint: `${manual} При необходимости COM-коннектор можно включить явно: extensionFlagsVia="com".`,
      };
    }
    const comAvailable = deps.comAvailable ?? (process.platform === 'win32');
    if (!comAvailable) {
      failures.push('COM-коннектор 1С доступен только в Windows');
    } else {
      const scriptPath = join(dir, 'yaxunit-safe-mode.ps1');
      writeFileSync(scriptPath, `\uFEFF${YAXUNIT_SAFE_MODE_COM_SCRIPT}\r\n`, 'utf8');
      const psExe = deps.powershellExe || powershellForPlatform(exePath);
      const env = {
        ...process.env,
        ONEC_YAX_CONN: buildComConnectionString(stand, { password }),
        ONEC_YAX_EXT: yaxName,
        ONEC_YAX_PROGID: deps.comProgId || 'V83.COMConnector',
      };
      const r = await runIbcmd(psExe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', scriptPath], precheckTimeoutMs, { env });
      try { rmSync(scriptPath, { force: true }); } catch { /* ignore */ }
      const parsed = parseSafeModeComOutput(r.log);
      const ok = parsed.status === 'OK';
      steps.push({ step: 'yaxunit-safe-mode', ok, method: 'com', exitCode: r.exitCode, ...(ok ? {} : { result: parsed.status, error: parsed.detail || r.error || '' }), command: `COM V83.COMConnector: ${yaxName}.SafeMode=False` });
      if (ok) return { ok: true, method: 'com' };
      if (parsed.status === 'VERIFY_FAILED') flagsOn = true;
      let why = r.timedOut ? `таймаут ${Math.round(precheckTimeoutMs / 1000)} с` : `${parsed.status}${parsed.detail ? ` — ${parsed.detail}` : ''}`;
      if (/80040154|class not registered|класс не зарегистрирован/i.test(why)) {
        why += `. COM-коннектор не зарегистрирован: regsvr32 "${join(dirname(exePath), 'comcntr.dll')}"`;
      }
      failures.push(`COM: ${why}`);
    }
    return {
      ok: false,
      flagsOn,
      failures,
      error: `YAxUnit загружен в ${testStandLabel(stand, isBaseB)}, но снять «Безопасный режим» не удалось (${failures.join('; ')}).`,
      hint: manual,
    };
  };

  const loadExtensionAndUpdate = async (loadArgs, extName, label) => {
    const load = await run1c(['DESIGNER', ...conn, ...loadArgs], label);
    if (!load.ok) return load;
    const upd = await run1c(['DESIGNER', ...conn, '/UpdateDBCfg', '-Extension', extName], `${label}-update`);
    if (!upd.ok) return { ...upd, step: label, phaseDetail: 'UpdateDBCfg' };
    return { ...load, log: [load.log, upd.log].filter(Boolean).join('\n').slice(0, 4000) };
  };

  const fixFlagsInFileDb = async (ibcmdPath, dbPath, names, labelPrefix) => {
    const flags = {};
    const changed = [];
    const missing = [];
    const auth = ibcmdAuthArgs();
    for (const name of names) {
      const info = await runIbcmd(ibcmdPath, ['infobase', 'config', 'extension', 'info', `--name=${name}`, `--db-path=${dbPath}`, ...auth], precheckTimeoutMs);
      const before = info.ok ? parseExtensionFlags(info.log) : null;
      if (!before) {
        if (/не найден|not found/i.test(info.log || '')) { missing.push(name); continue; }
        steps.push({ step: `${labelPrefix}-read`, ok: false, extension: name, exitCode: info.exitCode, log: info.log, error: info.error });
        return { ok: false, flags, changed, missing, error: `ibcmd не прочитал флаги расширения ${name} (код ${info.exitCode}${info.timedOut ? ', таймаут' : ''})${info.log ? `: ${info.log.slice(0, 300)}` : ''}` };
      }
      flags[name] = { before };
      if (!before.safeMode && !before.unsafeActionProtection) { flags[name].after = before; continue; }
      const upd = await runIbcmd(ibcmdPath, ['infobase', 'config', 'extension', 'update', `--name=${name}`, '--safe-mode=no', '--unsafe-action-protection=no', `--db-path=${dbPath}`, ...auth], precheckTimeoutMs);
      const again = upd.ok ? await runIbcmd(ibcmdPath, ['infobase', 'config', 'extension', 'info', `--name=${name}`, `--db-path=${dbPath}`, ...auth], precheckTimeoutMs) : null;
      const after = again?.ok ? parseExtensionFlags(again.log) : null;
      flags[name].after = after;
      if (!upd.ok || !after || after.safeMode || after.unsafeActionProtection) {
        steps.push({ step: `${labelPrefix}-update`, ok: false, extension: name, exitCode: upd.exitCode, log: upd.log || again?.log || '', error: upd.error });
        return { ok: false, flagsOn: true, flags, changed, missing, error: `ibcmd не снял флаги у расширения ${name} (код ${upd.exitCode})` };
      }
      changed.push(name);
    }
    return { ok: true, flags, changed, missing };
  };

  const fixFlagsViaFileCopy = async (names) => {
    if (!canAgentInstallYaxunit(stand, isBaseB, isBaseA)) {
      return { ok: false, code: isBaseA ? 'BASE_A_FORBIDDEN' : 'TEST_STAND_ROLE_REQUIRED', error: `Перезаписывать базу «${stand.name || stand.id}» (${standAddress(stand)}) агенту нельзя.` };
    }
    const ibcmdPath = deps.findIbcmd ? deps.findIbcmd(exePath) : findIbcmdNear(exePath);
    if (!ibcmdPath) {
      return { ok: false, error: `ibcmd рядом с ${exePath} не найден: без него флаги серверной базы снять нельзя.` };
    }
    const fcDir = join(dir, 'ext-flags');
    mkdirSync(fcDir, { recursive: true });
    const backupDt = join(fcDir, 'base-before.dt');
    const fileDb = join(fcDir, 'filecopy');
    const outDt = join(fcDir, 'base-flags-off.dt');
    const rm = (p) => { try { rmSync(p, { recursive: true, force: true }); } catch { /* ignore */ } };
    const cleanup = ({ keepBackup = false } = {}) => { rm(fileDb); rm(outDt); if (!keepBackup) { rm(backupDt); rm(fcDir); } };
    const t0 = Date.now();
    const dump = await run1c(['DESIGNER', ...conn, '/DumpIB', backupDt], 'ext-flags-dump');
    steps.push({ ...dump, command: 'DESIGNER /DumpIB' });
    if (!dump.ok) {
      cleanup();
      return { ok: false, error: `Не удалось выгрузить базу ${standAddress(stand)} в DT (код ${dump.exitCode}).` };
    }
    const created = await runIbcmd(ibcmdPath, ['infobase', 'create', `--db-path=${fileDb}`, '--create-database', `--restore=${backupDt}`], timeoutMs);
    steps.push({ step: 'ext-flags-filecopy', ok: created.ok, exitCode: created.exitCode, ...(created.ok ? {} : { log: created.log, error: created.error }), command: 'ibcmd infobase create --create-database --restore=<DT>' });
    if (!created.ok) {
      cleanup();
      return { ok: false, error: `ibcmd не создал файловую копию базы (код ${created.exitCode}).` };
    }
    const fixed = await fixFlagsInFileDb(ibcmdPath, fileDb, names, 'ext-flags');
    const flagsReport = { flags: fixed.flags, ...(fixed.missing.length ? { missing: fixed.missing } : {}) };
    if (!fixed.ok) {
      cleanup();
      return { ok: false, flagsOn: fixed.flagsOn === true, error: fixed.error, ...flagsReport };
    }
    steps.push({ step: 'ext-flags-check', ok: true, command: 'ibcmd infobase config extension info/update', changed: fixed.changed, ...flagsReport });
    if (fixed.changed.length === 0) {
      cleanup();
      return { ok: true, method: 'filecopy', changed: [], restored: false, seconds: Math.round((Date.now() - t0) / 1000), ...flagsReport };
    }
    const out = await runIbcmd(ibcmdPath, ['infobase', 'dump', `--db-path=${fileDb}`, outDt], timeoutMs);
    steps.push({ step: 'ext-flags-dump-copy', ok: out.ok, exitCode: out.exitCode, ...(out.ok ? {} : { log: out.log, error: out.error }), command: 'ibcmd infobase dump' });
    if (!out.ok) {
      cleanup();
      return { ok: false, flagsOn: true, error: `ibcmd не выгрузил исправленную копию в DT (код ${out.exitCode}).`, ...flagsReport };
    }
    const restore = await run1c(['DESIGNER', ...conn, '/RestoreIB', outDt], 'ext-flags-restore');
    steps.push({ ...restore, command: 'DESIGNER /RestoreIB' });
    if (!restore.ok) {
      const text = `${restore.fullLog || restore.log || ''} ${restore.error || ''}`;
      cleanup({ keepBackup: true });
      if (isExclusiveLockError(text)) {
        return { ok: false, flagsOn: true, code: 'EXCLUSIVE_LOCK', error: `Нет монопольного доступа к базе ${standAddress(stand)}: закройте Конфигуратор и сеансы 1С и повторите.`, backupDt, ...flagsReport };
      }
      return { ok: false, flagsOn: true, error: `Загрузка базы (/RestoreIB) завершилась с кодом ${restore.exitCode}. Резервная копия: ${backupDt}.`, backupDt, ...flagsReport };
    }
    cleanup();
    return { ok: true, method: 'filecopy', changed: fixed.changed, restored: true, seconds: Math.round((Date.now() - t0) / 1000), ...flagsReport };
  };

  const fixPendingFlags = async (names) => {
    if (useCom) return { ok: true, skipped: true };
    if (stand.kind === 'file') {
      const ibcmdPath = deps.findIbcmd ? deps.findIbcmd(exePath) : findIbcmdNear(exePath);
      if (!ibcmdPath) return { ok: false, error: `ibcmd рядом с ${exePath} не найден: снять флаги расширений нельзя.` };
      const r = await fixFlagsInFileDb(ibcmdPath, standFilePathOf(stand), names, 'ext-flags');
      steps.push({ step: 'ext-flags-check', ok: r.ok, command: 'ibcmd infobase config extension info/update', changed: r.changed, flags: r.flags });
      return r.ok ? { ok: true, method: 'ibcmd', ...r } : { ...r, method: 'ibcmd' };
    }
    return fixFlagsViaFileCopy(names);
  };

  const pendingFlags = new Set();
  let freshYaxunit = false;

  const installYaxunitExtension = async (yaxName) => {
    const cfe = await resolveYaxunitCfe({
      cfePath: yaxunitCfePath, settingPath: yaxunitCfeSettingPath, settingUrl: yaxunitCfeUrl, settingSha256: yaxunitCfeSha256,
    }, {
      fetchFn: deps.fetchFn, cacheDir: deps.yaxunitCacheDir, timeoutMs: deps.downloadTimeoutMs,
    });
    if (!cfe.ok) {
      steps.push({ step: 'install-yaxunit', ok: false, error: cfe.error });
      return { ok: false, error: cfe.error, hint: cfe.hint || `Укажите путь к .cfe YAxUnit (релизы: ${YAXUNIT_RELEASES_PAGE}).` };
    }
    const loadRes = await loadExtensionAndUpdate(['/LoadCfg', cfe.path, '-Extension', yaxName], yaxName, 'install-yaxunit');
    const info = { cfePath: cfe.path, cfeVersion: cfe.version || '', cfeSource: cfe.source, cfeSha256: cfe.sha256 || '', cfeSha256Verified: cfe.sha256Verified === true };
    steps.push({ ...loadRes, command: `LoadCfg ${basename(cfe.path)} -Extension ${yaxName} + UpdateDBCfg -Extension ${yaxName}`, ...info });
    if (!loadRes.ok) {
      return { ok: false, error: `Не удалось установить YAxUnit (${basename(cfe.path)}) в ${testStandLabel(stand, isBaseB)}: код ${loadRes.exitCode}.`, info };
    }
    const safe = await disableYaxunitSafeMode(yaxName);
    if (!safe.ok) {
      return { ok: false, phase: 'yaxunit_safe_mode', error: safe.error, hint: safe.hint, info: { ...info, safeModeOff: false } };
    }
    if (safe.deferred) {
      pendingFlags.add(yaxName);
      freshYaxunit = true;
    }
    const warning = cfe.sha256Verified ? '' : `SHA-256 файла ${basename(cfe.path)} не проверен (задайте yaxunitCfeSha256).`;
    return { ok: true, info: { ...info, safeModeOff: safe.deferred ? null : true, safeModeMethod: safe.method, ...(warning ? { warning } : {}) } };
  };

  const willMutateInfobase = Boolean(installYaxunit || loadTestsFrom || fixExtensionFlags);
  const executeBody = async () => {
    try {
      const testsExtName = String(testsExtensionName || cleanList(extensions)[0] || DEFAULT_TESTS_EXTENSION);
      const yaxName = String(yaxunitExtensionName || DEFAULT_YAXUNIT_EXTENSION);
      const canInstallHere = canAgentInstallYaxunit(stand, isBaseB, isBaseA);
      const targetLabel = testStandLabel(stand, isBaseB);
      const notAllowedText = isBaseA
        ? `База «${stand.name || stand.id}» (${standAddress(stand)}) привязана к хранилищу (База А): агент в неё не пишет.`
        : `База «${stand.name || stand.id}» (${standAddress(stand)}) не имеет роли dev/test: агент устанавливает YAxUnit только в dev/test или Базу Б.`;
      let yaxunitInstall = null;
      let listedExtensions = null;
      let extensionFlagsResult = null;
      const preWarnings = [];

      if (installYaxunit && !canInstallHere) {
        return {
          ok: false,
          phase: 'install_yaxunit',
          code: isBaseA ? 'BASE_A_FORBIDDEN' : 'TEST_STAND_ROLE_REQUIRED',
          error: `Установка YAxUnit агентом запрещена. ${notAllowedText}`,
          steps,
        };
      }
      if (checkExtensions || installYaxunit) {
        const { listRes, installed: firstInstalled } = await listExtensions('check-extensions');
        const listSoftFail = !listRes.ok && !listRes.timedOut && !installYaxunit;
        if (listSoftFail) {
          const tail = String(listRes.log || listRes.error || '').trim().slice(-400);
          steps.push({ ...listRes, command: 'DESIGNER /DumpDBCfgList -AllExtensions', skipped: true });
          preWarnings.push(`Список расширений базы получить не удалось (код ${listRes.exitCode}${tail ? `: ${tail}` : ''}). Проверка пропущена.`);
        } else if (!listRes.ok) {
          steps.push({ ...listRes, command: 'DESIGNER /DumpDBCfgList -AllExtensions' });
          return {
            ok: false,
            phase: 'check_extensions',
            error: listRes.timedOut
              ? `Конфигуратор не вернул список расширений за ${Math.round(precheckTimeoutMs / 1000)} с.`
              : `Не удалось получить список расширений базы (код ${listRes.exitCode}).`,
            hint: 'Если база точно готова, повторите вызов с checkExtensions=false.',
            steps,
          };
        }
        let installed = firstInstalled;
        const required = [yaxName, ...(loadTestsFrom ? [] : (cleanList(extensions).length > 0 ? cleanList(extensions) : [DEFAULT_TESTS_EXTENSION]))];
        let missing = listSoftFail ? [] : findMissingExtensions(installed, required);
        const isYax = (n) => n.toLowerCase() === yaxName.toLowerCase();
        if (!listSoftFail) {
          steps.push({ step: 'check-extensions', ok: missing.length === 0, command: 'DESIGNER /DumpDBCfgList -AllExtensions', installedExtensions: installed, ...(missing.length ? { missingExtensions: missing } : {}) });
        }

        if (installYaxunit && missing.some(isYax)) {
          const inst = await installYaxunitExtension(yaxName);
          if (!inst.ok) {
            return { ok: false, phase: inst.phase || 'install_yaxunit', error: inst.error, ...(inst.hint ? { hint: inst.hint } : {}), ...(inst.info ? { yaxunitInstall: inst.info } : {}), steps };
          }
          yaxunitInstall = inst.info;
          const again = await listExtensions('recheck-extensions');
          if (!again.listRes.ok) {
            steps.push({ ...again.listRes, command: 'DESIGNER /DumpDBCfgList -AllExtensions' });
            return { ok: false, phase: 'check_extensions', error: 'YAxUnit загружен, но повторная проверка расширений не удалась.', yaxunitInstall, steps };
          }
          installed = again.installed;
          missing = findMissingExtensions(installed, required);
          steps.push({ step: 'recheck-extensions', ok: missing.length === 0, command: 'DESIGNER /DumpDBCfgList -AllExtensions', installedExtensions: installed, ...(missing.length ? { missingExtensions: missing } : {}) });
        } else if (installYaxunit) {
          const safe = await disableYaxunitSafeMode(yaxName);
          if (safe.deferred) {
            pendingFlags.add(yaxName);
            if (installed.some((n) => n.toLowerCase() === testsExtName.toLowerCase())) pendingFlags.add(testsExtName);
            yaxunitInstall = { alreadyInstalled: true, safeModeOff: null, safeModeMethod: 'filecopy' };
          } else if (!safe.ok && safe.flagsOn) {
            return { ok: false, phase: 'yaxunit_safe_mode', error: safe.error, hint: safe.hint, steps };
          } else if (!safe.ok) {
            yaxunitInstall = { alreadyInstalled: true, safeModeOff: null, safeModeUnverified: true };
            preWarnings.push(`Снять или проверить флаги у ${yaxName} не удалось (${(safe.failures || []).join('; ')}). Тесты запущены.`);
          } else {
            yaxunitInstall = { alreadyInstalled: true, safeModeOff: true, safeModeMethod: safe.method };
          }
        }

        if (!listSoftFail) listedExtensions = installed;
        if (missing.length > 0) {
          const noYax = missing.some(isYax);
          const needsUserConsent = noYax && !installYaxunit && canInstallHere;
          let hint;
          if (needsUserConsent) {
            hint = `Уточните у пользователя согласие установить YAxUnit в ${targetLabel}, затем повторите вызов с installYaxunit=true (cfe проверяется по SHA-256; безопасный режим снимается автоматически).`;
          } else if (noYax && !canInstallHere) {
            hint = `${notAllowedText} Выберите dev/test стенд (standId) или установите YAxUnit вручную.`;
          } else if (noYax) {
            hint = `YAxUnit после установки не виден под именем ${yaxName}. Передайте yaxunitExtensionName при другом имени.`;
          } else {
            hint = `Загрузите тестовое расширение этим же вызовом (loadTestsFrom=<каталог XML>, testsExtensionName=${testsExtName}) или укажите extensions.`;
          }
          return {
            ok: false,
            phase: 'check_extensions',
            error: `В базе нет расширений: ${missing.join(', ')}. Установлены: ${installed.join(', ') || 'ни одного'}.`,
            hint,
            ...(needsUserConsent ? { needsUserConsent: true } : {}),
            installedExtensions: installed,
            missingExtensions: missing,
            ...(yaxunitInstall ? { yaxunitInstall } : {}),
            ...(extensionFlagsResult ? { extensionFlags: extensionFlagsResult } : {}),
            steps,
          };
        }
      }

      if (loadTestsFrom) {
        const extName = testsExtName;
        const loadRes = await loadExtensionAndUpdate(['/LoadConfigFromFiles', resolve(loadTestsFrom), '-Extension', extName], extName, 'load-tests');
        steps.push({ ...loadRes, command: `LoadConfigFromFiles -Extension ${extName} + UpdateDBCfg` });
        if (!loadRes.ok) {
          return { ok: false, phase: 'load_tests', error: `Не удалось загрузить тестовое расширение «${extName}» в базу.`, steps };
        }
        const known = listedExtensions;
        if (!useCom && (known === null || !known.some((n) => n.toLowerCase() === extName.toLowerCase()))) pendingFlags.add(extName);
      }
      if (fixExtensionFlags && !useCom) {
        pendingFlags.add(yaxName);
        pendingFlags.add(testsExtName);
      }
      if (pendingFlags.size > 0) {
        const names = [...pendingFlags];
        const fix = await fixPendingFlags(names);
        if (fix.ok) {
          if (yaxunitInstall && pendingFlags.has(yaxName)) yaxunitInstall = { ...yaxunitInstall, safeModeOff: true };
        } else if (fix.flagsOn || freshYaxunit || fix.code) {
          return {
            ok: false,
            phase: 'extension_flags',
            ...(fix.code ? { code: fix.code } : {}),
            error: `${fix.error} Тесты не запускались: с «Безопасным режимом» YAxUnit зависает.`,
            hint: `Снимите вручную у ${names.join(', ')} флаги «Безопасный режим» и «Защита от опасных действий» или повторите с fixExtensionFlags=true.`,
            ...(fix.backupDt ? { backupDt: fix.backupDt } : {}),
            ...(fix.flags ? { extensionFlags: fix.flags } : {}),
            ...(yaxunitInstall ? { yaxunitInstall: { ...yaxunitInstall, safeModeOff: false } } : {}),
            steps,
          };
        } else {
          if (yaxunitInstall) yaxunitInstall = { ...yaxunitInstall, safeModeUnverified: true };
          preWarnings.push(`Проверить флаги у ${names.join(', ')} не удалось (${fix.error}). Тесты запущены.`);
        }
        extensionFlagsResult = fix.ok
          ? { method: fix.method, changed: fix.changed || [], restored: fix.restored === true, flags: fix.flags, ...(fix.seconds != null ? { seconds: fix.seconds } : {}) }
          : null;
      }

      const effectiveExtensions = loadTestsFrom
        ? [...new Set([testsExtName, ...(Array.isArray(extensions) ? extensions : [])].filter(Boolean))]
        : extensions;
      const cfg = buildYaxunitConfig({ extensions: effectiveExtensions, modules, tests, tags, reportPath, exitCodePath, logPath });
      writeFileSync(configPath, JSON.stringify(cfg, null, 2), 'utf8');
      const runRes = await run1c(['ENTERPRISE', ...conn, '/C', `RunUnitTests=${configPath}`], 'run-tests');
      steps.push({ ...runRes, command: 'ENTERPRISE /C RunUnitTests' });

      let yaxExit = null;
      try {
        if (existsSync(exitCodePath)) {
          const raw = readFileSync(exitCodePath, 'utf8').replace(/^\uFEFF/, '').trim();
          if (raw !== '') yaxExit = Number(raw);
        }
      } catch { /* ignore */ }
      let yaxLog = '';
      try { if (existsSync(logPath)) yaxLog = decodeLog(readFileSync(logPath)).trim().slice(-4000); } catch { /* ignore */ }

      if (!existsSync(reportPath)) {
        return {
          ok: false,
          phase: runRes.timedOut ? 'timeout' : 'no_report',
          error: runRes.timedOut
            ? `1С не завершилась за ${Math.round(timeoutMs / 1000)} с. Проверьте наличие YAxUnit и снятие «Безопасного режима».`
            : 'Отчёт YAxUnit не создан. Проверьте, что в базе установлено расширение YAxUnit и тестовое расширение.',
          yaxunitExitCode: yaxExit,
          yaxunitLog: yaxLog,
          ...(preWarnings.length ? { warning: preWarnings.join(' ') } : {}),
          ...(yaxunitInstall ? { yaxunitInstall } : {}),
          ...(extensionFlagsResult ? { extensionFlags: extensionFlagsResult } : {}),
          steps,
        };
      }
      const summary = parseJUnitReport(readFileSync(reportPath, 'utf8'));
      const processOk = !runRes.timedOut && runRes.ok;
      const testsPassed = processOk && summary.total > 0 && summary.passed > 0 && summary.failed === 0 && summary.errors === 0 && (yaxExit === null || yaxExit === 0);
      const broken = summary.failed + summary.errors;
      let warning = '';
      if (summary.total === 0) warning = 'Тестов не найдено: проверьте фильтр (extensions/modules/tests) и регистрацию в ИсполняемыеСценарии().';
      else if (broken > 0) warning = `Упало тестов: ${broken} из ${summary.total}.`;
      else if (!testsPassed) warning = `YAxUnit вернул код завершения ${yaxExit}: проверьте журнал YAxUnit.`;
      if (yaxunitInstall?.warning) warning = [warning, yaxunitInstall.warning].filter(Boolean).join(' ');
      if (preWarnings.length) warning = [warning, ...preWarnings].filter(Boolean).join(' ');

      return {
        ok: true,
        testsPassed,
        phase: 'done',
        ...summary,
        yaxunitExitCode: yaxExit,
        ...(warning ? { warning } : {}),
        reportPath,
        yaxunitLog: testsPassed ? '' : yaxLog,
        ...(yaxunitInstall ? { yaxunitInstall } : {}),
        ...(extensionFlagsResult ? { extensionFlags: extensionFlagsResult } : {}),
        steps: steps.map((s) => (s.ok
          ? { step: s.step, ok: true, command: s.command, ...(s.cfePath ? { cfePath: s.cfePath, cfeVersion: s.cfeVersion, cfeSource: s.cfeSource } : {}) }
          : s)),
      };
    } finally {
      if (!keepArtifacts) {
        for (const f of [configPath, ...['check-extensions', 'install-yaxunit', 'install-yaxunit-update', 'recheck-extensions', 'load-tests', 'load-tests-update', 'ext-flags-dump', 'ext-flags-restore', 'run-tests'].map((n) => join(dir, `${n}.out.log`))]) {
          try { rmSync(f, { force: true }); } catch { /* ignore */ }
        }
      }
    }
  };

  if (willMutateInfobase) {
    return withInfobaseWriteLock(stand, executeBody, deps.lockRoot ? { lockRoot: deps.lockRoot } : {});
  }
  return executeBody();
}
