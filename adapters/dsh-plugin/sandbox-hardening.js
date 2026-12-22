/**
 * Delivery hardening helpers for 1C sandbox / build / apply operations:
 * 1. Disk-space preflight (`statfsSync`) before heavy operations (workspace, TEMP, build).
 * 2. `ConfigDumpInfo.xml` root-tag validation (prevents metadata XML substitution).
 * 3. Structured 1C / ibcmd / Designer / Git error classifier (9 codes + meaningful first line).
 * 4. Anti-polling throttle for `job_status` when native `ctx.jobs` push notifications are active.
 * 5. 3-stage delivery ledger (`syncedToGit` / `loadedToEditor` / `appliedToDb`) + integrity lock.
 */
import { existsSync, openSync, readSync, closeSync, statfsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, parse as parsePath, resolve } from 'node:path';

export const DEFAULT_MIN_FREE_GB_FULL = 6;
export const DEFAULT_MIN_FREE_GB_PARTIAL = 2;
export const DEFAULT_JOB_STATUS_THROTTLE_MS = 30_000;

function findExistingAncestor(targetPath) {
  let cur = resolve(String(targetPath || '.'));
  for (let i = 0; i < 16; i += 1) {
    if (existsSync(cur)) return cur;
    const parent = dirname(cur);
    if (!parent || parent === cur) break;
    cur = parent;
  }
  return parsePath(cur).root || cur;
}

/**
 * Checks free disk space on target volumes before starting a heavy operation.
 * @param {Array<{ label: string, path: string, minFreeGb?: number }>} targets
 * @param {{ defaultMinFreeGb?: number, statfsImpl?: typeof statfsSync }} [options]
 */
export function checkDiskHeadroom(targets = [], options = {}) {
  const defaultMin = Number.isFinite(Number(options.defaultMinFreeGb))
    ? Number(options.defaultMinFreeGb)
    : DEFAULT_MIN_FREE_GB_PARTIAL;
  const statfsFn = typeof options.statfsImpl === 'function' ? options.statfsImpl : statfsSync;
  const checks = [];
  const failed = [];
  const seenRoots = new Map();

  for (const item of Array.isArray(targets) ? targets : []) {
    const rawPath = String(item?.path || '').trim();
    if (!rawPath) continue;
    const requiredGb = Number.isFinite(Number(item?.minFreeGb)) ? Number(item.minFreeGb) : defaultMin;
    const probePath = findExistingAncestor(rawPath);
    const rootKey = (parsePath(probePath).root || probePath).toLowerCase();
    const prev = seenRoots.get(rootKey);
    if (prev && prev.requiredGb >= requiredGb) continue;

    let freeBytes = null;
    try {
      const st = statfsFn(probePath);
      const bavail = Number(st?.bavail ?? st?.bfree ?? 0);
      const bsize = Number(st?.bsize ?? 0);
      if (Number.isFinite(bavail) && Number.isFinite(bsize) && bsize > 0) {
        freeBytes = bavail * bsize;
      }
    } catch {
      // Skip volumes where statfs is unsupported by the OS to avoid false blocks.
      continue;
    }
    if (freeBytes === null) continue;
    const freeGb = Math.round((freeBytes / (1024 ** 3)) * 100) / 100;
    const ok = freeGb >= requiredGb;
    const entry = {
      label: String(item?.label || probePath),
      path: rawPath,
      volume: parsePath(probePath).root || probePath,
      freeGb,
      requiredGb,
      ok,
    };
    seenRoots.set(rootKey, entry);
    checks.push(entry);
    if (!ok) failed.push(entry);
  }

  if (failed.length > 0) {
    const details = failed
      .map((f) => `${f.label} (${f.volume}): свободно ${f.freeGb} ГБ, требуется >= ${f.requiredGb} ГБ`)
      .join('; ');
    return {
      ok: false,
      code: 'LOW_DISK_SPACE',
      checks,
      failed,
      error: `Недостаточно свободного места на диске до старта операции: ${details}. Освободите место и повторите.`,
    };
  }
  return { ok: true, checks, failed: [] };
}

/**
 * Verifies that `ConfigDumpInfo.xml` is an actual 1C export manifest (`<ConfigDumpInfo>`)
 * rather than an accidentally overwritten metadata object XML.
 */
export function validateConfigDumpInfo(filePath) {
  const target = String(filePath || '').trim();
  if (!target || !existsSync(target)) {
    return { ok: false, code: 'MISSING_CONFIG_DUMP_INFO', error: `Файл ConfigDumpInfo.xml не найден: ${target}` };
  }
  let head = '';
  let fd;
  try {
    fd = openSync(target, 'r');
    const buf = Buffer.alloc(4096);
    const bytesRead = readSync(fd, buf, 0, buf.length, 0);
    head = buf.subarray(0, bytesRead).toString('utf8').replace(/^\uFEFF/, '');
  } catch (err) {
    return {
      ok: false,
      code: 'UNREADABLE_CONFIG_DUMP_INFO',
      error: `Не удалось прочитать ConfigDumpInfo.xml: ${String(err?.message || err)}`,
    };
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }

  const withoutProlog = head
    .replace(/<\?xml[\s\S]*?\?>/gi, '')
    .replace(/<!--[\s\S]*?-->/g, '')
    .trim();
  const rootMatch = withoutProlog.match(/^<([A-Za-z0-9_:-]+)\b/);
  const detectedRootTag = rootMatch ? rootMatch[1] : '';

  if (detectedRootTag !== 'ConfigDumpInfo') {
    return {
      ok: false,
      code: 'CORRUPT_CONFIG_DUMP_INFO',
      detectedRootTag: detectedRootTag || '(empty)',
      error: `Повреждён ConfigDumpInfo.xml (${target}): вместо корневого <ConfigDumpInfo> обнаружен <${detectedRootTag || 'неизвестный тег'}>. Не восстанавливайте его вслепую из HEAD — выполните полную выгрузку в чистый каталог.`,
    };
  }

  const formatMatch = withoutProlog.match(/\bformatVersion\s*=\s*["']([^"']+)["']/i);
  return {
    ok: true,
    detectedRootTag,
    formatVersion: formatMatch ? formatMatch[1] : '',
  };
}

/**
 * Extracts the first meaningful error line, filtering out noisy INFO banners and command lines.
 */
export function extractFirstMeaningfulErrorLine(rawText) {
  const lines = String(rawText || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  for (const line of lines) {
    if (/^\[?INFO\]?[:\s]/i.test(line)) continue;
    if (/^(?:"?[A-Z]:\\.*(?:1cv8|ibcmd)\.exe"?|pwsh|powershell)\b/i.test(line)) continue;
    if (/^[-=]{4,}$/.test(line)) continue;
    return line.slice(0, 320);
  }
  return (lines[0] || '').slice(0, 320);
}

/**
 * Classifies 1C / ibcmd / Designer / Git errors into one of 9 structured codes
 * with a targeted actionable hint (never emitting false password hints on unrelated errors).
 */
export function classify1cOperationError(rawText) {
  const text = String(rawText || '');
  const firstLine = extractFirstMeaningfulErrorLine(text);

  if (/Нарушена целостность структуры конфигурации|integrity.*configuration/i.test(text)) {
    return {
      code: 'DB_INTEGRITY_ERROR',
      stopFurtherWrites: true,
      firstLine,
      hint: 'Нарушена целостность структуры конфигурации БД. Автоматические попытки записи остановлены — не повторяйте импорт до проверки/восстановления БД и сверки бэкапов (.cf/.cfe не содержат данные ИБ).',
    };
  }
  if (/недостаточно места на диске|no space left|ENOSPC|Windows\s*112|error\s*112\b|ошибка\s*112\b|disk full/i.test(text)) {
    return {
      code: 'LOW_DISK_SPACE',
      stopFurtherWrites: false,
      firstLine,
      hint: 'Закончилось место на диске (рабочий каталог или %TEMP%). Проверьте свободное место и очистите старые временные каталоги перед повтором.',
    };
  }
  if (/Ошибка исключительной блокировки|exclusive lock|блокировк[аи]\s+информационной\s+базы/i.test(text)) {
    const appMatch = text.match(/(тонкий клиент|толстый клиент|конфигуратор|веб-клиент|фоновое задание|COM-соединение|ibcmd)/i);
    const blocker = appMatch ? appMatch[1] : 'другой сеанс 1С';
    return {
      code: 'EXCLUSIVE_LOCK',
      stopFurtherWrites: false,
      blocker,
      firstLine,
      hint: `База занята сеансом (${blocker}). Закройте блокирующий сеанс или перейдите в режим «Локальный Git и сборка», чтобы не конкурировать за личную ИБ.`,
    };
  }
  if (/требуется полная выгрузка|full\s+(?:dump|export)\s+required|Неизвестное свойство|Отсутствует контейнер метаданных|не пуст|directory is not empty/i.test(text)) {
    return {
      code: 'FULL_DUMP_REQUIRED',
      stopFurtherWrites: false,
      firstLine,
      hint: 'Инкрементальная выгрузка/загрузка невозможна для текущего состояния каталога XML. Проверьте ConfigDumpInfo.xml и выполните полную выгрузку в отдельный чистый каталог.',
    };
  }
  if (/SELECT\s+.*ExtensionsInfo|permission was denied|недостаточно прав\s+для\s+выполнения|access\s+denied.*sql|0x80070005|login failed for user|cannot open database|ошибка входа пользователя/i.test(text)) {
    return {
      code: 'SQL_PERMISSION_DENIED',
      stopFurtherWrites: false,
      firstLine,
      hint: 'Недостаточно прав на уровне СУБД или файловой системы, либо СУБД отклонила учётную запись (проверьте права учётной записи в СУБД и ACL каталога).',
    };
  }
  if (/Ошибка в параметрах командной строки|Ошибка разбора параметра|invalid command.?line|unknown option|неверн(?:ый|ые)\s+параметр/i.test(text)) {
    return {
      code: 'CLI_SYNTAX_ERROR',
      stopFurtherWrites: false,
      firstLine,
      hint: 'Ошибка параметров командной строки 1cv8/ibcmd (не проблема пароля). Проверьте путь расширения, имя файла и синтаксис аргументов.',
    };
  }
  if (/dubious ownership|not a git repository|uncommitted changes|незакоммичен|diverged|non-fast-forward/i.test(text)) {
    return {
      code: 'GIT_OWNERSHIP_OR_STATE',
      stopFurtherWrites: false,
      firstLine,
      hint: 'Проблема состояния или владельца Git-репозитория. Проверьте `git status`, safe.directory или используйте отдельный worktree без сброса ручных правок.',
    };
  }
  if (/Превышен таймаут|ETIMEDOUT|timed?\s*out/i.test(text)) {
    return {
      code: 'TIMEOUT',
      stopFurtherWrites: false,
      firstLine,
      hint: 'Превышен лимит ожидания операции 1С/Git. Проверьте, не завершилась ли дочерняя операция в фоне, прежде чем запускать повтор.',
    };
  }
  if (/аутентиф|authentication|неправильное имя или пароль|требуется вход в ИБ|invalid password/i.test(text)) {
    return {
      code: 'AUTH_FAILED',
      stopFurtherWrites: false,
      firstLine,
      hint: 'Ошибка входа в ИБ 1С. Проверьте логин/пароль и режим аутентификации (ibcmd не поддерживает /WA+ без логина/пароля).',
    };
  }

  return {
    code: 'UNKNOWN_1C_ERROR',
    stopFurtherWrites: false,
    firstLine,
    hint: firstLine ? `Причина: ${firstLine}` : 'Неизвестная ошибка операции 1С — проверьте протокол выполнения.',
  };
}

/**
 * Throttles repeated `job_status` polling calls when native `ctx.jobs` push notifications are active.
 */
export class JobStatusThrottle {
  constructor({ minIntervalMs = DEFAULT_JOB_STATUS_THROTTLE_MS } = {}) {
    this.minIntervalMs = Math.max(1000, Number(minIntervalMs) || DEFAULT_JOB_STATUS_THROTTLE_MS);
    this._lastByJob = new Map();
  }

  check(jobId, { hasNativePush = false, isTerminal = false, now = Date.now() } = {}) {
    const key = String(jobId || '').trim();
    if (!key || !hasNativePush || isTerminal) {
      if (isTerminal && key) this._lastByJob.delete(key);
      return { throttled: false, retryAfterSec: 0 };
    }
    const prev = this._lastByJob.get(key) || 0;
    const elapsed = now - prev;
    if (prev > 0 && elapsed < this.minIntervalMs) {
      const retryAfterSec = Math.max(1, Math.ceil((this.minIntervalMs - elapsed) / 1000));
      return {
        throttled: true,
        retryAfterSec,
        message: `Задача ${key} выполняется в фоне и автоматически разбудит агента при завершении (ctx.jobs). Не опрашивайте job_status в цикле (повтор не ранее чем через ${retryAfterSec} с).`,
      };
    }
    this._lastByJob.set(key, now);
    return { throttled: false, retryAfterSec: 0 };
  }

  clear(jobId) {
    if (jobId) this._lastByJob.delete(String(jobId));
  }
}

/**
 * 3-stage delivery ledger keyed by `<baseBKey>::<bindingId>`:
 *   1) `syncedToGit` (Base A export committed to Git)
 *   2) `loadedToEditor` (loaded into Base B editable configuration)
 *   3) `appliedToDb` (Base B DB configuration updated & extensions verified)
 * Plus a hard `integrityBroken` write lock on `DB_INTEGRITY_ERROR`.
 */
export function deliveryLedgerKey(baseBKey, bindingId = 'main') {
  return `${String(baseBKey || 'default').trim()}::${String(bindingId || 'main').trim()}`;
}

export function recordDeliveryState(ledger, {
  baseBKey,
  bindingId = 'main',
  stage,
  sha = '',
  integrityBroken = false,
  error = '',
  now = new Date().toISOString(),
} = {}) {
  const next = ledger && typeof ledger === 'object' ? { ...ledger } : {};
  const key = deliveryLedgerKey(baseBKey, bindingId);
  const prev = next[key] && typeof next[key] === 'object' ? { ...next[key] } : {
    baseBKey: String(baseBKey || 'default').trim(),
    bindingId: String(bindingId || 'main').trim(),
    syncedToGit: null,
    loadedToEditor: null,
    appliedToDb: null,
    integrityBroken: false,
    lastError: '',
  };

  if (stage === 'syncedToGit') {
    prev.syncedToGit = { sha, at: now };
  } else if (stage === 'loadedToEditor') {
    prev.loadedToEditor = { sha, at: now };
  } else if (stage === 'appliedToDb') {
    prev.appliedToDb = { sha, at: now };
    prev.integrityBroken = false;
    prev.lastError = '';
  }

  if (integrityBroken) {
    prev.integrityBroken = true;
    prev.integrityBrokenAt = now;
  }
  if (error) {
    prev.lastError = String(error).slice(0, 400);
  }
  prev.updatedAt = now;
  next[key] = prev;
  return next;
}

export function isBaseBWriteBlocked(ledger, baseBKey) {
  if (!ledger || typeof ledger !== 'object') return { blocked: false };
  const prefix = `${String(baseBKey || 'default').trim()}::`;
  for (const [k, entry] of Object.entries(ledger)) {
    if (k.startsWith(prefix) && entry?.integrityBroken) {
      return {
        blocked: true,
        key: k,
        bindingId: entry.bindingId || 'main',
        at: entry.integrityBrokenAt || entry.updatedAt || '',
        reason: entry.lastError || 'Нарушена целостность структуры конфигурации БД Б',
      };
    }
  }
  return { blocked: false };
}

export function resetBaseBIntegrityLock(ledger, baseBKey) {
  const next = ledger && typeof ledger === 'object' ? { ...ledger } : {};
  const prefix = `${String(baseBKey || 'default').trim()}::`;
  for (const [k, entry] of Object.entries(next)) {
    if (k.startsWith(prefix) && entry && typeof entry === 'object') {
      next[k] = { ...entry, integrityBroken: false, lastError: '' };
    }
  }
  return next;
}

export function getDefaultTempPath() {
  return tmpdir();
}
