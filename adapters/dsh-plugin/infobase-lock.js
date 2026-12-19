// Clean-room MIT inter-process physical infobase write lock and stand write-authorization guard.
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const PROD_TARGET_RE = /(^|[^a-z0-9])(prod|production|prd|live)([^a-z0-9]|$)/i;

/**
 * Authorizes a mutating agent operation against a 1C stand.
 * - Requires explicit `role === 'dev' || role === 'test'` (missing/unknown roles are rejected fail-closed).
 * - Rejects prod / production / prd / live targets by role OR connection target unconditionally.
 * - For `partial_load` / `test_load`, requires explicit `allowAgentPartialLoad === true`
 *   (strictly separated from `allow_write` which governs HTTP stand-exec writes).
 */
export function authorizeStandWrite(stand, { action = 'partial_load' } = {}) {
  if (!stand || typeof stand !== 'object') {
    return { ok: false, code: 'STAND_NOT_FOUND', error: 'Стенд 1С не задан.' };
  }
  const role = String(stand.role || '').trim().toLowerCase();
  const targetHay = [stand.server, stand.ref, stand.filePath || stand.file_path, stand.url]
    .map((v) => String(v || ''))
    .join(' ');
  if (role === 'prod' || role === 'production' || role === 'prd' || role === 'live' || PROD_TARGET_RE.test(targetHay)) {
    return {
      ok: false,
      code: 'PROD_FORBIDDEN',
      error: `Запись в стенд «${stand.name || stand.id || '?'}» (роль: ${role || 'unknown'}) запрещена политикой безопасности (похоже на prod/live).`,
    };
  }
  if (role !== 'dev' && role !== 'test') {
    return {
      ok: false,
      code: 'TEST_STAND_ROLE_REQUIRED',
      error: `Запись в стенд «${stand.name || stand.id || '?'}» запрещена: требуется явная роль "dev" или "test" (сейчас: "${role || 'не задана'}").`,
    };
  }
  if (action === 'partial_load' || action === 'test_load') {
    if (stand.allowAgentPartialLoad !== true) {
      return {
        ok: false,
        code: 'PARTIAL_LOAD_DISABLED',
        error: `У dev-базы «${stand.name || stand.id || '?'}» выключена настройка «allowAgentPartialLoad». Включите её явно для стенда или загрузите пакет из build/ вручную.`,
      };
    }
    return { ok: true, reason: 'dev_partial_load_enabled' };
  }
  if (action === 'http_write' && stand.allow_write !== true) {
    return {
      ok: false,
      code: 'ALLOW_WRITE_DISABLED',
      error: `У стенда «${stand.name || stand.id || '?'}» выключена запись (allow_write !== true).`,
    };
  }
  return { ok: true, reason: 'authorized' };
}

/**
 * Returns a canonical key identifying a physical 1C infobase for inter-process write serialization.
 */
export function getPhysicalInfobaseKey(stand) {
  if (!stand || typeof stand !== 'object') return 'unknown';
  const filePath = String(stand.filePath || stand.file_path || '').trim();
  if ((stand.kind === 'file' || (!stand.kind && filePath)) && filePath) {
    return `file::${resolve(filePath).toLowerCase()}`;
  }
  const server = String(stand.server || stand.devBaseServer || '').trim();
  const ref = String(stand.ref || stand.devBaseRef || '').trim();
  if (server && ref) {
    return `server::${server.toLowerCase()}::${ref.toLowerCase()}`;
  }
  const dbServer = String(stand.dbServer || stand.devBaseDbServer || '').trim();
  const dbName = String(stand.dbName || stand.devBaseDbName || '').trim();
  if (dbServer && dbName) {
    return `dbms::${dbServer.toLowerCase()}::${dbName.toLowerCase()}`;
  }
  return `stand::${String(stand.id || 'unknown').trim().toLowerCase()}`;
}

function isPidAlive(pid) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 0) return false;
  try {
    process.kill(n, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

function tryAcquireFileLock(lockFile, payload) {
  const writeOnce = () => writeFileSync(lockFile, JSON.stringify(payload), { flag: 'wx' });
  try {
    writeOnce();
    return { ok: true };
  } catch (err) {
    if (err?.code !== 'EEXIST') {
      return { ok: false, code: 'LOCK_FS_ERROR', error: `Ошибка создания lock-файла (${lockFile}): ${err?.message || err}` };
    }
    const recoverLock = `${lockFile}.recover`;
    try {
      writeFileSync(recoverLock, String(process.pid), { flag: 'wx' });
      try {
        const meta = JSON.parse(readFileSync(lockFile, 'utf8'));
        const alive = isPidAlive(meta?.pid);
        // Never steal a lock held by a live process (even on long operations).
        if (!alive) {
          rmSync(lockFile, { force: true });
          writeOnce();
          return { ok: true, recoveredStale: true };
        }
      } finally {
        try { rmSync(recoverLock, { force: true }); } catch { /* ignore */ }
      }
    } catch (retryErr) {
      if (retryErr?.code && retryErr.code !== 'EEXIST') {
        return { ok: false, code: 'LOCK_FS_ERROR', error: `Ошибка восстановления lock-файла (${lockFile}): ${retryErr.message}` };
      }
    }
    return { ok: false, code: 'LOCK_BUSY' };
  }
}

function releaseOwnedLock(lockFile, ownerToken) {
  try {
    const meta = JSON.parse(readFileSync(lockFile, 'utf8'));
    if (meta?.ownerToken && meta.ownerToken !== ownerToken) return;
    rmSync(lockFile, { force: true });
  } catch { /* ignore */ }
}

/**
 * Inter-process lock scoped to a physical 1C infobase during write operations
 * (`LoadConfigFromFiles`, `UpdateDBCfg`, `ibcmd config import/apply`, test loading).
 */
export async function withInfobaseWriteLock(stand, fn, { lockRoot = join(tmpdir(), 'onec-ib-locks') } = {}) {
  const key = getPhysicalInfobaseKey(stand);
  const hash = createHash('sha256').update(key).digest('hex').slice(0, 20);
  mkdirSync(lockRoot, { recursive: true });
  const lockFile = join(lockRoot, `${hash}.lock`);
  const ownerToken = `${process.pid}-${Date.now()}-${randomBytes(4).toString('hex')}`;
  const acquired = tryAcquireFileLock(lockFile, { key, pid: process.pid, ownerToken, at: new Date().toISOString() });
  if (!acquired.ok) {
    if (acquired.code === 'LOCK_FS_ERROR') {
      return { ok: false, code: 'IB_LOCK_FS_ERROR', error: acquired.error };
    }
    return {
      ok: false,
      code: 'IB_WRITE_LOCKED',
      error: `В физическую базу (${key}) уже выполняется другая операция записи/обновления (lock: ${lockFile}). Дождитесь завершения — параллельная запись заблокирована.`,
    };
  }
  try {
    return await fn();
  } finally {
    releaseOwnedLock(lockFile, ownerToken);
  }
}
