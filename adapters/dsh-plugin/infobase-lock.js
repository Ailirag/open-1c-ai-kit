// Clean-room MIT inter-process physical infobase write lock and stand write-authorization guard.
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { threadId } from 'node:worker_threads';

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

// In-process lock owners stored on globalThis so hot plugin reloads (HMR) still recognize active in-process ops.
const IB_LOCK_OWNERS_KEY = Symbol.for('open-1c-ai-kit.ibWriteLockOwners');
function ibLockOwners() {
  if (!(globalThis[IB_LOCK_OWNERS_KEY] instanceof Map)) globalThis[IB_LOCK_OWNERS_KEY] = new Map();
  return globalThis[IB_LOCK_OWNERS_KEY];
}

// Stale `.recover` guard (process crashed between create and unlink): reclaim after 60s.
const STALE_RECOVER_MS = 60_000;
// Minimum age before treating an unreadable/corrupt lock file as stale (avoids racing a writer mid-write).
const UNREADABLE_GRACE_MS = 5_000;
// Maximum lock lifetime even when the process is still alive (longest 1C step is 4h).
export const IB_WRITE_LOCK_MAX_MS = 5 * 60 * 60 * 1000;

/**
 * Determines whether an existing infobase write lock is stale and safe to reclaim:
 * - unreadable/corrupt JSON older than grace period (`unreadable`)
 * - owning OS process is dead (`owner_dead`)
 * - same process, but `ownerToken` is no longer in the active owner registry (`owner_finished`)
 * - lock age exceeded `maxMs` (`expired`)
 * Returns `''` when the lock is still live.
 */
export function staleIbLockReason(meta, { now = Date.now(), pidAlive = isPidAlive, owners = ibLockOwners(), fileAgeMs = Infinity, currentThreadId = threadId } = {}) {
  if (!meta || typeof meta !== 'object') {
    return Number.isFinite(fileAgeMs) && fileAgeMs < UNREADABLE_GRACE_MS ? '' : 'unreadable';
  }
  const pid = Number(meta.pid);
  if (!pidAlive(pid)) return 'owner_dead';
  const lockThreadId = Number.isInteger(meta.threadId) ? meta.threadId : 0;
  if (pid === process.pid && lockThreadId === currentThreadId && meta.ownerToken) {
    // Demonstrably active in this execution context — never expire while held; otherwise already finished.
    return owners.has(meta.ownerToken) ? '' : 'owner_finished';
  }
  const at = Date.parse(meta.at || '');
  const maxMs = Number(meta.maxMs) > 0 ? Number(meta.maxMs) : IB_WRITE_LOCK_MAX_MS;
  if (Number.isFinite(at) && now - at > maxMs) return 'expired';
  return '';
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
      const st = statSync(recoverLock);
      if (Date.now() - st.mtimeMs > STALE_RECOVER_MS) rmSync(recoverLock, { force: true });
    } catch { /* no .recover file */ }
    let holder = null;
    try {
      writeFileSync(recoverLock, String(process.pid), { flag: 'wx' });
      try {
        let meta = null;
        let fileAgeMs = Infinity;
        try {
          fileAgeMs = Math.max(0, Date.now() - statSync(lockFile).mtimeMs);
        } catch { /* lock may have vanished */ }
        try { meta = JSON.parse(readFileSync(lockFile, 'utf8')); } catch { meta = null; }
        holder = meta;
        const staleReason = staleIbLockReason(meta, { fileAgeMs });
        if (staleReason) {
          rmSync(lockFile, { force: true });
          writeOnce();
          return { ok: true, recoveredStale: true, staleReason, staleHolder: meta };
        }
      } finally {
        try { rmSync(recoverLock, { force: true }); } catch { /* ignore */ }
      }
    } catch (retryErr) {
      if (retryErr?.code && retryErr.code !== 'EEXIST') {
        return { ok: false, code: 'LOCK_FS_ERROR', error: `Ошибка восстановления lock-файла (${lockFile}): ${retryErr.message}` };
      }
    }
    return { ok: false, code: 'LOCK_BUSY', holder };
  }
}

function describeLockHolder(holder) {
  if (!holder || typeof holder !== 'object') return '';
  const parts = [];
  if (holder.op) parts.push(`операция «${holder.op}»`);
  const at = Date.parse(holder.at || '');
  if (Number.isFinite(at)) parts.push(`идёт ${Math.max(0, Math.round((Date.now() - at) / 60000))} мин (с ${holder.at})`);
  if (holder.pid) parts.push(Number(holder.pid) === process.pid ? `в этом же процессе DSH (PID ${holder.pid})` : `процесс PID ${holder.pid}`);
  return parts.join(', ');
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
export async function withInfobaseWriteLock(stand, fn, { lockRoot = join(tmpdir(), 'onec-ib-locks'), op = '', maxMs = IB_WRITE_LOCK_MAX_MS } = {}) {
  const key = getPhysicalInfobaseKey(stand);
  const hash = createHash('sha256').update(key).digest('hex').slice(0, 20);
  mkdirSync(lockRoot, { recursive: true });
  const lockFile = join(lockRoot, `${hash}.lock`);
  const ownerToken = `${process.pid}-${Date.now()}-${randomBytes(4).toString('hex')}`;
  const owners = ibLockOwners();
  owners.set(ownerToken, { lockFile, op });
  const acquired = tryAcquireFileLock(lockFile, {
    key,
    pid: process.pid,
    threadId,
    ownerToken,
    at: new Date().toISOString(),
    op: String(op || ''),
    maxMs,
  });
  if (!acquired.ok) {
    owners.delete(ownerToken);
    if (acquired.code === 'LOCK_FS_ERROR') {
      return { ok: false, code: 'IB_LOCK_FS_ERROR', error: acquired.error };
    }
    const who = describeLockHolder(acquired.holder);
    return {
      ok: false,
      code: 'IB_WRITE_LOCKED',
      lockFile,
      ...(acquired.holder ? {
        lockHolder: {
          op: acquired.holder.op || '',
          pid: acquired.holder.pid || 0,
          at: acquired.holder.at || '',
          sameProcess: Number(acquired.holder.pid) === process.pid,
        },
      } : {}),
      error: `В физическую базу (${key}) уже выполняется другая операция записи/обновления${who ? ` (${who})` : ''}. Lock: ${lockFile}. Дождитесь завершения фоновой задачи — параллельная запись заблокирована. Зависшая блокировка снимается автоматически после завершения операции, перезапуска процесса или через ${Math.round(maxMs / 3600000)} ч.`,
    };
  }
  try {
    return await fn();
  } finally {
    releaseOwnedLock(lockFile, ownerToken);
    owners.delete(ownerToken);
  }
}
