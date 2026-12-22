// Clean-room MIT batch reader for files from `git HEAD` via a single async `git cat-file --batch` process.
// Avoids spawning synchronous per-file `git show` calls that stall large sparse worktrees on Windows.
import { spawn } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';

const CR = 0x0d;
const LF = 0x0a;
export const GIT_READ_STALL_MS = 60_000;
export const GIT_CLOSE_TIMEOUT_MS = 5_000;

function normGitPath(relPath) {
  return (typeof relPath === 'string' ? relPath : '').replace(/\\/g, '/').replace(/^\/+/, '');
}

/**
 * Opens a streaming `git cat-file --batch` reader against `HEAD` of `repoDir`.
 * - `read(relPath)` resolves to `Buffer` for blobs, `null` for missing/non-blob entries,
 *   and rejects if git fails, exits prematurely, or stalls past `stallTimeoutMs`.
 * - Always call `close()` in a `finally` block.
 *
 * @param {string} repoDir
 * @param {{ stallTimeoutMs?: number, closeTimeoutMs?: number, spawnFn?: typeof spawn }} [options]
 * @returns {{ read(relPath: string): Promise<Buffer|null>, close(opts?: { closeTimeoutMs?: number }): Promise<{ closed: boolean, timedOut: boolean }> }}
 */
export function openGitHeadReader(repoDir, { stallTimeoutMs = GIT_READ_STALL_MS, closeTimeoutMs = GIT_CLOSE_TIMEOUT_MS, spawnFn = spawn } = {}) {
  const pending = [];
  let child = null;
  let failure = null;
  let stallTimer = null;
  let stderrTail = '';

  // Batch stream format: `<oid> <type> <size>\n` followed by `<size>` bytes and a trailing `\n` (or `\r\n`).
  let headerParts = [];
  let body = null;
  let bodyFilled = 0;
  let bodyIsBlob = false;
  // 0 = none, 1 = expect LF or CR+LF, 2 = consumed CR, expect LF
  let skipTerminator = 0;

  const armStallTimer = () => {
    clearTimeout(stallTimer);
    stallTimer = null;
    if (pending.length === 0 || failure) return;
    stallTimer = setTimeout(() => {
      fail(new Error(`git cat-file не отвечает ${Math.round(stallTimeoutMs / 1000)} с (${repoDir})`));
    }, stallTimeoutMs);
  };

  const fail = (err) => {
    if (failure) return;
    failure = err;
    clearTimeout(stallTimer);
    stallTimer = null;
    for (const p of pending.splice(0)) p.reject(err);
    try { child?.kill(); } catch { /* ignore */ }
  };

  const onHeader = (line) => {
    const cleanLine = line.endsWith('\r') ? line.slice(0, -1) : line;
    const m = cleanLine.match(/^[0-9a-f]{40,64} (\w+) (\d+)$/);
    if (!m) {
      // `HEAD:<path> missing` or similar header-only responses
      pending.shift()?.resolve(null);
      return;
    }
    const size = Number(m[2]);
    if (!Number.isSafeInteger(size) || size < 0) {
      fail(new Error(`Некорректный размер объекта в выводе git cat-file: ${cleanLine.slice(0, 120)}`));
      return;
    }
    bodyIsBlob = m[1] === 'blob';
    body = Buffer.allocUnsafe(size);
    bodyFilled = 0;
  };

  const onData = (chunk) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    let pos = 0;
    while (!failure && (pos < buf.length || (body && bodyFilled === body.length))) {
      if (body) {
        const n = Math.min(body.length - bodyFilled, buf.length - pos);
        if (n > 0) {
          buf.copy(body, bodyFilled, pos, pos + n);
          bodyFilled += n;
          pos += n;
        }
        if (bodyFilled < body.length) break;
        const done = body;
        body = null;
        skipTerminator = 1;
        pending.shift()?.resolve(bodyIsBlob ? done : null);
        continue;
      }
      if (skipTerminator === 1) {
        const b = buf[pos];
        if (b === CR) {
          pos += 1;
          skipTerminator = 2;
          continue;
        }
        if (b === LF) {
          pos += 1;
          skipTerminator = 0;
          continue;
        }
        fail(new Error(`Некорректный разделитель после тела объекта git cat-file (байт 0x${b.toString(16)})`));
        return;
      }
      if (skipTerminator === 2) {
        const b = buf[pos];
        if (b === LF) {
          pos += 1;
          skipTerminator = 0;
          continue;
        }
        fail(new Error(`Ожидался LF после CR в выводе git cat-file (байт 0x${b.toString(16)})`));
        return;
      }
      const nl = buf.indexOf(LF, pos);
      if (nl < 0) {
        headerParts.push(buf.subarray(pos));
        break;
      }
      headerParts.push(buf.subarray(pos, nl));
      const line = Buffer.concat(headerParts).toString('utf8');
      headerParts = [];
      pos = nl + 1;
      onHeader(line);
    }
    armStallTimer();
  };

  let childExited = false;
  let exitWaiters = [];
  const notifyExited = () => {
    childExited = true;
    for (const resolveExit of exitWaiters.splice(0)) resolveExit();
  };

  const start = () => {
    child = spawnFn('git', ['-C', repoDir, 'cat-file', '--batch'], {
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
    });
    child.stdout.on('data', onData);
    child.stderr.on('data', (d) => { stderrTail = `${stderrTail}${d}`.slice(-400); });
    child.stdin.on('error', () => { /* failure delivered via close/error */ });
    child.on('error', (err) => {
      // Only treat `error` as confirmed process exit when spawn itself failed or exit status is already known;
      // an error from a failed kill() on a running child does NOT confirm exit.
      const isSpawnErr = /^spawn\b/i.test(String(err?.syscall || '')) || err?.code === 'ENOENT';
      if (isSpawnErr || typeof child.exitCode === 'number' || typeof child.signalCode === 'string') {
        notifyExited();
      }
      fail(err);
    });
    child.on('close', (code) => {
      notifyExited();
      fail(new Error(`git cat-file завершился раньше времени (код ${code}): ${stderrTail.trim()}`));
    });
  };

  return {
    read(relPath) {
      const norm = normGitPath(relPath);
      if (!norm || /[\r\n\0]/.test(norm)) return Promise.resolve(null);
      if (failure) return Promise.reject(failure);
      if (!child) start();
      return new Promise((resolvePromise, reject) => {
        pending.push({ resolve: resolvePromise, reject });
        try {
          child.stdin.write(`HEAD:${norm}\n`);
        } catch (err) {
          fail(err);
          return;
        }
        if (!stallTimer) armStallTimer();
      });
    },
    close({ closeTimeoutMs: waitOverride } = {}) {
      if (!child) return Promise.resolve({ closed: true, timedOut: false });
      if (!failure) {
        failure = new Error('git cat-file закрыт');
        clearTimeout(stallTimer);
        stallTimer = null;
        for (const p of pending.splice(0)) p.reject(failure);
        try { child.stdin.end(); child.kill(); } catch { /* ignore */ }
      }
      if (childExited) return Promise.resolve({ closed: true, timedOut: false });
      const waitMs = Number.isFinite(Number(waitOverride)) && Number(waitOverride) > 0
        ? Number(waitOverride)
        : closeTimeoutMs;
      return new Promise((resolveExit) => {
        const onExited = () => {
          clearTimeout(t);
          resolveExit({ closed: true, timedOut: false });
        };
        const t = setTimeout(() => {
          exitWaiters = exitWaiters.filter((fn) => fn !== onExited);
          try { child.kill('SIGKILL'); } catch { /* ignore */ }
          resolveExit({ closed: false, timedOut: true });
        }, waitMs);
        if (t.unref) t.unref();
        exitWaiters.push(onExited);
      });
    },
  };
}

/**
 * Extracts multiple files from `HEAD` to disk using one pipelined `git cat-file --batch` worker pool.
 * Stops scheduling work on first failure and awaits settlement of all active workers before rejecting.
 * Missing paths in `HEAD` are skipped.
 *
 * @param {string} repoDir
 * @param {{ gitPath: string, dst: string }[]} items
 * @param {{ windowSize?: number, stallTimeoutMs?: number, closeTimeoutMs?: number, spawnFn?: typeof spawn }} [options]
 * @returns {Promise<number>} count of written files
 */
export async function extractGitHeadFiles(repoDir, items, { windowSize = 32, ...readerOptions } = {}) {
  const list = Array.isArray(items) ? items : [];
  if (list.length === 0) return 0;
  const reader = openGitHeadReader(repoDir, readerOptions);
  const concurrency = Math.max(1, Math.min(Number(windowSize) || 32, list.length));
  let next = 0;
  let count = 0;
  let firstErr = null;
  const worker = async () => {
    while (!firstErr && next < list.length) {
      const item = list[next];
      next += 1;
      if (!item?.gitPath || !item?.dst) continue;
      try {
        const buf = await reader.read(item.gitPath);
        if (firstErr || buf === null) continue;
        await mkdir(dirname(item.dst), { recursive: true });
        if (firstErr) continue;
        await writeFile(item.dst, buf);
        count += 1;
      } catch (err) {
        if (!firstErr) firstErr = err;
        break;
      }
    }
  };
  let closeErr = null;
  try {
    await Promise.allSettled(Array.from({ length: concurrency }, worker));
  } finally {
    const closeRes = await reader.close();
    if (!closeRes.closed) {
      closeErr = new Error(`git cat-file не завершился после закрытия (${repoDir})`);
    }
  }
  if (firstErr) throw firstErr;
  if (closeErr) throw closeErr;
  return count;
}
