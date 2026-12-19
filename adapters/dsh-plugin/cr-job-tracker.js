// Clean-room MIT persistent job tracker for background 1C CR dump/load processes.
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const DEFAULT_STALL_THRESHOLD_SEC = 300;
const DEFAULT_WALK_BUDGET_MS = 1500;
/** Maximum seconds a job may stay in `starting` without PID before being treated as failed to start. */
export const STARTING_GRACE_SEC = 120;

export function getCrJobsRootDir() {
  const override = String(process.env.ONEC_CR_JOBS_DIR || '').trim();
  return override ? resolve(override) : join(tmpdir(), 'onec-cr-jobs');
}

/**
 * Physical Base A lock key so two dumps targeting different XML directories never overlap on the same Base A.
 */
export function getBaseAJobKey({ ibFilePath = '', ibServer = '', ibRef = '' } = {}) {
  const file = String(ibFilePath || '').trim();
  if (file) return resolve(file);
  const srv = String(ibServer || '').trim();
  const ref = String(ibRef || '').trim();
  if (!srv || !ref) return '';
  const safe = `${srv}__${ref}`.toLowerCase().replace(/[^\w.-]+/g, '_');
  return join(getCrJobsRootDir(), '_bases', safe);
}

/** Dedicated sidecar written only by repo-ops.ps1 (eliminates Node/PS race on the main job file). */
export function getPsStateFilePath(jobFile) {
  return jobFile ? `${jobFile}.ps.json` : '';
}

/** File where background powershell wrapper stderr is captured. */
export function getWrapperStderrLogPath(jobFile) {
  return jobFile ? `${jobFile}.stderr.log` : '';
}

export function readWrapperStderrTail(logPath, maxChars = 2000) {
  if (!logPath) return '';
  try {
    if (!existsSync(logPath)) return '';
    const raw = readFileSync(logPath);
    let text = raw.toString('utf8');
    if (text.includes('\uFFFD')) {
      try { text = new TextDecoder('windows-1251').decode(raw); } catch { /* keep utf8 */ }
    }
    text = text.replace(/\r\n/g, '\n').trim();
    return text.length > maxChars ? text.slice(-maxChars) : text;
  } catch {
    return '';
  }
}

export function getCrJobsDir(workspaceDir) {
  const norm = resolve(String(workspaceDir || '')).toLowerCase();
  const hash = createHash('sha1').update(norm).digest('hex').slice(0, 16);
  return join(getCrJobsRootDir(), hash);
}

export function sanitizeJobId(jobId) {
  return String(jobId || '').trim().replace(/[^\w.-]/g, '_');
}

export function getJobFilePath(jobId, workspaceDir) {
  const cleanId = sanitizeJobId(jobId);
  if (!cleanId) return '';
  if (workspaceDir) {
    return join(getCrJobsDir(workspaceDir), `${cleanId}.json`);
  }
  const root = getCrJobsRootDir();
  if (!existsSync(root)) return '';
  try {
    for (const sub of readdirSync(root, { withFileTypes: true })) {
      if (!sub.isDirectory()) continue;
      const cand = join(root, sub.name, `${cleanId}.json`);
      if (existsSync(cand)) return cand;
    }
  } catch { /* ignore */ }
  return '';
}

export function getActivePointerPath(workspaceDir) {
  return join(getCrJobsDir(workspaceDir), 'active.json');
}

function readJsonObject(file) {
  if (!file || !existsSync(file)) return null;
  // Retry briefly on Windows atomic rename windows.
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      const raw = readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
      if (!existsSync(file)) return null;
    }
  }
  return null;
}

/**
 * Job record = main file (written by Node) + sidecar `*.ps.json` (written by PowerShell).
 * PowerShell fields overlay Node fields, except final status set explicitly by Node (`statusSetBy: 'node'`).
 */
export function readJobRecord(jobFile) {
  if (!jobFile) return null;
  const main = readJsonObject(jobFile);
  const ps = readJsonObject(getPsStateFilePath(jobFile));
  if (!main && !ps) return null;
  const merged = { ...(main || {}), ...(ps || {}) };
  if (main?.statusSetBy === 'node') {
    merged.status = main.status;
    merged.error = main.error || '';
    merged.statusSetBy = 'node';
  }
  return merged;
}

export function writeJobRecordAtomic(jobFile, patch = {}) {
  if (!jobFile) return null;
  mkdirSync(dirname(jobFile), { recursive: true });
  const prev = readJsonObject(jobFile) || {};
  const next = { ...prev, ...patch };
  const tmpFile = `${jobFile}.tmp.${process.pid}.${Date.now()}.${randomBytes(3).toString('hex')}`;
  writeFileSync(tmpFile, `${JSON.stringify(next, null, 2)}\n`, 'utf8');
  renameSync(tmpFile, jobFile);
  return next;
}

export function findJobById(jobId, workspaceDir = '') {
  const cleanId = sanitizeJobId(jobId);
  if (!cleanId) return null;
  const direct = workspaceDir ? getJobFilePath(cleanId, workspaceDir) : '';
  const foundPath = direct && existsSync(direct) ? direct : getJobFilePath(cleanId, '');
  if (!foundPath) return null;
  const record = readJobRecord(foundPath);
  if (!record) return null;
  return { jobFile: foundPath, record };
}

export function setActiveJobPointer(workspaceDir, meta = {}) {
  if (!workspaceDir) return;
  const ptr = getActivePointerPath(workspaceDir);
  writeJobRecordAtomic(ptr, {
    ...meta,
    workspaceDir: resolve(workspaceDir),
    updatedAt: new Date().toISOString(),
  });
}

export function clearActiveJobPointer(workspaceDir, expectedJobId = '') {
  if (!workspaceDir) return;
  const ptr = getActivePointerPath(workspaceDir);
  if (!existsSync(ptr)) return;
  if (expectedJobId) {
    const cur = readJobRecord(ptr);
    if (cur?.jobId && cur.jobId !== expectedJobId) return;
  }
  try { rmSync(ptr, { force: true }); } catch { /* ignore */ }
}

export function isProcessAlive(pid, expectedNamePattern = /1cv8|ibcmd|powershell/i, opts = {}) {
  const numPid = Number(pid);
  if (!Number.isInteger(numPid) || numPid <= 0) return false;
  if (typeof opts.processChecker === 'function') {
    return Boolean(opts.processChecker(numPid, expectedNamePattern));
  }
  try {
    process.kill(numPid, 0);
  } catch (err) {
    if (err?.code === 'ESRCH') return false;
  }
  if (process.platform === 'win32' && expectedNamePattern) {
    try {
      const out = execFileSync('tasklist.exe', ['/FI', `PID eq ${numPid}`, '/FO', 'CSV', '/NH'], {
        encoding: 'utf8',
        timeout: 3000,
        windowsHide: true,
      }).trim();
      if (!out || /^INFO:/i.test(out)) return false;
      const firstCell = out.split(/\r?\n/)[0]?.split(',')[0]?.replace(/^"|"$/g, '') || '';
      if (!firstCell) return false;
      return expectedNamePattern.test(firstCell);
    } catch {
      return true;
    }
  }
  return true;
}

export function killTrackedProcess(pid, expectedNamePattern = /1cv8|ibcmd/i, opts = {}) {
  const numPid = Number(pid);
  if (!Number.isInteger(numPid) || numPid <= 0) {
    return { ok: false, killed: false, reason: 'invalid_pid' };
  }
  if (typeof opts.processKiller === 'function') {
    return opts.processKiller(numPid, expectedNamePattern);
  }
  if (!isProcessAlive(numPid, expectedNamePattern, opts)) {
    return { ok: true, killed: false, reason: 'not_running_or_mismatch' };
  }
  try {
    if (process.platform === 'win32') {
      execFileSync('taskkill.exe', ['/PID', String(numPid), '/T', '/F'], {
        encoding: 'utf8',
        timeout: 5000,
        windowsHide: true,
      });
    } else {
      process.kill(numPid, 'SIGTERM');
    }
    return { ok: true, killed: true, pid: numPid };
  } catch (err) {
    return { ok: false, killed: false, pid: numPid, error: err?.message || String(err) };
  }
}

export function findActiveJobForWorkspace(workspaceDir, opts = {}) {
  if (!workspaceDir) return null;
  const ptr = getActivePointerPath(workspaceDir);
  const ptrData = readJobRecord(ptr);
  if (!ptrData?.jobFile) return null;
  const record = readJobRecord(ptrData.jobFile);
  if (!record) {
    clearActiveJobPointer(workspaceDir, ptrData.jobId);
    return null;
  }
  if (record.status !== 'running' && record.status !== 'starting') {
    return { jobFile: ptrData.jobFile, record, alive: false };
  }
  if (record.status === 'starting' && !record.platformPid && !record.wrapperPid) {
    const startedMs = record.startedAt ? Date.parse(record.startedAt) : 0;
    const young = Number.isFinite(startedMs) && startedMs > 0 && (Date.now() - startedMs) < STARTING_GRACE_SEC * 1000;
    return { jobFile: ptrData.jobFile, record, alive: young, platformAlive: false, wrapperAlive: false };
  }
  const platformAlive = isProcessAlive(record.platformPid, /1cv8/i, opts);
  const wrapperAlive = isProcessAlive(record.wrapperPid, /powershell|pwsh/i, opts);
  return {
    jobFile: ptrData.jobFile,
    record,
    alive: platformAlive || wrapperAlive,
    platformAlive,
    wrapperAlive,
  };
}

/**
 * Bounded filesystem snapshot of XML dump progress + 1cv8 /Out log growth.
 */
export function inspectDumpProgress(outputPath, logFile = '', opts = {}) {
  const maxMs = Math.max(100, Number(opts.maxMs) || DEFAULT_WALK_BUDGET_MS);
  const deadline = Date.now() + maxMs;
  let filesCount = 0;
  let dirsCount = 0;
  let newestMtimeMs = 0;
  let truncated = false;

  if (outputPath && existsSync(outputPath)) {
    const stack = [outputPath];
    while (stack.length > 0) {
      if (Date.now() > deadline) {
        truncated = true;
        break;
      }
      const cur = stack.pop();
      let entries;
      try {
        entries = readdirSync(cur, { withFileTypes: true });
      } catch {
        continue;
      }
      try {
        const dst = statSync(cur);
        if (dst.mtimeMs > newestMtimeMs) newestMtimeMs = dst.mtimeMs;
      } catch { /* ignore */ }
      for (const ent of entries) {
        if (ent.name === '.git' || ent.name === '.onec-cr-jobs') continue;
        const full = join(cur, ent.name);
        if (ent.isDirectory()) {
          dirsCount += 1;
          stack.push(full);
        } else {
          filesCount += 1;
          if (filesCount <= 200 || filesCount % 25 === 0) {
            try {
              const st = statSync(full);
              if (st.mtimeMs > newestMtimeMs) newestMtimeMs = st.mtimeMs;
            } catch { /* ignore */ }
          }
        }
      }
    }
  }

  let logSizeBytes = 0;
  let logMtimeMs = 0;
  if (logFile && existsSync(logFile)) {
    try {
      const lst = statSync(logFile);
      logSizeBytes = Number(lst.size) || 0;
      logMtimeMs = Number(lst.mtimeMs) || 0;
      if (logMtimeMs > newestMtimeMs) newestMtimeMs = logMtimeMs;
    } catch { /* ignore */ }
  }

  return {
    filesCount,
    dirsCount,
    newestMtimeMs,
    lastActivityAt: newestMtimeMs > 0 ? new Date(newestMtimeMs).toISOString() : '',
    logSizeBytes,
    logMtimeMs,
    truncated,
  };
}

/**
 * Evaluate live job health, progress delta, stall detection, starting grace, and crashed-PID detection.
 */
export function evaluateJobProgress(jobRecord, opts = {}) {
  const nowMs = Number(opts.nowMs) || Date.now();
  const stallThresholdSec = Math.max(30, Number(opts.stallThresholdSec) || DEFAULT_STALL_THRESHOLD_SEC);
  const startedMs = jobRecord?.startedAt ? Date.parse(jobRecord.startedAt) : nowMs;
  const elapsedSec = Math.max(0, Math.round((nowMs - (Number.isFinite(startedMs) ? startedMs : nowMs)) / 1000));

  const progress = opts.progressOverride || inspectDumpProgress(jobRecord?.outputPath || '', jobRecord?.logFile || '', opts);
  const prev = jobRecord?.lastProgress || {};
  const baselineFiles = Number.isFinite(Number(jobRecord?.initialFilesCount))
    ? Number(jobRecord.initialFilesCount)
    : Number(prev.filesCount || 0);
  const deltaFiles = Math.max(0, progress.filesCount - baselineFiles);

  const prevFiles = Number(prev.filesCount || 0);
  const prevLogBytes = Number(prev.logSizeBytes || 0);
  const prevMtimeMs = Number(prev.newestMtimeMs || 0);
  const prevActivityMs = jobRecord?.lastActivityAt ? Date.parse(jobRecord.lastActivityAt) : startedMs;

  const hasNewActivity = progress.filesCount > prevFiles
    || progress.logSizeBytes > prevLogBytes
    || progress.newestMtimeMs > prevMtimeMs;

  const effectiveLastActivityMs = hasNewActivity
    ? Math.max(nowMs, progress.newestMtimeMs || 0)
    : Math.max(Number.isFinite(prevActivityMs) ? prevActivityMs : startedMs, progress.newestMtimeMs || 0);
  const idleSec = Math.max(0, Math.round((nowMs - effectiveLastActivityMs) / 1000));

  const platformAlive = isProcessAlive(jobRecord?.platformPid, /1cv8/i, opts);
  const wrapperAlive = isProcessAlive(jobRecord?.wrapperPid, /powershell|pwsh/i, opts);
  const alive = platformAlive || wrapperAlive;

  let status = jobRecord?.status || 'running';
  let error = jobRecord?.error || '';
  if (status === 'running' && !alive) {
    status = 'failed';
    error = error || 'Процесс 1cv8.exe завершился аварийно без записи итогового статуса.';
  }
  if (status === 'starting') {
    if (alive) {
      status = 'running';
    } else if (jobRecord?.wrapperPid || jobRecord?.platformPid) {
      status = 'failed';
      error = error || 'Фоновая выгрузка не запустилась: процесс powershell завершился, не отметив запуск 1cv8.exe. XML не выгружен.';
      const stderrTail = readWrapperStderrTail(jobRecord?.stderrLog || '');
      if (stderrTail && !error.includes(stderrTail)) error = `${error}\nstderr обёртки:\n${stderrTail}`;
    } else if (elapsedSec >= STARTING_GRACE_SEC) {
      status = 'failed';
      error = error || `Фоновая выгрузка не запустилась: за ${elapsedSec} с процесс powershell/1cv8.exe так и не отметился в журнале задачи. XML не выгружен.`;
    }
  }

  const stalled = status === 'running' && alive && idleSec >= stallThresholdSec;

  return {
    status,
    alive,
    platformAlive,
    wrapperAlive,
    elapsedSec,
    idleSec,
    stalled,
    error,
    lastActivityAt: new Date(effectiveLastActivityMs).toISOString(),
    progress: {
      filesCount: progress.filesCount,
      dirsCount: progress.dirsCount,
      deltaFiles,
      logSizeBytes: progress.logSizeBytes,
      newestMtimeMs: progress.newestMtimeMs,
      lastActivityAt: progress.lastActivityAt || new Date(effectiveLastActivityMs).toISOString(),
      truncated: progress.truncated,
    },
  };
}

/**
 * Decide whether detached job polling should keep waiting or finish.
 * Tolerates transient missing responses (up to `maxMisses`) during atomic rename windows.
 */
export function resolveDetachedJobOutcome(resOrOpts, prevMissesArg = 0, maxMissesArg = 3) {
  let res = resOrOpts;
  let err = null;
  let prevMisses = prevMissesArg;
  let maxMisses = maxMissesArg;
  if (
    resOrOpts && typeof resOrOpts === 'object'
    && ('res' in resOrOpts || 'err' in resOrOpts || 'prevMisses' in resOrOpts)
  ) {
    res = resOrOpts.res ?? null;
    err = resOrOpts.err ?? null;
    prevMisses = resOrOpts.prevMisses ?? prevMissesArg;
    maxMisses = resOrOpts.maxMisses ?? maxMissesArg;
  }
  if (!err && res && res.inProgress === true) return { action: 'wait', misses: 0 };
  if (!err && res && res.inProgress === false) {
    return { action: 'finish', ok: Boolean(res.ok), error: String(res.error || ''), misses: 0 };
  }
  const misses = Math.max(0, Number(prevMisses) || 0) + 1;
  const errMsg = err
    ? String(err?.message || err)
    : String(res?.error || `Статус фоновой задачи 1С не получен (${misses} попыток подряд).`);
  return misses >= maxMisses
    ? { action: 'finish', ok: false, error: errMsg, misses }
    : { action: 'wait', misses };
}
