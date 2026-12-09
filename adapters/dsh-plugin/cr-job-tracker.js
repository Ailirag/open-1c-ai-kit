// Clean-room MIT persistent job tracker for background 1C CR dump/load processes.
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const DEFAULT_STALL_THRESHOLD_SEC = 300;
const DEFAULT_WALK_BUDGET_MS = 1500;

export function getCrJobsRootDir() {
  const override = String(process.env.ONEC_CR_JOBS_DIR || '').trim();
  return override ? resolve(override) : join(tmpdir(), 'onec-cr-jobs');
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

export function readJobRecord(jobFile) {
  if (!jobFile || !existsSync(jobFile)) return null;
  try {
    const raw = readFileSync(jobFile, 'utf8').replace(/^\uFEFF/, '');
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

export function writeJobRecordAtomic(jobFile, patch = {}) {
  if (!jobFile) return null;
  mkdirSync(dirname(jobFile), { recursive: true });
  const prev = readJobRecord(jobFile) || {};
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
  if (record.status !== 'running') {
    return { jobFile: ptrData.jobFile, record, alive: false };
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
 * Evaluate live job health, progress delta, stall detection, and crashed-PID detection.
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
