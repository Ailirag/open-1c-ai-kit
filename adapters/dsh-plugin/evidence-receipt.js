import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, extname, isAbsolute, join, resolve } from 'node:path';

/**
 * Clean-room MIT Evidence Ledger & Acceptance Receipt (/receipt html) with native JUnit XML support.
 * Ties verification PASS claims strictly to explicitly covered files and pre-check SHA-256 digests,
 * rejects degraded/skipped/background/zero-file/partial-scope false PASS claims,
 * detects STALE files modified after verification, and renders a self-contained HTML report.
 */

const BSL_EXTS = new Set(['.bsl', '.os']);

/** Explicit allowlist of tools allowed to record verification evidence (no greedy regex). */
export const VERIFICATION_TOOLS = new Set([
  'onec_check_bsl',
  'onec_check_xml_integrity',
  'onec_build_artifact',
  'onec_run_tests',
  'onec_run_vanessa',
]);

const BUILD_CHECK_ACTIONS = new Set([
  'check_config',
  'check-config',
  'check_integrity',
]);

function safeStr(v) {
  return typeof v === 'string' ? v : '';
}

function safeNum(v, fallback = 0) {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && v.trim() !== '') {
    const n = Number(v);
    if (Number.isFinite(n)) return n;
  }
  return fallback;
}

export function resolveEvidencePath(rawPath, sessionCwd = '') {
  const clean = safeStr(rawPath).trim();
  if (!clean) return '';
  if (isAbsolute(clean)) return resolve(clean);
  const base = safeStr(sessionCwd).trim();
  if (!base) return '';
  return resolve(base, clean);
}

function normalizePathKey(absPath) {
  const clean = resolve(String(absPath || ''));
  return process.platform === 'win32' ? clean.toLowerCase() : clean;
}

export function sha256File(filePath) {
  if (!filePath || !existsSync(filePath)) return '';
  try {
    return createHash('sha256').update(readFileSync(filePath)).digest('hex');
  } catch {
    return '';
  }
}

function escapeHtml(text) {
  return String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function decodeXml(str) {
  return String(str ?? '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function parseXmlAttrs(attrStr) {
  const attrs = {};
  const rx = /([A-Za-z0-9_:-]+)\s*=\s*"([^"]*)"/g;
  let m;
  while ((m = rx.exec(String(attrStr || ''))) !== null) {
    attrs[m[1]] = decodeXml(m[2]);
  }
  return attrs;
}

/** Clean-room pure Node.js JUnit XML parser (supports single <testsuite> and <testsuites>). */
export function parseJunitXml(xmlText) {
  const xml = String(xmlText || '');
  const cases = [];
  let suiteName = '';

  const suiteM = xml.match(/<testsuite\b([^>]*)>/i);
  if (suiteM) {
    suiteName = parseXmlAttrs(suiteM[1]).name || '';
  }

  const tcRx = /<testcase\b([^>]*?)(?:\/>|>([\s\S]*?)<\/testcase>)/gi;
  let m;
  while ((m = tcRx.exec(xml)) !== null) {
    const attrs = parseXmlAttrs(m[1]);
    const body = m[2] || '';
    const failM = body.match(/<(failure|error)\b([^>]*?)(?:\/>|>([\s\S]*?)<\/\1>)/i);
    const skipM = body.match(/<skipped\b([^>]*?)(?:\/>|>([\s\S]*?)<\/skipped>)/i);
    let status = 'passed';
    let message = '';
    if (failM) {
      status = 'failed';
      const fAttrs = parseXmlAttrs(failM[2]);
      message = [fAttrs.message || fAttrs.type || '', decodeXml(failM[3] || '').trim()].filter(Boolean).join('\n').slice(0, 800);
    } else if (skipM) {
      status = 'skipped';
      const sAttrs = parseXmlAttrs(skipM[1]);
      message = [sAttrs.message || '', decodeXml(skipM[2] || '').trim()].filter(Boolean).join('\n').slice(0, 500);
    }
    cases.push({
      classname: attrs.classname || suiteName || '1C',
      name: attrs.name || '(без имени)',
      timeSec: attrs.time ? Number(attrs.time) || 0 : 0,
      status,
      message,
    });
  }

  const passed = cases.filter((c) => c.status === 'passed').length;
  const failed = cases.filter((c) => c.status === 'failed').length;
  const skipped = cases.filter((c) => c.status === 'skipped').length;
  return {
    suiteName: suiteName || 'JUnit Suite',
    total: cases.length,
    passed,
    failed,
    skipped,
    ok: cases.length > 0 && failed === 0 && passed > 0,
    cases,
  };
}

/**
 * Pure extractor: maps a tool execution result to a structured EvidenceLedger.recordCheck payload,
 * or returns `null` if the tool/action is not eligible to record verification evidence.
 */
export function evaluateToolEvidence(toolName, args, result, { sessionCwd = '', resolvePath = null } = {}) {
  const name = safeStr(toolName).trim();
  if (!VERIFICATION_TOOLS.has(name)) return null;

  const safeArgs = args && typeof args === 'object' ? args : {};
  const val = result && typeof result === 'object'
    ? (result.value && typeof result.value === 'object' ? result.value : result)
    : {};
  const isErr = Boolean(result?.isError || val.ok !== true || result?.ok === false);
  const ok = !isErr && val.ok === true;

  const isBackground = Boolean(
    val.background === true
    || val.inProgress === true
    || val.status === 'in_progress'
    || val.status === 'running'
    || (val.dshJobId && !val.finishedAt && val.status !== 'completed'),
  );
  const isSkipped = Boolean(val.skipped === true);
  const isDegraded = Boolean(
    val.degraded === true
    || val.bslCheckDegraded === true
    || val.blocked === true
    || (val.verified === false && !isSkipped),
  );

  const resolveCandidate = (p) => {
    const raw = safeStr(p).trim();
    if (!raw) return '';
    if (typeof resolvePath === 'function') {
      try {
        const r = resolvePath(raw);
        if (typeof r === 'string' && r.trim()) return resolve(r);
      } catch {
        // fallback below
      }
    }
    return resolveEvidencePath(raw, sessionCwd);
  };

  if (name === 'onec_build_artifact') {
    const action = (safeStr(safeArgs.action) || safeStr(val.action)).trim().toLowerCase();
    if (!BUILD_CHECK_ACTIONS.has(action)) return null;
    const explicitFiles = Array.isArray(val.checkedFiles)
      ? val.checkedFiles.map(resolveCandidate).filter(Boolean)
      : [];
    const problemErrors = Array.isArray(val.problems)
      ? val.problems.filter((p) => String(p?.severity || '').toLowerCase() === 'error').length
      : 0;
    return {
      tool: name,
      ok: ok && problemErrors === 0,
      skipped: isSkipped,
      degraded: isDegraded,
      background: isBackground,
      scope: 'files',
      coveredFiles: explicitFiles,
      checkedFileHashes: val.checkedFileHashes && typeof val.checkedFileHashes === 'object' ? val.checkedFileHashes : null,
      summary: `${action} (${safeStr(val.engine) || 'platform'}): ${ok && problemErrors === 0 ? 'OK' : `FAILED (${problemErrors} err)`}`.slice(0, 160),
    };
  }

  if (name === 'onec_check_xml_integrity') {
    const explicitFiles = Array.isArray(val.checkedFiles)
      ? val.checkedFiles.map(resolveCandidate).filter(Boolean)
      : [];
    const errors = safeNum(val.errorCount, Array.isArray(val.errors) ? val.errors.length : 0);
    return {
      tool: name,
      ok: ok && errors === 0,
      skipped: isSkipped,
      degraded: isDegraded,
      background: isBackground,
      scope: 'files',
      coveredFiles: explicitFiles,
      checkedFileHashes: val.checkedFileHashes && typeof val.checkedFileHashes === 'object' ? val.checkedFileHashes : null,
      summary: `XML integrity: errors=${errors}, warnings=${safeNum(val.warningCount, 0)}`,
    };
  }

  if (name === 'onec_run_tests' || name === 'onec_run_vanessa') {
    const rawTotal = val.total ?? val.testsTotal ?? val.scenariosTotal ?? val.report?.total;
    const testsTotal = safeNum(rawTotal, 0);
    const rawSkipped = val.skipped ?? val.testsSkipped ?? val.report?.skipped;
    const testsSkippedCount = safeNum(rawSkipped, 0);
    const rawPassed = val.passed ?? val.testsPassedCount ?? val.report?.passed;
    const testsPassedCount = (rawPassed !== undefined && rawPassed !== null)
      ? safeNum(rawPassed, 0)
      : (val.testsPassed === true ? Math.max(0, testsTotal - testsSkippedCount) : 0);
    const allSkipped = testsTotal > 0 && testsPassedCount === 0 && testsSkippedCount >= testsTotal;
    const vanessaStatusValid = name !== 'onec_run_vanessa'
      || (typeof val.vanessaStatus === 'number' && Number.isInteger(val.vanessaStatus) && val.vanessaStatus === 0);
    const testsPassed = ok && val.testsPassed === true && vanessaStatusValid && testsPassedCount > 0 && !allSkipped;
    const explicitFiles = Array.isArray(val.checkedFiles)
      ? val.checkedFiles.map(resolveCandidate).filter(Boolean)
      : (Array.isArray(val.coveredFiles) ? val.coveredFiles.map(resolveCandidate).filter(Boolean) : []);
    return {
      tool: name,
      ok: ok && testsPassed && testsTotal > 0,
      skipped: isSkipped || allSkipped,
      degraded: isDegraded,
      background: isBackground,
      scope: 'files',
      coveredFiles: explicitFiles,
      checkedFileHashes: val.checkedFileHashes && typeof val.checkedFileHashes === 'object' ? val.checkedFileHashes : null,
      testsPassed,
      testsTotal,
      testsPassedCount,
      summary: (safeStr(val.summary) || safeStr(safeArgs.filter) || safeStr(safeArgs.scenario)).slice(0, 160),
    };
  }

  // onec_check_bsl
  const filesChecked = typeof val.filesChecked === 'number' && Number.isFinite(val.filesChecked) ? val.filesChecked : null;
  const hasExplicitCheckedFilesArray = Array.isArray(val.checkedFiles);
  const hasExplicitCheckSignal = Boolean(
    (typeof filesChecked === 'number' && filesChecked > 0)
    || (hasExplicitCheckedFilesArray && val.checkedFiles.length > 0),
  );
  // Partial / diff-scoped checks MUST NOT certify the entire file as VERIFIED.
  const resultScope = safeStr(val.scope).trim().toLowerCase();
  const requestedScope = safeStr(safeArgs.scope).trim().toLowerCase();
  const isPartialScope = Boolean(
    val.partialScope === true
    || safeStr(val.checkLevel).toLowerCase() === 'scoped'
    || (resultScope && resultScope !== 'full')
    || (requestedScope && requestedScope !== 'full' && !safeStr(val.scopeFallback))
    || safeStr(safeArgs.lines).trim().length > 0
    || (typeof val.outOfScopeCount === 'number' && val.outOfScopeCount > 0),
  );
  const hasUnscopedErrors = typeof val.fullErrorsCount === 'number' && val.fullErrorsCount > 0;

  let coveredFiles = [];
  if (!isPartialScope && !hasUnscopedErrors && hasExplicitCheckSignal) {
    if (hasExplicitCheckedFilesArray) {
      coveredFiles = val.checkedFiles
        .map(resolveCandidate)
        .filter((p) => p && BSL_EXTS.has(extname(p).toLowerCase()));
    } else if (safeStr(safeArgs.path) || safeStr(val.resolvedPath) || safeStr(val.targetPath) || safeStr(val.path)) {
      const preferred = safeStr(val.resolvedPath) || safeStr(val.targetPath) || safeStr(val.path);
      const resolved = preferred ? resolveCandidate(preferred) : resolveCandidate(safeArgs.path);
      if (resolved && BSL_EXTS.has(extname(resolved).toLowerCase())) {
        coveredFiles = [resolved];
      }
    }
  }

  return {
    tool: name,
    ok: ok && hasExplicitCheckSignal && !hasUnscopedErrors,
    skipped: isSkipped,
    degraded: isDegraded,
    background: isBackground,
    partialScope: isPartialScope,
    scope: isPartialScope ? 'partial' : 'files',
    coveredFiles,
    checkedFileHashes: val.checkedFileHashes && typeof val.checkedFileHashes === 'object' ? val.checkedFileHashes : null,
    filesChecked,
    summary: `BSL (${safeStr(val.checkLevel) || 'full'}): errors=${safeNum(val.errorsCount, 0)}, warnings=${safeNum(val.warningsCount, 0)}, files=${filesChecked ?? coveredFiles.length}`.slice(0, 160),
  };
}

export class EvidenceLedger {
  #sessions = new Map();

  #ensure(sessionId) {
    const key = String(sessionId || 'default').trim() || 'default';
    if (!this.#sessions.has(key)) {
      if (this.#sessions.size >= 64) {
        const oldest = this.#sessions.keys().next().value;
        if (oldest !== undefined) this.#sessions.delete(oldest);
      }
      this.#sessions.set(key, {
        sessionId: key,
        startedAt: new Date().toISOString(),
        files: new Map(), // normalizedKey -> { path, lastModifiedAt, lastRecordedSha256, bytes, note, verifiedSha256, verifiedBy, verifiedAt }
        checks: [], // { at, tool, ok, effectivePass, status, skipped, degraded, background, toctouMismatch, missingPreHash, scope, coveredCount, summary, details, fileHashes }
        junitSuites: [],
      });
    }
    return this.#sessions.get(key);
  }

  recordModifiedFile(sessionId, filePath, { note = '', cwd = '' } = {}) {
    const absPath = resolveEvidencePath(filePath, cwd) || (filePath && isAbsolute(String(filePath)) ? resolve(String(filePath)) : resolve(String(filePath || '')));
    if (!absPath || !existsSync(absPath)) return null;
    const key = normalizePathKey(absPath);
    const st = this.#ensure(sessionId);
    let sha = '';
    let bytes = 0;
    try {
      const buf = readFileSync(absPath);
      bytes = buf.length;
      sha = createHash('sha256').update(buf).digest('hex');
    } catch {
      sha = '';
    }
    const prev = st.files.get(key) || { path: absPath, verifiedSha256: '', verifiedBy: '', verifiedAt: '' };
    const nextEntry = {
      ...prev,
      path: absPath,
      bytes,
      note: note || prev.note || '',
      lastModifiedAt: new Date().toISOString(),
      lastRecordedSha256: sha,
    };
    st.files.set(key, nextEntry);
    return nextEntry;
  }

  /** Backwards-compatible alias for OSS callers. */
  recordFile(sessionId, filePath, opts = {}) {
    return this.recordModifiedFile(sessionId, filePath, opts);
  }

  getModifiedFiles(sessionId) {
    const key = typeof sessionId === 'string' ? sessionId.trim() : '';
    if (!key) return [];
    const st = this.#sessions.get(key);
    if (!st) return [];
    return Array.from(st.files.values()).map((f) => f.path).filter(Boolean);
  }

  recordCheck(sessionId, payload = {}) {
    const p = payload && typeof payload === 'object' ? payload : {};
    const {
      tool,
      ok,
      status,
      skipped = false,
      degraded = false,
      background = false,
      partialScope = false,
      scope = 'files',
      coveredFiles = [],
      checkedFileHashes = null,
      filesChecked = null,
      testsPassed = undefined,
      testsTotal = undefined,
      testsPassedCount = undefined,
      summary = '',
      details = '',
      cwd = '',
    } = p;
    const st = this.#ensure(sessionId);
    const isOk = ok !== undefined
      ? ok === true
      : String(status || '').toLowerCase() === 'passed';
    const isSkipped = Boolean(skipped);
    const isDegraded = Boolean(degraded);
    const isBackground = Boolean(background);
    const isPartial = Boolean(partialScope) || String(scope || 'files') !== 'files';
    const zeroFiles = typeof filesChecked === 'number' && filesChecked === 0;
    const testsNotPassed = (testsPassed !== undefined && testsPassed !== true)
      || (typeof testsTotal === 'number' && testsTotal === 0)
      || (typeof testsPassedCount === 'number' && testsPassedCount <= 0);
    const effectivePass = isOk && !isSkipped && !isDegraded && !isBackground && !isPartial && !zeroFiles && !testsNotPassed;

    const coveredKeys = new Set();
    if (Array.isArray(coveredFiles)) {
      for (const fp of coveredFiles) {
        const resolved = resolveEvidencePath(fp, cwd) || (fp && isAbsolute(String(fp)) ? resolve(String(fp)) : '');
        if (resolved) coveredKeys.add(normalizePathKey(resolved));
      }
    }

    const preHashesByKey = new Map();
    if (checkedFileHashes && typeof checkedFileHashes === 'object') {
      for (const [fp, sha] of Object.entries(checkedFileHashes)) {
        const resolved = resolveEvidencePath(fp, cwd) || (fp && isAbsolute(String(fp)) ? resolve(String(fp)) : '');
        if (resolved && typeof sha === 'string' && sha) {
          preHashesByKey.set(normalizePathKey(resolved), sha);
        }
      }
    }

    const fileHashes = {};
    let toctouMismatch = false;
    let missingPreHash = false;
    const nowIso = new Date().toISOString();

    const hasPreHashMap = checkedFileHashes !== null && checkedFileHashes !== undefined && typeof checkedFileHashes === 'object';
    for (const [key, entry] of st.files.entries()) {
      const curSha = sha256File(entry.path);
      fileHashes[entry.path] = curSha;
      if (!effectivePass || !curSha) continue;
      // Only explicitly covered files are verified (no workspace-wide auto-certification).
      if (!coveredKeys.has(key)) continue;

      if (hasPreHashMap) {
        // Strict TOCTOU check when caller provides pre-check SHA-256 digests.
        if (!preHashesByKey.has(key)) {
          missingPreHash = true;
          continue;
        }
        const preSha = preHashesByKey.get(key);
        if (preSha !== curSha) {
          toctouMismatch = true;
          entry.verifiedSha256 = preSha;
          entry.verifiedBy = String(tool || 'check');
          entry.verifiedAt = nowIso;
          continue;
        }
      }
      entry.verifiedSha256 = curSha;
      entry.verifiedBy = String(tool || 'check');
      entry.verifiedAt = nowIso;
    }

    const finalEffectivePass = effectivePass && !toctouMismatch && !missingPreHash
      && (coveredKeys.size > 0 || (testsPassed === true && safeNum(testsPassedCount, 0) > 0));
    const normalizedStatus = status
      ? String(status)
      : (isBackground ? 'running' : isSkipped ? 'skipped' : isDegraded ? 'degraded' : toctouMismatch ? 'stale' : finalEffectivePass ? 'passed' : 'failed');

    st.checks.push({
      at: nowIso,
      tool: String(tool || 'check'),
      ok: isOk,
      effectivePass: finalEffectivePass,
      status: normalizedStatus,
      skipped: isSkipped,
      degraded: isDegraded,
      background: isBackground,
      partialScope: isPartial,
      toctouMismatch,
      missingPreHash,
      scope: String(scope || 'files'),
      coveredCount: coveredKeys.size,
      summary: String(summary || '').slice(0, 400),
      details: String(details || '').slice(0, 1200),
      fileHashes,
    });
    if (st.checks.length > 100) st.checks = st.checks.slice(-100);
  }

  recordJunitXml(sessionId, xmlText, { label = '' } = {}) {
    const st = this.#ensure(sessionId);
    const parsed = parseJunitXml(xmlText);
    const item = {
      label: String(label || parsed.suiteName || 'JUnit'),
      ...parsed,
      suiteName: String(label || parsed.suiteName || 'JUnit Suite'),
      at: new Date().toISOString(),
    };
    st.junitSuites.push(item);
    return parsed;
  }

  getLatestActiveSessionId() {
    let latestId = '';
    for (const [sid, st] of this.#sessions.entries()) {
      if (st.files.size > 0 || st.checks.length > 0 || st.junitSuites.length > 0) {
        latestId = sid;
      }
    }
    return latestId;
  }

  buildSnapshot(sessionId = 'default', opts = {}) {
    const o = opts && typeof opts === 'object' ? opts : {};
    const { junitPaths = [], title = '', taskKey = '' } = o;
    const rawSid = String(sessionId || '').trim();
    const isDefaultRequest = !rawSid || rawSid === 'default';
    const fallbackLatest = o.fallbackLatest !== undefined ? Boolean(o.fallbackLatest) : isDefaultRequest;
    let resolvedSid = rawSid || 'default';
    if (fallbackLatest && isDefaultRequest) {
      const def = this.#sessions.get('default');
      if (!def || (def.files.size === 0 && def.checks.length === 0 && def.junitSuites.length === 0)) {
        const latest = this.getLatestActiveSessionId();
        if (latest) resolvedSid = latest;
      }
    }
    const st = this.#ensure(resolvedSid);
    const files = [];
    let staleFilesCount = 0;
    let unverifiedFilesCount = 0;

    for (const entry of st.files.values()) {
      const p = entry.path;
      const diskSha = sha256File(p);
      const exists = Boolean(diskSha);
      const isVerified = Boolean(entry.verifiedSha256 && diskSha && entry.verifiedSha256 === diskSha);
      const isStale = Boolean(entry.verifiedSha256 && diskSha && entry.verifiedSha256 !== diskSha);
      const isUnverified = !isVerified && !isStale;
      if (isStale) staleFilesCount += 1;
      if (isUnverified) unverifiedFilesCount += 1;
      files.push({
        path: p,
        name: basename(p),
        exists,
        bytes: entry.bytes ?? 0,
        sha256: diskSha,
        currentSha: diskSha,
        shortSha: diskSha ? diskSha.slice(0, 12) : '—',
        verified: isVerified,
        stale: isStale,
        unverified: isUnverified,
        verifiedSha256: entry.verifiedSha256 || '',
        verifiedBy: entry.verifiedBy || '',
        verifiedAt: entry.verifiedAt || '',
        lastModifiedAt: entry.lastModifiedAt || '',
      });
    }

    const junitReports = [...st.junitSuites];
    for (const jp of (Array.isArray(junitPaths) ? junitPaths : [junitPaths]).filter(Boolean)) {
      const absJp = resolve(String(jp));
      if (!existsSync(absJp)) continue;
      try {
        const parsed = parseJunitXml(readFileSync(absJp, 'utf8'));
        junitReports.push({ path: absJp, label: parsed.suiteName, ...parsed });
      } catch {
        // skip unreadable JUnit XML
      }
    }

    const checksPassed = st.checks.filter((c) => c.effectivePass).length;
    const checksFailed = st.checks.filter((c) => !c.ok && !c.skipped && !c.background && !c.degraded).length;
    const checksSkipped = st.checks.filter((c) => c.skipped).length;
    const checksDegraded = st.checks.filter((c) => c.degraded).length;
    const verifiedFilesCount = files.filter((f) => f.verified).length;
    const junitFailed = junitReports.reduce((sum, r) => sum + r.failed, 0);
    const junitPassed = junitReports.reduce((sum, r) => sum + r.passed, 0);
    const junitTotal = junitReports.reduce((sum, r) => sum + r.total, 0);

    let overallStatus = 'VERIFIED';
    if (checksFailed > 0 || junitFailed > 0) {
      overallStatus = 'FAILED';
    } else if (staleFilesCount > 0) {
      overallStatus = 'STALE';
    } else if (files.length > 0 && unverifiedFilesCount > 0) {
      overallStatus = 'UNVERIFIED';
    } else if (checksPassed === 0 && junitPassed === 0) {
      overallStatus = 'UNVERIFIED';
    }

    return {
      generatedAt: new Date().toISOString(),
      startedAt: st.startedAt,
      sessionId: resolvedSid,
      title: String(title || 'Акт приёмки разработки 1С (open-1c-ai-kit)'),
      taskKey: String(taskKey || ''),
      overallStatus,
      summary: {
        filesCount: files.length,
        verifiedFilesCount,
        staleFilesCount,
        unverifiedFilesCount,
        checksCount: st.checks.length,
        checksPassed,
        checksFailed,
        checksSkipped,
        checksDegraded,
        junitSuitesCount: junitReports.length,
        junitTotal,
        junitPassed,
        junitFailed,
      },
      files,
      checks: [...st.checks],
      junitReports,
      junitSuites: junitReports,
    };
  }

  /** Backwards-compatible alias for OSS callers. */
  snapshot(sessionId = 'default', opts = {}) {
    return this.buildSnapshot(sessionId, opts);
  }
}

export function renderEvidenceReceiptHtml(snapshot) {
  const s = snapshot || {
    sessionId: 'default',
    generatedAt: new Date().toISOString(),
    title: 'Акт приёмки разработки 1С (open-1c-ai-kit)',
    taskKey: '',
    overallStatus: 'UNVERIFIED',
    files: [],
    checks: [],
    junitReports: [],
  };
  const statusColor = {
    VERIFIED: '#059669',
    STALE: '#d97706',
    FAILED: '#dc2626',
    UNVERIFIED: '#64748b',
  }[s.overallStatus] || '#64748b';

  const filesList = Array.isArray(s.files) ? s.files : [];
  const checksList = Array.isArray(s.checks) ? s.checks : [];
  const junitList = Array.isArray(s.junitReports) ? s.junitReports : (Array.isArray(s.junitSuites) ? s.junitSuites : []);

  const fileRows = filesList.length > 0
    ? filesList.map((f) => `
      <tr>
        <td><code>${escapeHtml(f.path)}</code></td>
        <td><code>${escapeHtml(f.shortSha || String(f.sha256 || '').slice(0, 12) || '—')}</code></td>
        <td>${f.verified ? '<span class="pill ok">Подтверждён</span>' : (f.stale ? '<span class="pill warn">Изменён после проверки</span>' : '<span class="pill">Не проверялся</span>')}</td>
        <td>${escapeHtml(f.verifiedBy || '—')}</td>
      </tr>`).join('')
    : '<tr><td colspan="4" class="muted">Файлы в этой сессии не изменялись.</td></tr>';

  const checkRows = checksList.length > 0
    ? checksList.map((c) => {
      const pill = c.background
        ? '<span class="pill warn">BG</span>'
        : c.skipped
          ? '<span class="pill warn">SKIP</span>'
          : c.degraded
            ? '<span class="pill warn">DEGRADED</span>'
            : c.toctouMismatch
              ? '<span class="pill warn">STALE</span>'
              : c.partialScope
                ? '<span class="pill warn">PARTIAL</span>'
                : (c.effectivePass ?? c.ok)
                  ? '<span class="pill ok">PASS</span>'
                  : '<span class="pill err">FAIL</span>';
      return `
      <tr>
        <td>${escapeHtml(String(c.at || '').replace('T', ' ').slice(0, 19))}</td>
        <td><code>${escapeHtml(c.tool)}</code></td>
        <td>${pill}</td>
        <td>${escapeHtml(c.summary || '—')}</td>
      </tr>`;
    }).join('')
    : '<tr><td colspan="4" class="muted">Проверки (BSL / CheckConfig / Stand) ещё не запускались.</td></tr>';

  const junitHtml = junitList.length > 0
    ? junitList.map((jr) => `
      <section class="card">
        <h3>JUnit: ${escapeHtml(jr.suiteName || jr.label || 'JUnit')} (${jr.passed}/${jr.total} PASS, ${jr.failed} FAIL, ${jr.skipped} SKIP)</h3>
        <table>
          <thead><tr><th>Класс / Модуль</th><th>Сценарий</th><th>Статус</th><th>Время</th><th>Сообщение</th></tr></thead>
          <tbody>
            ${(jr.cases || []).map((tc) => `
              <tr>
                <td>${escapeHtml(tc.classname)}</td>
                <td>${escapeHtml(tc.name)}</td>
                <td><span class="pill ${tc.status === 'passed' ? 'ok' : (tc.status === 'failed' ? 'err' : 'warn')}">${escapeHtml(String(tc.status || '').toUpperCase())}</span></td>
                <td>${Number(tc.timeSec || 0).toFixed(2)} с</td>
                <td>${escapeHtml(tc.message || '—')}</td>
              </tr>`).join('')}
          </tbody>
        </table>
      </section>`).join('')
    : '';

  return `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>${escapeHtml(s.title)}${s.taskKey ? ` · ${escapeHtml(s.taskKey)}` : ''}</title>
<style>
  body { font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; margin: 0; padding: 24px; background: #f8fafc; color: #0f172a; line-height: 1.45; }
  .wrap { max-width: 1080px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
  .head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
  .status { display: inline-block; padding: 4px 12px; border-radius: 999px; font-weight: 700; font-size: 12px; color: #fff; background: ${statusColor}; }
  .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 16px; }
  h1 { margin: 0; font-size: 20px; }
  h2, h3 { margin: 0 0 10px; font-size: 15px; }
  .muted { color: #64748b; font-size: 12.5px; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 7px 9px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; color: #334155; }
  code { font-family: ui-monospace, Consolas, monospace; font-size: 11.5px; word-break: break-all; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; background: #e2e8f0; color: #334155; }
  .pill.ok { background: #dcfce7; color: #166534; }
  .pill.warn { background: #fef3c7; color: #92400e; }
  .pill.err { background: #fee2e2; color: #991b1b; }
</style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <div class="head">
        <div>
          <h1>${escapeHtml(s.title)}${s.taskKey ? ` · ${escapeHtml(s.taskKey)}` : ''}</h1>
          <div class="muted">Сформировано: ${escapeHtml(s.generatedAt)} · Сессия: ${escapeHtml(s.sessionId)}</div>
        </div>
        <span class="status">${escapeHtml(s.overallStatus || 'UNVERIFIED')}</span>
      </div>
    </div>
    <section class="card">
      <h2>Затронутые файлы и привязка SHA-256 (${filesList.length})</h2>
      <table>
        <thead><tr><th>Файл</th><th>SHA-256</th><th>Верификация</th><th>Инструмент</th></tr></thead>
        <tbody>${fileRows}</tbody>
      </table>
    </section>
    <section class="card">
      <h2>Выполненные проверки (${checksList.length})</h2>
      <table>
        <thead><tr><th>Время</th><th>Инструмент</th><th>Результат</th><th>Сводка</th></tr></thead>
        <tbody>${checkRows}</tbody>
      </table>
    </section>
    ${junitHtml}
  </div>
</body>
</html>
`;
}

export function writeEvidenceReceiptHtml(snapshot, outputDir) {
  const dir = resolve(String(outputDir || join(process.cwd(), '.dsh', 'receipts')));
  mkdirSync(dir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const safeKey = String(snapshot?.taskKey || snapshot?.sessionId || 'session').replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 40);
  const filePath = join(dir, `receipt-${safeKey}-${stamp}.html`);
  writeFileSync(filePath, renderEvidenceReceiptHtml(snapshot), 'utf8');
  return { ok: true, path: filePath, name: basename(filePath) };
}
