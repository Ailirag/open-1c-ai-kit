import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';

/**
 * Clean-room MIT Evidence Ledger & Acceptance Receipt (/receipt html) with native JUnit XML support.
 * Ties verification PASS claims to actual SHA-256 digests of modified files on disk,
 * detects STALE files modified after verification, and renders a self-contained HTML report.
 */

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
      message = [fAttrs.message || '', decodeXml(failM[3] || '').trim()].filter(Boolean).join('\n').slice(0, 800);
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
    ok: cases.length > 0 && failed === 0,
    cases,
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
        files: new Map(), // absPath -> { path, lastModifiedAt, lastRecordedSha256, bytes, note, verifiedSha256, verifiedBy, verifiedAt }
        checks: [], // { at, tool, ok, status, summary, details, fileHashes }
        junitSuites: [],
      });
    }
    return this.#sessions.get(key);
  }

  recordModifiedFile(sessionId, filePath, { note = '' } = {}) {
    const absPath = resolve(String(filePath || ''));
    if (!absPath || !existsSync(absPath)) return null;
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
    const prev = st.files.get(absPath) || { path: absPath, verifiedSha256: '', verifiedBy: '', verifiedAt: '' };
    const nextEntry = {
      ...prev,
      path: absPath,
      bytes,
      note: note || prev.note || '',
      lastModifiedAt: new Date().toISOString(),
      lastRecordedSha256: sha,
    };
    st.files.set(absPath, nextEntry);
    return nextEntry;
  }

  /** Backwards-compatible alias for OSS callers. */
  recordFile(sessionId, filePath, opts = {}) {
    return this.recordModifiedFile(sessionId, filePath, opts);
  }

  recordCheck(sessionId, { tool, ok, status, summary = '', details = '' } = {}) {
    const st = this.#ensure(sessionId);
    const isOk = ok !== undefined
      ? Boolean(ok)
      : String(status || 'passed').toLowerCase() === 'passed';
    const normalizedStatus = status ? String(status) : (isOk ? 'passed' : 'failed');
    const fileHashes = {};
    const nowIso = new Date().toISOString();
    for (const [p, entry] of st.files.entries()) {
      const curSha = sha256File(p);
      fileHashes[p] = curSha;
      if (isOk && curSha) {
        entry.verifiedSha256 = curSha;
        entry.verifiedBy = String(tool || 'check');
        entry.verifiedAt = nowIso;
      }
    }
    st.checks.push({
      at: nowIso,
      tool: String(tool || 'check'),
      ok: isOk,
      status: normalizedStatus,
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

  buildSnapshot(sessionId = 'default', { junitPaths = [], title = '', taskKey = '', fallbackLatest = true } = {}) {
    let resolvedSid = String(sessionId || 'default').trim() || 'default';
    if (fallbackLatest && resolvedSid === 'default') {
      const def = this.#sessions.get('default');
      if (!def || (def.files.size === 0 && def.checks.length === 0 && def.junitSuites.length === 0)) {
        const latest = this.getLatestActiveSessionId();
        if (latest) resolvedSid = latest;
      }
    }
    const st = this.#ensure(resolvedSid);
    const files = [];
    let staleFilesCount = 0;

    for (const [p, entry] of st.files.entries()) {
      const diskSha = sha256File(p);
      const exists = Boolean(diskSha);
      const isVerified = Boolean(entry.verifiedSha256 && diskSha && entry.verifiedSha256 === diskSha);
      const isStale = Boolean(entry.verifiedSha256 && diskSha && entry.verifiedSha256 !== diskSha);
      if (isStale) staleFilesCount += 1;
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

    const checksPassed = st.checks.filter((c) => c.ok).length;
    const checksFailed = st.checks.filter((c) => !c.ok).length;
    const junitFailed = junitReports.reduce((sum, r) => sum + r.failed, 0);
    const junitTotal = junitReports.reduce((sum, r) => sum + r.total, 0);
    const overallStatus = (checksFailed > 0 || junitFailed > 0)
      ? 'FAILED'
      : (staleFilesCount > 0 ? 'STALE' : (st.checks.length > 0 || junitTotal > 0 ? 'VERIFIED' : 'UNVERIFIED'));

    return {
      generatedAt: new Date().toISOString(),
      startedAt: st.startedAt,
      sessionId: resolvedSid,
      title: String(title || 'Акт приёмки разработки 1С (open-1c-ai-kit)'),
      taskKey: String(taskKey || ''),
      overallStatus,
      summary: {
        filesCount: files.length,
        staleFilesCount,
        checksCount: st.checks.length,
        checksPassed,
        checksFailed,
        junitSuitesCount: junitReports.length,
        junitTotal,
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
    ? checksList.map((c) => `
      <tr>
        <td>${escapeHtml(String(c.at || '').replace('T', ' ').slice(0, 19))}</td>
        <td><code>${escapeHtml(c.tool)}</code></td>
        <td>${(c.ok !== undefined ? c.ok : c.status === 'passed') ? '<span class="pill ok">PASS</span>' : '<span class="pill err">FAIL</span>'}</td>
        <td>${escapeHtml(c.summary || '—')}</td>
      </tr>`).join('')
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
