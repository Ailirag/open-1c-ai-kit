// Clean-room MIT best-effort DSH session titler: prefixes the session title with the active task key
// (`TASK-123 · <title>`) when `onec_git_build` (`prepare_worktree`/`build` with `taskId`) runs.

export const TASK_KEY_RE = /^[A-ZА-ЯЁ][A-ZА-ЯЁ0-9_]{0,19}-\d{1,8}$/;
const KEY_PREFIX_RE = /^\s*[A-ZА-ЯЁ][A-ZА-ЯЁ0-9_]{0,19}-\d{1,8}\s*·\s*/;
const MAX_TITLE = 160;
const MAX_TRACKED_SESSIONS = 500;

function cleanKey(v) {
  const s = String(v ?? '').trim().toUpperCase();
  return TASK_KEY_RE.test(s) ? s : '';
}

function oneLine(v, max) {
  return String(v ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
}

/**
 * Extracts `{ key, summary }` from a supported tool invocation, or `null` if not task-scoped.
 * @param {string} toolName
 * @param {Record<string, any>} [args]
 * @param {any} [result]
 * @returns {{ key: string, summary: string } | null}
 */
export function extractTaskFromToolCall(toolName, args = {}, result = null) {
  const a = args && typeof args === 'object' ? args : {};
  if (result && typeof result === 'object' && result.ok === false) return null;
  if (toolName === 'onec_git_build') {
    const op = String(a.operation || '').trim().toLowerCase();
    if (op !== 'prepare_worktree' && op !== 'build') return null;
    const key = cleanKey(a.taskId || result?.taskId);
    return key ? { key, summary: oneLine(a.taskTitle || result?.taskTitle || '', 100) } : null;
  }
  return null;
}

/**
 * Builds the target session title or returns `''` if no update is needed.
 * Replaces an earlier task key prefix instead of stacking (`TASK-2 · TASK-1 · ...`).
 * Allows enriching a bare `KEY` title once a non-empty summary arrives.
 */
export function buildTaskSessionTitle(key, currentTitle = '', summary = '') {
  if (!key) return '';
  const cur = oneLine(currentTitle, 300);
  const cleanSummary = oneLine(summary, 120);
  if (cur.startsWith(`${key} ·`)) return '';
  if (cur === key && !cleanSummary) return '';
  const curIsBareKey = TASK_KEY_RE.test(cur.toUpperCase());
  const rest = curIsBareKey ? cleanSummary : (cur.replace(KEY_PREFIX_RE, '') || cleanSummary);
  return (rest ? `${key} · ${rest}` : key).slice(0, MAX_TITLE);
}

/**
 * Creates a best-effort post-tool handler that renames the current DSH session via `sessionTitle`.
 * Records session state ONLY after `svc.rename()` succeeds so transient failures can retry.
 *
 * @param {{
 *   getTitleService?: () => { rename?: (session: any, title: string) => Promise<any> } | null | undefined,
 *   getCurrentTitle?: (session: any) => string,
 *   logger?: { warn?: (msg: string) => void },
 * }} [deps]
 */
export function createSessionTaskTitler(deps = {}) {
  const applied = new Map(); // sessionId -> { key, hasSummary }
  const remember = (sid, entry) => {
    if (!sid) return;
    if (applied.has(sid)) applied.delete(sid);
    applied.set(sid, entry);
    if (applied.size > MAX_TRACKED_SESSIONS) {
      const oldestKey = applied.keys().next().value;
      if (oldestKey !== undefined) applied.delete(oldestKey);
    }
  };

  return async function onToolResult(toolName, args, result, exec) {
    try {
      const task = extractTaskFromToolCall(toolName, args, result);
      if (!task) return null;
      const session = exec?.agent?.session;
      if (!session) return null;
      const sid = String(session.id || exec?.agent?.id || exec?.sessionId || '');
      const prev = sid ? applied.get(sid) : null;
      if (prev && prev.key === task.key && (prev.hasSummary || !task.summary)) return null;
      const svc = deps.getTitleService?.();
      if (typeof svc?.rename !== 'function') return null;
      let current = '';
      try { current = String(deps.getCurrentTitle?.(session) ?? ''); } catch { current = ''; }
      const title = buildTaskSessionTitle(task.key, current, task.summary);
      if (!title) {
        remember(sid, { key: task.key, hasSummary: Boolean(task.summary || current.startsWith(`${task.key} ·`)) });
        return null;
      }
      await svc.rename(session, title);
      remember(sid, { key: task.key, hasSummary: title.includes(' · ') });
      return { renamed: true, title };
    } catch (err) {
      deps.logger?.warn?.(`@open-1c-ai/dsh-kit-manager: session title: ${err?.message || err}`);
      return null;
    }
  };
}
