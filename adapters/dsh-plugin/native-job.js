// Clean-room MIT adapter for DeepSeek Harness native background jobs (`ctx.jobs`).
// DSH core treats an unhandled exception from `run()` as fatal, so `done` always resolves
// to a structured JobOutcome (`completed` with exitCode 0/1, or `failed`) instead of rejecting.

/**
 * Execute an async 1C operation inside a DSH native job body without ever throwing.
 * @param {{
 *   runFn: () => Promise<any>,
 *   formatResult?: (res: any, elapsedSec: number) => string,
 *   onResult?: ((res: any, err: any) => void) | null,
 *   label?: string,
 *   startedAt?: number,
 *   now?: () => number,
 * }} opts
 * @returns {Promise<string>}
 */
export async function runNativeJobBody({
  runFn,
  formatResult = (res) => JSON.stringify(res, null, 2),
  onResult = null,
  label = '1C background job',
  startedAt = Date.now(),
  now = Date.now,
}) {
  const elapsed = () => Math.max(0, Math.round((now() - startedAt) / 1000));
  let res;
  try {
    res = await runFn();
  } catch (err) {
    const msg = String(err?.message || err || 'unknown error');
    if (typeof onResult === 'function') {
      try { onResult({ ok: false, error: msg }, err); } catch { /* ignore */ }
    }
    return `Ошибка: «${label}» завершилась с исключением (${elapsed()} с): ${msg}`;
  }
  if (typeof onResult === 'function') {
    try { onResult(res, null); } catch { /* ignore */ }
  }
  let summary = '';
  try {
    summary = formatResult(res, elapsed());
  } catch {
    summary = '';
  }
  if (!summary) {
    try { summary = JSON.stringify(res, null, 2); } catch { summary = String(res); }
  }
  if (res && res.ok === false) {
    const head = `Ошибка: «${label}» завершилась с ошибкой${res.error ? `: ${res.error}` : ''}`;
    return `${head}\n\n${summary}`;
  }
  return summary;
}

/**
 * Register a background job with DeepSeek Harness core `ctx.jobs` (`@deepseek-ai/dsh-jobs`).
 *
 * Core contract:
 * - `jobs.start(spec)` calls `spec.run(handle)` synchronously and expects `{ cancel(reason), done: Promise<JobOutcome> }`.
 * - `jobs.start(spec)` returns the job ID as a string (or `{ id }` in legacy/mock hosts).
 * - `toolCall` must be `{ callId, rootCallId }`, not a bare string.
 * - `done` must never reject; failures resolve to `{ status: 'completed', exitCode: 1, result }` or `{ status: 'failed', ... }`.
 *
 * @param {object} jobsSvc
 * @param {{
 *   kind: string,
 *   label: string,
 *   owner?: string,
 *   toolCallId?: string,
 *   rootCallId?: string,
 *   work: (handle: any) => Promise<string> | string,
 *   cancel?: (reason?: string) => void,
 *   isFailure?: (text: string) => boolean,
 * }} spec
 * @returns {{ id: string, started: boolean }}
 */
export function startNativeDshJob(jobsSvc, {
  kind,
  label,
  owner,
  toolCallId = '',
  rootCallId = '',
  work,
  cancel,
  isFailure = (text) => /^Ошибка:/.test(String(text || '')),
}) {
  if (!jobsSvc || typeof jobsSvc.start !== 'function') {
    return { id: '', started: false };
  }
  let started = false;
  const callId = String(toolCallId || '').trim();
  const rootId = String(rootCallId || '').trim() || callId;
  const spec = {
    kind,
    label,
    ...(owner ? { owner } : {}),
    ...(callId ? { toolCall: { callId, rootCallId: rootId } } : {}),
    run(handle) {
      started = true;
      let work$;
      try {
        work$ = Promise.resolve(work(handle));
      } catch (err) {
        work$ = Promise.reject(err);
      }
      const done = work$.then(
        (text) => {
          const result = String(text ?? '');
          // DSH core delivers `result` once (in push notification); duplicating the first line into `detail`
          // ensures failure reasons remain visible in `job_list` / `job_output`.
          return isFailure(result)
            ? { status: 'completed', exitCode: 1, detail: result.split(/\r?\n/)[0].slice(0, 300), result }
            : { status: 'completed', exitCode: 0, result };
        },
        (err) => {
          const msg = String(err?.message || err || 'unknown error');
          return {
            status: 'failed',
            detail: msg.slice(0, 300),
            result: `Ошибка: «${label}»: ${msg}`,
          };
        },
      );
      return {
        cancel(reason) {
          try { cancel?.(reason); } catch { /* cancel must never throw */ }
        },
        done,
      };
    },
  };
  const ret = jobsSvc.start(spec);
  const id = typeof ret === 'string' ? ret : (ret?.id ? String(ret.id) : '');
  return { id, started };
}
