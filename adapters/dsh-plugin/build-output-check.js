// Clean-room MIT build output verification for 1C `.cf` / `.cfe` / `.epf` / `.erf` builds:
// exit code 0 from `ibcmd` / `1cv8` does not guarantee that the target file was created or updated.
import { statSync } from 'node:fs';

/**
 * Snapshots target output file metadata before a build so stale leftover files can be detected.
 * @param {string} filePath
 * @returns {{ mtimeMs: number, size: number } | null}
 */
export function snapshotBuildOutput(filePath) {
  if (!filePath) return null;
  try {
    const st = statSync(filePath);
    if (!st.isFile()) return null;
    return { mtimeMs: st.mtimeMs, size: st.size };
  } catch {
    return null;
  }
}

/**
 * Verifies that the build output file exists, is non-empty, and (when `before` is provided)
 * was actually updated rather than left untouched from an earlier run.
 * @param {string} filePath
 * @param {{ mtimeMs: number, size: number } | null} [before]
 * @returns {{ ok: true, sizeBytes: number } | { ok: false, error: string }}
 */
export function inspectBuildOutput(filePath, before = null) {
  const now = snapshotBuildOutput(filePath);
  if (!now) return { ok: false, error: `итоговый файл не создан: ${filePath}` };
  if (now.size === 0) return { ok: false, error: `итоговый файл пуст: ${filePath}` };
  if (before && before.mtimeMs === now.mtimeMs && before.size === now.size) {
    return { ok: false, error: `итоговый файл не обновлён (остался от прошлой сборки): ${filePath}` };
  }
  return { ok: true, sizeBytes: now.size };
}

/**
 * Formats a concise human-readable failure diagnostic from the last executed build step.
 * @param {string} tool
 * @param {Array<{ command?: string, exitCode?: number, timedOut?: boolean, log?: string, error?: string }>} [steps]
 * @returns {string}
 */
export function describeBuildFailure(tool, steps = []) {
  const arr = Array.isArray(steps) ? steps : [];
  const last = arr[arr.length - 1] || {};
  const log = String(last.log || last.error || '').replace(/\s+/g, ' ').trim().slice(-600);
  const code = last.timedOut ? 'таймаут' : `код ${last.exitCode ?? 'неизвестен'}`;
  return `${tool}: шаг «${last.command || '?'}» не выполнен (${code}).${log ? ` Журнал 1С: ${log}` : ' Журнал 1С пуст.'}`;
}
