/**
 * Shared composable helper for transforming frozen DSH `llm/stream` request options.
 *
 * In DeepSeek Harness (`@deepseek-ai/dsh-agent-loop` + `@deepseek-ai/dsh-llm`), every
 * agent-loop request object passed to `llm/stream` is `Object.freeze(...)`d and `next()`
 * closes over that original reference before calling `this.adapterStream(options, prepared)`.
 *
 * This module allows multiple `llm/stream` middlewares (e.g. `onec-guards.js` and
 * `pii-guard.js`) to compose transformations cleanly on the same request:
 * - For mutable `llmOpts`: mutates in place (100% compatible with non-frozen callers/tests).
 * - For frozen `llmOpts`: installs a single reversible per-instance wrapper on
 *   `LlmRuntime.adapterStream` backed by a `WeakMap<originalOpts, effectiveOpts>`.
 *   This preserves downstream `llm/stream` middlewares AND preserves the one-shot
 *   `prepared` handle (`modelInfo`, `dispatch`).
 * - Falls back to guarded `llmRuntime.stream(nextOpts)` if a custom runtime has `.stream()`
 *   without `.adapterStream()`.
 * - Returns `{ ok: false }` if `llmOpts` is frozen and no hookable runtime is available,
 *   allowing security middlewares like PII guard to fail closed.
 */

const effectiveOptionsByOriginal = new WeakMap();
const streamReentryBypass = new WeakSet();
const patchedRuntimes = new Map(); // LlmRuntime -> { refCount, hadOwn, original, wrapped }

function resolveLlmRuntime(thisArg, ctx) {
  if (thisArg && typeof thisArg === 'object' && (typeof thisArg.adapterStream === 'function' || typeof thisArg.stream === 'function')) {
    return thisArg;
  }
  if (typeof ctx?.get === 'function') {
    try {
      const svc = ctx.get('llm');
      if (svc && typeof svc === 'object' && (typeof svc.adapterStream === 'function' || typeof svc.stream === 'function')) {
        return svc;
      }
    } catch {
      // service not mounted in this context
    }
  }
  return null;
}

function ensureAdapterStreamWrapper(llmRuntime, trackedRuntimes) {
  if (!llmRuntime || typeof llmRuntime.adapterStream !== 'function') return false;
  const existing = patchedRuntimes.get(llmRuntime);
  if (existing && llmRuntime.adapterStream === existing.wrapped) {
    if (trackedRuntimes && !trackedRuntimes.has(llmRuntime)) {
      trackedRuntimes.add(llmRuntime);
      existing.refCount += 1;
    }
    return true;
  }

  const hadOwn = Object.prototype.hasOwnProperty.call(llmRuntime, 'adapterStream');
  const original = llmRuntime.adapterStream;
  const wrapped = function onecKitAdapterStreamWrapper(options, prepared) {
    const replacement = options && typeof options === 'object' ? effectiveOptionsByOriginal.get(options) : null;
    if (replacement) {
      effectiveOptionsByOriginal.delete(options);
      return original.call(this, replacement, prepared);
    }
    return original.call(this, options, prepared);
  };

  try {
    Object.defineProperty(llmRuntime, 'adapterStream', {
      value: wrapped,
      writable: true,
      configurable: true,
      enumerable: false,
    });
  } catch {
    return false;
  }

  const record = { refCount: trackedRuntimes ? 1 : 0, hadOwn, original, wrapped };
  patchedRuntimes.set(llmRuntime, record);
  if (trackedRuntimes) trackedRuntimes.add(llmRuntime);
  return true;
}

function releaseTrackedRuntimes(trackedRuntimes) {
  for (const llmRuntime of trackedRuntimes) {
    const rec = patchedRuntimes.get(llmRuntime);
    if (!rec) continue;
    rec.refCount = Math.max(0, rec.refCount - 1);
    if (rec.refCount === 0) {
      patchedRuntimes.delete(llmRuntime);
      try {
        if (llmRuntime.adapterStream === rec.wrapped) {
          if (rec.hadOwn) {
            Object.defineProperty(llmRuntime, 'adapterStream', {
              value: rec.original,
              writable: true,
              configurable: true,
              enumerable: false,
            });
          } else {
            delete llmRuntime.adapterStream;
          }
        }
      } catch {
        // ignore restore errors during teardown
      }
    }
  }
  trackedRuntimes.clear();
}

export function createLlmStreamOptionsScope() {
  const trackedRuntimes = new Set();

  return {
    /** Returns the latest transformed view of `llmOpts` (or `llmOpts` itself if untouched). */
    getEffective(llmOpts) {
      if (!llmOpts || typeof llmOpts !== 'object') return llmOpts;
      return effectiveOptionsByOriginal.get(llmOpts) || llmOpts;
    },

    /** Whether `llmOpts` was already re-dispatched via the `.stream()` fallback. */
    isReentry(llmOpts) {
      return Boolean(llmOpts && typeof llmOpts === 'object' && streamReentryBypass.has(llmOpts));
    },

    /**
     * Applies `patch` (e.g. `{ messages }` and/or `{ system }`) onto `llmOpts`.
     *
     * Returns:
     * - `{ ok: true, mode: 'in_place', options: llmOpts }`
     * - `{ ok: true, mode: 'adapter_stream', options: frozenNextOpts }` (caller still calls `next()`)
     * - `{ ok: true, mode: 'stream_reentry', options: frozenNextOpts, dispatch: () => llmRuntime.stream(frozenNextOpts) }`
     * - `{ ok: false, reason: string }` (frozen options with no hookable runtime)
     */
    applyPatch(llmOpts, patch, { llmRuntime: thisArg, ctx } = {}) {
      if (!llmOpts || typeof llmOpts !== 'object') {
        return { ok: false, reason: 'объект llmOpts отсутствует' };
      }
      if (!patch || typeof patch !== 'object') {
        return { ok: true, mode: 'noop', options: this.getEffective(llmOpts) };
      }

      if (!Object.isFrozen(llmOpts)) {
        for (const [k, v] of Object.entries(patch)) {
          llmOpts[k] = v;
        }
        return { ok: true, mode: 'in_place', options: llmOpts };
      }

      const base = this.getEffective(llmOpts);
      const nextPatch = { ...patch };
      if (Array.isArray(nextPatch.messages) && !Object.isFrozen(nextPatch.messages)) {
        Object.freeze(nextPatch.messages);
      }
      const nextOpts = Object.freeze({
        ...base,
        ...nextPatch,
      });

      const runtime = resolveLlmRuntime(thisArg, ctx);
      if (runtime && ensureAdapterStreamWrapper(runtime, trackedRuntimes)) {
        effectiveOptionsByOriginal.set(llmOpts, nextOpts);
        return { ok: true, mode: 'adapter_stream', options: nextOpts };
      }

      if (runtime && typeof runtime.stream === 'function') {
        streamReentryBypass.add(nextOpts);
        return {
          ok: true,
          mode: 'stream_reentry',
          options: nextOpts,
          dispatch: () => runtime.stream(nextOpts),
        };
      }

      return {
        ok: false,
        reason: 'объект llmOpts заморожен (read-only) и недоступен LlmRuntime.adapterStream для безопасной подмены',
      };
    },

    dispose() {
      releaseTrackedRuntimes(trackedRuntimes);
    },
  };
}
