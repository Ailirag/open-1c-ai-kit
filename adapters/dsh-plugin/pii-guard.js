/**
 * Clean-room MIT local Russian PII Guard (/pii) — opt-in (OFF by default).
 *
 * Detects and masks Russian personal data strictly in RAM before sending to LLM:
 * - ИНН (context-triggered 10/12-digit & bare 12-digit, mathematical checksum verified)
 * - СНИЛС (11-digit XXX-XXX-XXX YY, mod-101 checksum verified, > 1001998)
 * - Bank cards (16 digits, Luhn checksum verified)
 * - RF Passport (context-triggered series + number)
 * - RF Mobile phone numbers (+7 / 8 9xx...)
 * - Email addresses
 * - FIO (3 capitalized Cyrillic words with standard Russian patronymic suffix -> [PERSON_N])
 *
 * Fail-closed: if enabled and masking or frozen llmOpts patching fails unexpectedly,
 * aborts the LLM call instead of leaking unmasked text.
 */

import { createLlmStreamOptionsScope } from './llm-stream-options.js';

export function isValidInn(digits) {
  const s = String(digits || '').replace(/\D/g, '');
  if (s.length === 10) {
    const w = [2, 4, 10, 3, 5, 9, 4, 6, 8];
    const sum = w.reduce((acc, weight, i) => acc + Number(s[i]) * weight, 0);
    return (sum % 11) % 10 === Number(s[9]);
  }
  if (s.length === 12) {
    const w11 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
    const w12 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
    const c11 = (w11.reduce((acc, w, i) => acc + Number(s[i]) * w, 0) % 11) % 10;
    const c12 = (w12.reduce((acc, w, i) => acc + Number(s[i]) * w, 0) % 11) % 10;
    return c11 === Number(s[10]) && c12 === Number(s[11]);
  }
  return false;
}

export function isValidSnils(raw) {
  const s = String(raw || '').replace(/\D/g, '');
  if (s.length !== 11) return false;
  const body = s.slice(0, 9);
  const check = Number(s.slice(9, 11));
  if (Number(body) <= 1001998) return false;
  let sum = 0;
  for (let i = 0; i < 9; i += 1) {
    sum += Number(body[i]) * (9 - i);
  }
  let expected = sum;
  if (expected > 101) expected %= 101;
  if (expected === 100 || expected === 101) expected = 0;
  return expected === check;
}

export function isValidLuhnCard(raw) {
  const s = String(raw || '').replace(/\D/g, '');
  if (s.length < 13 || s.length > 19) return false;
  if (/^(\d)\1+$/.test(s)) return false;
  let sum = 0;
  let alt = false;
  for (let i = s.length - 1; i >= 0; i -= 1) {
    let n = Number(s[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

const FIO_RX = /(?<![A-Za-zА-Яа-яЁё0-9_])([А-ЯЁ][а-яё]{1,24})\s+([А-ЯЁ][а-яё]{1,20})\s+([А-ЯЁ][а-яё]{2,20}(?:ович|евич|ич|овна|евна|ична|инична))(?![A-Za-zА-Яа-яЁё0-9_])/g;
const CARD_RX = /(?<!\d)(?:\d{4}[\s-]?){3}\d{4}(?!\d)/g;
const SNILS_RX = /(?<!\d)\d{3}[-\s]\d{3}[-\s]\d{3}[\s-]\d{2}(?!\d)/g;
const INN_CONTEXT_RX = /((?<![A-Za-zА-Яа-яЁё0-9_])ИНН(?![A-Za-zА-Яа-яЁё0-9_])[^0-9\n]{0,12})(\d{10,12})(?!\d)/gi;
const INN_BARE_12_RX = /(?<!\d)(\d{12})(?!\d)/g;
const PASSPORT_RX = /((?<![A-Za-zА-Яа-яЁё0-9_])(?:паспорт(?:ные\s+данные)?|серия\s+и\s+номер)(?![A-Za-zА-Яа-яЁё0-9_])[^\n]{0,24}?)((?<!\d)\d{2}\s?\d{2}\s*(?:№\s*)?\d{6}(?!\d))/gi;
const PHONE_RX = /(?:\+7|(?<![\d.])8)[\s(-]*9\d{2}[\s)-]*\d{3}[\s-]?\d{2}[\s-]?\d{2}(?!\d)/g;
const EMAIL_RX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

export class SessionPiiVault {
  #valToToken = new Map();
  #tokenToVal = new Map();
  #counters = new Map();

  tokenFor(kind, rawValue) {
    const val = String(rawValue);
    const mapKey = `${kind}::${val}`;
    if (this.#valToToken.has(mapKey)) {
      return this.#valToToken.get(mapKey);
    }
    const nextIdx = (this.#counters.get(kind) || 0) + 1;
    this.#counters.set(kind, nextIdx);
    const token = `[${kind}_${nextIdx}]`;
    this.#valToToken.set(mapKey, token);
    this.#tokenToVal.set(token, val);
    return token;
  }

  maskText(input) {
    let text = String(input ?? '');
    if (!text) return text;
    let replacements = 0;

    // 1. Bank cards (16 digits + Luhn check)
    text = text.replace(CARD_RX, (match) => {
      if (!isValidLuhnCard(match)) return match;
      replacements += 1;
      return this.tokenFor('CARD', match);
    });

    // 2. SNILS (XXX-XXX-XXX YY + mod-101 checksum)
    text = text.replace(SNILS_RX, (match) => {
      if (!isValidSnils(match)) return match;
      replacements += 1;
      return this.tokenFor('SNILS', match);
    });

    // 3. RF Passport (context-triggered)
    text = text.replace(PASSPORT_RX, (_m, prefix, num) => {
      replacements += 1;
      return `${prefix}${this.tokenFor('PASSPORT', num)}`;
    });

    // 4. INN (context-triggered 10/12 + bare 12-digit with valid checksum)
    text = text.replace(INN_CONTEXT_RX, (match, prefix, digits) => {
      if (!isValidInn(digits)) return match;
      replacements += 1;
      return `${prefix}${this.tokenFor('INN', digits)}`;
    });
    text = text.replace(INN_BARE_12_RX, (match, digits) => {
      if (!isValidInn(digits)) return match;
      replacements += 1;
      return this.tokenFor('INN', digits);
    });

    // 5. Russian mobile phone (+7 / 8 9xx...)
    text = text.replace(PHONE_RX, (match) => {
      replacements += 1;
      return this.tokenFor('PHONE', match);
    });

    // 6. Email
    text = text.replace(EMAIL_RX, (match) => {
      replacements += 1;
      return this.tokenFor('EMAIL', match);
    });

    // 7. Cyrillic FIO (strictly 3 capitalized words where 3rd ends with standard Russian patronymic suffix)
    text = text.replace(FIO_RX, (match) => {
      replacements += 1;
      return this.tokenFor('PERSON', match);
    });

    this.lastMaskCount = replacements;
    return text;
  }

  unmaskText(input) {
    const text = String(input ?? '');
    if (!text || this.#tokenToVal.size === 0) return text;
    return text.replace(/\[(?:CARD|SNILS|PASSPORT|INN|PHONE|EMAIL|PERSON)_\d+\]/g, (tok) => this.#tokenToVal.get(tok) ?? tok);
  }

  getStats() {
    const byKind = {};
    for (const [k, v] of this.#counters.entries()) byKind[k] = v;
    return { totalEntities: this.#tokenToVal.size, byKind };
  }

  /** Backwards-compatible alias for earlier OSS callers. */
  stats() {
    const st = this.getStats();
    return {
      maskedCount: st.totalEntities,
      kinds: { ...st.byKind },
      totalEntities: st.totalEntities,
      byKind: { ...st.byKind },
    };
  }
}

export const SKIP_MASK_KEYS = new Set([
  'type',
  'role',
  'id',
  'callId',
  'toolCallId',
  'name',
  'source',
  'replayState',
  'signature',
  'encryptedContent',
  'provider',
  'model',
  'mediaType',
  'mimeType',
  'data',
  'sha256',
  'ref',
  'attachment',
  'attachments',
  'usage',
  'timestamp',
  'createdAt',
  'seq',
  'isError',
  'toolHistory',
  'signal',
  'stop',
  'reasoningEffort',
  'maxTokens',
  'temperature',
]);

function transformDeepValue(value, transformStr, depth = 0) {
  if (depth > 8 || value == null) return value;
  if (typeof value === 'string') {
    const next = transformStr(value);
    return next === value ? value : next;
  }
  if (Array.isArray(value)) {
    let changed = false;
    const out = new Array(value.length);
    for (let i = 0; i < value.length; i += 1) {
      const item = value[i];
      const nextItem = transformDeepValue(item, transformStr, depth + 1);
      if (nextItem !== item) changed = true;
      out[i] = nextItem;
    }
    return changed ? out : value;
  }
  if (typeof value === 'object') {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) return value;
    let changed = false;
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (SKIP_MASK_KEYS.has(k)) {
        out[k] = v;
      } else {
        const nextV = transformDeepValue(v, transformStr, depth + 1);
        if (nextV !== v) changed = true;
        out[k] = nextV;
      }
    }
    return changed ? out : value;
  }
  return value;
}

export function maskDeepValue(value, piiVault, depth = 0) {
  return transformDeepValue(value, (s) => piiVault.maskText(s), depth);
}

export function unmaskDeepValue(value, piiVault, depth = 0) {
  return transformDeepValue(value, (s) => piiVault.unmaskText(s), depth);
}

export function unmaskJsonFragment(fragment, piiVault) {
  const str = String(fragment ?? '');
  if (!str) return str;
  return str.replace(/\[(?:CARD|SNILS|PASSPORT|INN|PHONE|EMAIL|PERSON)_\d+\]/g, (tok) => {
    const restored = piiVault.unmaskText(tok);
    if (restored === tok) return tok;
    // Escape quotes/backslashes/newlines so JSON tool-call deltas stay valid JSON
    return JSON.stringify(restored).slice(1, -1);
  });
}

/**
 * Streaming unmasker compatible with DSH StreamChunk (`{ type: 'text-delta'|'reasoning-delta', index, text }`,
 * `{ type: 'tool-call-delta', index, argumentsDelta }`, `{ type: 'block-end', block }`, `{ type: 'tool-call' }`)
 * as well as legacy `{ delta }` chunks.
 * Buffers partial placeholder tokens (`[PERSON_`, `[INN_1`) across chunk boundaries cleanly per block index.
 */
export async function* unmaskLlmStream(sourceStream, piiVault) {
  if (!sourceStream) return;
  if (!piiVault || (typeof piiVault.getStats === 'function' && piiVault.getStats().totalEntities === 0)) {
    for await (const chunk of sourceStream) yield chunk;
    return;
  }

  const PARTIAL_SUFFIX_RX = /\[(?:[A-Z_]{0,12}\d{0,4})$/;
  let pending = '';
  let pendingField = 'text';
  let pendingType = 'text-delta';
  let pendingIndex;
  let pendingJsonMode = false;
  let pendingMeta = null;

  const flushPending = () => {
    if (!pending) return null;
    const restored = pendingJsonMode ? unmaskJsonFragment(pending, piiVault) : piiVault.unmaskText(pending);
    const out = { type: pendingType };
    if (pendingIndex !== undefined) out.index = pendingIndex;
    if (pendingMeta) {
      if (typeof pendingMeta.id === 'string') out.id = pendingMeta.id;
      if (typeof pendingMeta.name === 'string') out.name = pendingMeta.name;
    }
    out[pendingField] = restored;
    pending = '';
    pendingMeta = null;
    return out;
  };

  for await (const chunk of sourceStream) {
    if (chunk && typeof chunk === 'object') {
      const cType = String(chunk.type || '');
      let field = '';
      let jsonMode = false;
      if ((cType === 'text-delta' || cType === 'reasoning-delta' || !cType) && typeof chunk.text === 'string' && chunk.text.length > 0) {
        field = 'text';
      } else if (cType === 'tool-call-delta' && typeof chunk.argumentsDelta === 'string' && chunk.argumentsDelta.length > 0) {
        field = 'argumentsDelta';
        jsonMode = true;
      } else if (typeof chunk.delta === 'string' && chunk.delta.length > 0) {
        field = 'delta';
        jsonMode = cType === 'tool-call-delta';
      }

      if (field) {
        // Flush pending buffer if stream switched block index or field kind
        if (pending && (chunk.index !== pendingIndex || field !== pendingField || (cType && cType !== pendingType))) {
          const flushed = flushPending();
          if (flushed) yield flushed;
        }
        pendingField = field;
        pendingType = cType || 'text-delta';
        pendingIndex = chunk.index;
        pendingJsonMode = jsonMode;
        if (cType === 'tool-call-delta') {
          const id = typeof chunk.id === 'string' ? chunk.id : pendingMeta?.id;
          const name = typeof chunk.name === 'string' ? chunk.name : pendingMeta?.name;
          pendingMeta = {
            ...(id !== undefined ? { id } : {}),
            ...(name !== undefined ? { name } : {}),
          };
        } else {
          pendingMeta = null;
        }

        const combined = pending + chunk[field];
        const partialMatch = combined.match(PARTIAL_SUFFIX_RX);
        if (partialMatch && !combined.endsWith(']')) {
          const splitAt = combined.length - partialMatch[0].length;
          const ready = combined.slice(0, splitAt);
          pending = partialMatch[0];
          if (ready) {
            const unmasked = jsonMode ? unmaskJsonFragment(ready, piiVault) : piiVault.unmaskText(ready);
            yield { ...chunk, [field]: unmasked };
            if (pendingMeta && 'name' in pendingMeta) {
              delete pendingMeta.name;
            }
          }
        } else {
          pending = '';
          pendingMeta = null;
          const unmasked = jsonMode ? unmaskJsonFragment(combined, piiVault) : piiVault.unmaskText(combined);
          yield { ...chunk, [field]: unmasked };
        }
        continue;
      }

      // Flush before block-start / block-end / usage / finish / tool-call / message-end boundaries
      if (pending && (cType === 'block-start' || cType === 'block-end' || cType === 'usage' || cType === 'finish' || cType === 'tool-call' || cType === 'message-end')) {
        const flushed = flushPending();
        if (flushed) yield flushed;
      }

      if (cType === 'block-end' && chunk.block && typeof chunk.block === 'object') {
        yield { ...chunk, block: unmaskDeepValue(chunk.block, piiVault) };
        continue;
      }
      if (cType === 'tool-call') {
        yield unmaskDeepValue(chunk, piiVault);
        continue;
      }
    }

    yield chunk;
  }

  const tail = flushPending();
  if (tail) yield tail;
}

const MAX_PII_SESSIONS = 50;

export function installPiiGuardMiddleware(ctx, { isEnabled = () => false } = {}) {
  const vaultsBySession = new Map();
  const getVault = (sid) => {
    const key = String(sid || 'default');
    if (vaultsBySession.has(key)) {
      const existing = vaultsBySession.get(key);
      vaultsBySession.delete(key);
      vaultsBySession.set(key, existing);
      return existing;
    }
    if (vaultsBySession.size >= MAX_PII_SESSIONS) {
      const oldestKey = vaultsBySession.keys().next().value;
      if (oldestKey !== undefined) vaultsBySession.delete(oldestKey);
    }
    const created = new SessionPiiVault();
    vaultsBySession.set(key, created);
    return created;
  };

  const llmScope = createLlmStreamOptionsScope();
  let disposeStream = null;
  let disposeSession = null;

  const disposeAll = () => {
    try { disposeStream?.(); } catch { /* ignore */ }
    try { disposeSession?.(); } catch { /* ignore */ }
    try { llmScope.dispose(); } catch { /* ignore */ }
    vaultsBySession.clear();
  };

  try {
    if (typeof ctx?.on === 'function') {
      disposeSession = ctx.on('session/event', (session, event) => {
        if (event?.type === 'session/closed' || event?.type === 'session/deleted') {
          const sid = String(session?.id || '');
          if (sid) vaultsBySession.delete(sid);
        }
      });

      disposeStream = ctx.on('llm/stream', function piiStreamMiddleware(llmOpts, next) {
        if (!isEnabled?.() || llmScope.isReentry(llmOpts)) {
          return typeof next === 'function' ? next() : undefined;
        }
        const effectiveOpts = llmScope.getEffective(llmOpts);
        const rawSid = String(effectiveOpts?.sessionId || effectiveOpts?.agent?.session?.id || '').trim();
        // If sessionId is absent, use an isolated ephemeral vault for this single call so PII never leaks across sessions
        const piiVault = rawSid ? getVault(rawSid) : new SessionPiiVault();

        let dispatchStream = next;
        // Fail-closed: if masking or safe frozen-options replacement fails, abort instead of leaking raw PII!
        try {
          if (effectiveOpts && typeof effectiveOpts === 'object') {
            const maskedSystem = typeof effectiveOpts.system === 'string' ? piiVault.maskText(effectiveOpts.system) : effectiveOpts.system;
            const maskedMessages = Array.isArray(effectiveOpts.messages)
              ? maskDeepValue(effectiveOpts.messages, piiVault)
              : effectiveOpts.messages;
            const systemChanged = typeof effectiveOpts.system === 'string' && maskedSystem !== effectiveOpts.system;
            const messagesChanged = Array.isArray(effectiveOpts.messages) && maskedMessages !== effectiveOpts.messages;
            if (systemChanged || messagesChanged) {
              const patch = {};
              if (systemChanged) patch.system = maskedSystem;
              if (messagesChanged) patch.messages = maskedMessages;
              const applied = llmScope.applyPatch(llmOpts, patch, { llmRuntime: this, ctx });
              if (!applied.ok) {
                throw new Error(applied.reason);
              }
              if (applied.mode === 'stream_reentry' && typeof applied.dispatch === 'function') {
                dispatchStream = applied.dispatch;
              }
            }
          }
        } catch (err) {
          throw new Error(`[Фильтр ПДн] Запрос к LLM заблокирован из-за ошибки маскирования ПДн: ${err?.message || err}`);
        }

        const rawStream = typeof dispatchStream === 'function' ? dispatchStream() : undefined;
        if (piiVault.getStats().totalEntities === 0) {
          return rawStream;
        }
        if (rawStream && typeof rawStream[Symbol.asyncIterator] === 'function') {
          return unmaskLlmStream(rawStream, piiVault);
        }
        if (rawStream && typeof rawStream.then === 'function') {
          return rawStream.then((resolved) => (
            resolved && typeof resolved[Symbol.asyncIterator] === 'function'
              ? unmaskLlmStream(resolved, piiVault)
              : resolved
          ));
        }
        return rawStream;
      });

      if (typeof ctx?.effect === 'function') {
        ctx.effect(() => disposeAll);
      }
    }
  } catch {
    // Graceful no-op if host lacks event hooks
  }

  const getStats = (sessionId = 'default') => {
    const key = String(sessionId || 'default');
    if (vaultsBySession.has(key)) return vaultsBySession.get(key).getStats();
    let totalEntities = 0;
    const byKind = {};
    for (const v of vaultsBySession.values()) {
      const st = v.getStats();
      totalEntities += st.totalEntities;
      for (const [k, cnt] of Object.entries(st.byKind)) {
        byKind[k] = (byKind[k] || 0) + cnt;
      }
    }
    return { totalEntities, byKind, activeSessions: vaultsBySession.size };
  };

  return {
    getStats,
    getSessionStats(sessionId = 'default') {
      const st = getStats(sessionId);
      return {
        ...st,
        maskedCount: st.totalEntities,
        kinds: { ...st.byKind },
      };
    },
    clearAll() {
      vaultsBySession.clear();
    },
    dispose: disposeAll,
  };
}
