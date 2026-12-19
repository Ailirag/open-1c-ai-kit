// Clean-room MIT BSL change-scope analyzer and literal prospective edit reconstructor.
import { createHash } from 'node:crypto';

const WRITE_FULL_TOOLS = new Set(['write', 'write_file', 'create_file']);
const EDIT_TOOLS = new Set(['edit', 'edit_file', 'replace_file_content']);

const BSL_METHOD_OPEN_RX = /^\s*(?:(?:Асинх|Async)\s+)?(Процедура|Функция|Procedure|Function)\s+([A-Za-zА-Яа-яЁё_][A-Za-zА-Яа-яЁё0-9_]*)\s*\(/i;
const BSL_METHOD_CLOSE_RX = /^\s*(?:КонецПроцедуры|КонецФункции|EndProcedure|EndFunction)(?![A-Za-zА-Яа-яЁё0-9_])/i;
const BSL_DIRECTIVE_RX = /^\s*&[A-Za-zА-Яа-яЁё_]/;
const SYNTAX_FATAL_CODE_RX = /ParseError|SyntaxError|BSL_SYNTAX|BSL_UNCLOSED_|BSL_UNMATCHED_|BSL_UNEXPECTED_|BSL_MISMATCHED_|BSL_BLOCK|QueryParseError/i;

const MAX_LCS_CELLS = 250_000;
const MAX_EXPLICIT_RANGE_SPAN = 10_000;

function safeStr(v) {
  return typeof v === 'string' ? v : '';
}

function sha256Utf8(text) {
  return createHash('sha256').update(Buffer.from(safeStr(text), 'utf8')).digest('hex');
}

function stripBom(text) {
  const s = safeStr(text);
  return s.startsWith('\uFEFF') ? s.slice(1) : s;
}

function safeLineNum(v, fallback = 1) {
  return (typeof v === 'number' && Number.isFinite(v)) ? Math.max(1, Math.floor(v)) : fallback;
}

function hasNumberInRange(sortedArr, lo, hi) {
  let left = 0;
  let right = sortedArr.length - 1;
  while (left <= right) {
    const mid = (left + right) >>> 1;
    const val = sortedArr[mid];
    if (typeof val !== 'number' || !Number.isFinite(val)) return false;
    if (val < lo) left = mid + 1;
    else if (val > hi) right = mid - 1;
    else return true;
  }
  return false;
}

function overlapsAnyMethod(sortedMethods, lo, hi) {
  let left = 0;
  let right = sortedMethods.length - 1;
  while (left <= right) {
    const mid = (left + right) >>> 1;
    const m = sortedMethods[mid];
    if (m.endLine < lo) left = mid + 1;
    else if (m.startLine > hi) right = mid - 1;
    else return true;
  }
  return false;
}

/**
 * Literal prospective BSL content reconstruction WITHOUT String.prototype.replace
 * (prevents JS $&, $$, $', $` corruption) + detects ambiguous_edit (including overlapping).
 */
export function reconstructProspectiveBslContent(currentText, toolName, args) {
  const name = safeStr(toolName).trim().toLowerCase();
  const safeArgs = args && typeof args === 'object' ? args : {};
  const hasCurrent = typeof currentText === 'string';
  const beforeContent = hasCurrent ? currentText : '';
  const beforeSha256 = hasCurrent ? sha256Utf8(beforeContent) : '';

  if (WRITE_FULL_TOOLS.has(name)) {
    const content = safeArgs.content ?? safeArgs.text ?? safeArgs.CodeContent;
    if (typeof content !== 'string') {
      return { ok: false, reason: 'missing_content' };
    }
    return {
      ok: true,
      content,
      beforeContent,
      beforeSha256,
      replacedCount: 1,
    };
  }

  if (!EDIT_TOOLS.has(name)) {
    return { ok: false, reason: 'unsupported_tool' };
  }

  if (!hasCurrent) {
    return { ok: false, reason: 'read_error' };
  }

  const oldStr = safeArgs.old_string ?? safeArgs.oldString ?? safeArgs.oldText ?? safeArgs.TargetContent;
  const newStr = safeArgs.new_string ?? safeArgs.newString ?? safeArgs.newText ?? safeArgs.ReplacementContent;

  if (typeof oldStr !== 'string' || typeof newStr !== 'string') {
    return { ok: false, reason: 'missing_content' };
  }
  if (oldStr.length === 0) {
    return { ok: false, reason: 'empty_old_string' };
  }
  if (safeArgs.replace_all !== undefined && typeof safeArgs.replace_all !== 'boolean') {
    return { ok: false, reason: 'invalid_replace_all' };
  }
  if (oldStr === newStr) {
    return { ok: false, reason: 'noop_edit' };
  }

  const replaceAll = safeArgs.replace_all === true || safeArgs.AllowMultiple === true;

  const applyLiteral = (haystack, needle, replacement) => {
    if (replaceAll) {
      const parts = haystack.split(needle);
      if (parts.length <= 1) return { ok: false, reason: 'target_not_found' };
      return {
        ok: true,
        content: parts.join(replacement),
        replacedCount: parts.length - 1,
      };
    }
    const firstIdx = haystack.indexOf(needle);
    if (firstIdx === -1) return { ok: false, reason: 'target_not_found' };
    if (haystack.indexOf(needle, firstIdx + 1) !== -1) {
      return { ok: false, reason: 'ambiguous_edit' };
    }
    return {
      ok: true,
      content: haystack.slice(0, firstIdx) + replacement + haystack.slice(firstIdx + needle.length),
      replacedCount: 1,
    };
  };

  // 1. Direct literal match
  const direct = applyLiteral(beforeContent, oldStr, newStr);
  if (direct.ok || direct.reason === 'ambiguous_edit') {
    return direct.ok
      ? { ok: true, content: direct.content, beforeContent, beforeSha256, replacedCount: direct.replacedCount }
      : direct;
  }

  // 2. Fallback: EOL-normalized literal match preserving original CRLF / BOM
  const hadBom = beforeContent.startsWith('\uFEFF');
  const hadCrlf = beforeContent.includes('\r\n');
  const normCur = stripBom(beforeContent).replace(/\r\n/g, '\n');
  const normOld = stripBom(oldStr).replace(/\r\n/g, '\n');
  const normNew = stripBom(newStr).replace(/\r\n/g, '\n');

  const normalized = applyLiteral(normCur, normOld, normNew);
  if (!normalized.ok) {
    return normalized;
  }
  let restored = normalized.content;
  if (hadCrlf) restored = restored.replace(/\n/g, '\r\n');
  if (hadBom && !restored.startsWith('\uFEFF')) restored = `\uFEFF${restored}`;
  return {
    ok: true,
    content: restored,
    beforeContent,
    beforeSha256,
    replacedCount: normalized.replacedCount,
  };
}

/**
 * Parse 1C BSL method boundaries using Cyrillic-safe lookahead (no `\b` after Cyrillic).
 * Includes immediately preceding compiler directives (&НаСервере, &Перед, etc.) in method startLine.
 */
export function parseBslMethods(text) {
  const clean = stripBom(text);
  if (!clean) return [];
  const lines = clean.split(/\r?\n/);
  const methods = [];
  let current = null;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i];

    if (!current) {
      const m = BSL_METHOD_OPEN_RX.exec(raw);
      if (m) {
        let startLine = lineNo;
        let back = i - 1;
        while (back >= 0) {
          const prev = lines[back].trim();
          if (BSL_DIRECTIVE_RX.test(prev)) {
            startLine = back + 1;
            back -= 1;
            continue;
          }
          break;
        }
        const kw = safeStr(m[1]).toLowerCase();
        current = {
          name: safeStr(m[2]),
          kind: (kw === 'функция' || kw === 'function') ? 'function' : 'procedure',
          startLine,
          headerLine: lineNo,
          endLine: lines.length,
        };
      }
    } else if (BSL_METHOD_CLOSE_RX.test(raw)) {
      current.endLine = lineNo;
      methods.push(current);
      current = null;
    }
  }

  if (current) {
    current.endLine = lines.length;
    methods.push(current);
  }
  return methods;
}

/**
 * Parse explicit 1-based line ranges such as "10-25, 40" or [10, 11, 40].
 */
export function parseExplicitLines(linesSpec, maxLine = Infinity) {
  const result = new Set();
  const limit = Number.isFinite(maxLine) && maxLine > 0 ? Math.floor(maxLine) : Infinity;

  const addLine = (n) => {
    if (!Number.isInteger(n) || n < 1 || n > limit) return;
    result.add(n);
  };

  if (Array.isArray(linesSpec)) {
    for (const item of linesSpec) {
      const n = Number(item);
      if (Number.isInteger(n)) addLine(n);
    }
    return result;
  }

  if (typeof linesSpec !== 'string' || !linesSpec.trim()) {
    return result;
  }

  for (const rawPart of linesSpec.split(/[,;]+/)) {
    const part = rawPart.trim();
    if (!part) continue;
    const rangeMatch = /^(\d+)\s*-\s*(\d+)$/.exec(part);
    if (rangeMatch) {
      let a = Number(rangeMatch[1]);
      let b = Number(rangeMatch[2]);
      if (!Number.isSafeInteger(a) || !Number.isSafeInteger(b) || a < 1 || b < 1) continue;
      if (a > b) [a, b] = [b, a];
      const cappedEnd = Math.min(b, limit, a + MAX_EXPLICIT_RANGE_SPAN - 1);
      for (let ln = a; ln <= cappedEnd; ln += 1) {
        result.add(ln);
      }
      continue;
    }
    if (/^\d+$/.test(part)) {
      addLine(Number(part));
    }
  }
  return result;
}

/**
 * Compute 1-based changed line numbers in `afterText` compared to `beforeText`.
 * Uses fast O(N) prefix/suffix trim + bounded DP LCS for multi-hunk accuracy.
 */
export function computeChangedLines(beforeText, afterText) {
  const beforeLines = stripBom(beforeText).split(/\r?\n/);
  const afterLines = stripBom(afterText).split(/\r?\n/);
  const changed = new Set();

  if (afterLines.length === 0) return changed;

  let prefix = 0;
  const minLen = Math.min(beforeLines.length, afterLines.length);
  while (prefix < minLen && beforeLines[prefix] === afterLines[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < (beforeLines.length - prefix)
    && suffix < (afterLines.length - prefix)
    && beforeLines[beforeLines.length - 1 - suffix] === afterLines[afterLines.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const bMid = beforeLines.slice(prefix, beforeLines.length - suffix);
  const aMid = afterLines.slice(prefix, afterLines.length - suffix);

  if (bMid.length === 0 && aMid.length === 0) {
    return changed;
  }

  if (aMid.length === 0) {
    const anchor = Math.max(1, Math.min(afterLines.length, prefix + 1));
    changed.add(anchor);
    return changed;
  }

  if (bMid.length === 0) {
    for (let i = 0; i < aMid.length; i += 1) {
      changed.add(prefix + i + 1);
    }
    return changed;
  }

  if (bMid.length * aMid.length <= MAX_LCS_CELLS) {
    const m = bMid.length;
    const n = aMid.length;
    const cols = n + 1;
    const dp = new Int32Array((m + 1) * cols);

    for (let i = m - 1; i >= 0; i -= 1) {
      const rowOff = i * cols;
      const nextRowOff = (i + 1) * cols;
      for (let j = n - 1; j >= 0; j -= 1) {
        if (bMid[i] === aMid[j]) {
          dp[rowOff + j] = dp[nextRowOff + j + 1] + 1;
        } else {
          const down = dp[nextRowOff + j];
          const right = dp[rowOff + j + 1];
          dp[rowOff + j] = down >= right ? down : right;
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (bMid[i] === aMid[j]) {
        i += 1;
        j += 1;
      } else if (dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)]) {
        const anchor = Math.max(1, Math.min(afterLines.length, prefix + j + 1));
        changed.add(anchor);
        i += 1;
      } else {
        changed.add(prefix + j + 1);
        j += 1;
      }
    }
    while (j < n) {
      changed.add(prefix + j + 1);
      j += 1;
    }
    if (i < m) {
      changed.add(Math.max(1, Math.min(afterLines.length, prefix + j + 1)));
    }
    return changed;
  }

  for (let i = 0; i < aMid.length; i += 1) {
    changed.add(prefix + i + 1);
  }
  return changed;
}

/**
 * Compute BSL change scope (changed lines + touched 1C methods) in O(N + M) time.
 */
export function computeBslChangeScope(beforeText, afterText, rawOptions = {}) {
  const opts = rawOptions && typeof rawOptions === 'object' ? rawOptions : {};
  const mode = opts.mode ?? opts.scope ?? 'method';
  const explicitLines = opts.explicitLines ?? null;

  const cleanAfter = stripBom(afterText);
  const afterLines = cleanAfter ? cleanAfter.split(/\r?\n/) : [];
  const lineCount = afterLines.length;
  const methods = parseBslMethods(cleanAfter);
  const changedLines = (explicitLines !== null && explicitLines !== undefined && explicitLines !== '')
    ? parseExplicitLines(explicitLines, lineCount || Infinity)
    : computeChangedLines(beforeText, cleanAfter);

  const sortedChangedLines = [...changedLines].sort((a, b) => a - b);
  const touchedMethods = [];
  let hasModuleBodyChanges = false;

  let mIdx = 0;
  let lastTouchedMethodIdx = -1;
  for (let cIdx = 0; cIdx < sortedChangedLines.length; cIdx += 1) {
    const ln = sortedChangedLines[cIdx];
    while (mIdx < methods.length && methods[mIdx].endLine < ln) {
      mIdx += 1;
    }
    if (mIdx < methods.length && ln >= methods[mIdx].startLine && ln <= methods[mIdx].endLine) {
      if (lastTouchedMethodIdx !== mIdx) {
        touchedMethods.push(methods[mIdx]);
        lastTouchedMethodIdx = mIdx;
      }
    } else {
      hasModuleBodyChanges = true;
    }
  }

  return {
    mode: mode === 'changed' || mode === 'full' ? mode : 'method',
    changedLines,
    sortedChangedLines,
    methods,
    touchedMethods,
    touchedMethodNames: touchedMethods.map((m) => m.name),
    hasModuleBodyChanges,
    lineCount,
  };
}

/**
 * Returns true if the diagnostic represents a syntax / structural fatal BSL error
 * that must NEVER be hidden by scope filtering.
 */
export function isSyntaxFatalDiagnostic(diag) {
  if (!diag || typeof diag !== 'object') return false;
  const code = (safeStr(diag.code) || safeStr(diag.rule) || safeStr(diag.diagnostic)).trim();
  return SYNTAX_FATAL_CODE_RX.test(code);
}

/**
 * Filter diagnostics into `inScope` vs `legacyOutOfScope` in O(D log(M + C)).
 * ParseError / syntax-fatal diagnostics ALWAYS stay in `inScope`.
 */
export function filterDiagnosticsByScope(diagnostics, scope, rawOptions = {}) {
  const opts = rawOptions && typeof rawOptions === 'object' ? rawOptions : {};
  const mode = opts.mode ?? opts.scope ?? 'method';
  const list = Array.isArray(diagnostics) ? diagnostics.filter((d) => d && typeof d === 'object') : [];
  const effectiveMode = mode === 'full' || mode === 'changed' || mode === 'method' ? mode : 'method';

  if (effectiveMode === 'full' || !scope || !(scope.changedLines instanceof Set)) {
    return {
      inScope: [...list],
      legacyOutOfScope: [],
      outOfScopeCount: 0,
      active: [...list],
      preExisting: [],
      preExistingCount: 0,
    };
  }

  const inScope = [];
  const legacyOutOfScope = [];
  const rawSorted = Array.isArray(scope.sortedChangedLines)
    ? scope.sortedChangedLines
    : [...scope.changedLines];
  const sortedChanged = rawSorted
    .filter((n) => typeof n === 'number' && Number.isFinite(n))
    .sort((a, b) => a - b);
  const touchedMethods = Array.isArray(scope.touchedMethods) ? scope.touchedMethods : [];
  const allMethods = Array.isArray(scope.methods) ? scope.methods : [];

  for (const d of list) {
    if (isSyntaxFatalDiagnostic(d)) {
      inScope.push(d);
      continue;
    }

    const startLn = safeLineNum(d.line ?? d.startLine, 1);
    const endLn = Math.max(startLn, safeLineNum(d.endLine, startLn));

    let matched = false;
    if (effectiveMode === 'changed') {
      matched = hasNumberInRange(sortedChanged, Math.max(1, startLn - 1), endLn + 1);
    } else {
      matched = overlapsAnyMethod(touchedMethods, startLn, endLn)
        || hasNumberInRange(sortedChanged, startLn, endLn);
      if (!matched && scope.hasModuleBodyChanges) {
        if (!overlapsAnyMethod(allMethods, startLn, endLn)) {
          matched = true;
        }
      }
    }

    if (matched) inScope.push(d);
    else legacyOutOfScope.push(d);
  }

  return {
    inScope,
    legacyOutOfScope,
    outOfScopeCount: legacyOutOfScope.length,
    active: inScope,
    preExisting: legacyOutOfScope,
    preExistingCount: legacyOutOfScope.length,
  };
}
