// Clean-room MIT credential redactor for external MCP tool responses (`tools/post-execute`).
// Masks 1C command-line and connection-string passwords (`/P`, `/UC`, `/ConfigurationRepositoryP`,
// `Pwd=`, `Password=`, `--password`, `--db-pwd`) before tool outputs reach the LLM agent.
const MASK = '***';

// Context indicators that a text fragment is an actual 1C CLI invocation or connection argument list
// (matches standalone /S, /F, /N, /UC flags followed by whitespace/quote/end, never Unix paths like /src/...).
const ONEC_LAUNCH_RX = /(?:^|[\s"'\\,;=[(])(?:(?:1cv8c?(?:\.exe)?|ibcmd(?:\.exe)?)(?=$|[\s"'\\,;=\])]|$)|\b(?:ENTERPRISE|DESIGNER|CREATEINFOBASE)\b|\/(?:IBName|IBConnectionString|TESTCLIENT|TESTMANAGER|ConfigurationRepository[FNPU]|DisableStartup\w*|UsePrivilegedMode|DumpCfg|LoadCfg|LoadConfigFromFiles|DumpConfigToFiles|UpdateDBCfg|CheckConfig)\b|\/(?:S|F|N|WS|WA[+-]?|UC)(?=$|[\s"'])|--(?:db-path|db-server|db-name|db-user|db-pwd|extension)\b)/i;

// Exact 1C CLI token detector for argv arrays (catches `buildConnectionArgs()` output even without exe/mode token).
const ARGV_1C_TOKEN_RX = /^(?:1cv8c?(?:\.exe)?|ibcmd(?:\.exe)?|ENTERPRISE|DESIGNER|CREATEINFOBASE|\/(?:N|S|F|WS|WA[+-]?|UC|P|IBName|IBConnectionString|ConfigurationRepository[FNPU]|DisableStartup\w*|UsePrivilegedMode|DumpCfg|LoadCfg|LoadConfigFromFiles|DumpConfigToFiles|UpdateDBCfg|CheckConfig)|--(?:db-path|db-server|db-name|db-user|db-pwd|user|password|extension)(?:=.*)?)$/i;

// Preceding 1C path-taking flags whose argument can legitimately start with `/p...` on POSIX (e.g. `/F /projects/ib`).
const PATH_ARG_FLAG_RX = /(?:^|[\s"'\\,;=[(])\/(?:F|Out|@|Execute|LoadCfg|DumpCfg|LoadConfigFromFiles|DumpConfigToFiles|LoadExternalDataProcessorOrReportFromFiles|DumpExternalDataProcessorOrReportToFiles|DumpResult)\s*$/i;

// Quoted value (`"..."` with doubled quotes, `\"...\"` inside JSON strings, `'...'`) or unquoted token.
const QUOTED = String.raw`\\"(?:(?!\\").)*\\"|"(?:[^"\r\n]|"")*"|'[^'\r\n]*'`;

// Exact literal 1cv8 CLI switches (no wildcards like `Load\w*` / `Dump\w*` that could misclassify passwords such as `/LoadTest123`).
const KNOWN_1C_SWITCH_NAMES = [
  'N', 'S', 'F', 'P', 'UC', 'WA[+-]?', 'WS', 'L', 'VL', 'O', 'C', 'Z', '@', 'Out',
  'IBName', 'IBConnectionString', 'Execute', 'UsePrivilegedMode', 'Visible', 'ClearCache', 'Debug', 'URL',
  'RunModeOrdinaryApplication', 'RunModeManagedApplication',
  'DisableStartupDialogs', 'DisableStartupMessages',
  'LoadCfg', 'LoadConfigFromFiles', 'LoadExternalDataProcessorOrReportFromFiles',
  'DumpCfg', 'DumpConfigToFiles', 'DumpDBCfgList', 'DumpResult', 'DumpIB', 'DumpExternalDataProcessorOrReportToFiles',
  'UpdateDBCfg', 'CheckConfig', 'CheckModules', 'RollbackCfg', 'ManageCfgSupport', 'RestoreIB', 'CreateInfoBase',
  'TESTCLIENT', 'TESTMANAGER', 'TPort',
  'ConfigurationRepositoryF', 'ConfigurationRepositoryN', 'ConfigurationRepositoryP', 'ConfigurationRepositoryU',
  'ConfigurationRepositoryBindCfg', 'ConfigurationRepositoryUnbindCfg', 'ConfigurationRepositoryUpdateCfg',
  'ConfigurationRepositoryCommitCfg', 'ConfigurationRepositoryLock', 'ConfigurationRepositoryUnlock',
  'ConfigurationRepositoryDumpCfg', 'ConfigurationRepositoryReport',
  'AppAutoCheckVersion', 'AppAutoCheckMode', 'AllowExecuteScheduledJobs',
].join('|');
const KNOWN_1C_SWITCH_RE = new RegExp(`^/(?:${KNOWN_1C_SWITCH_NAMES})$`, 'i');

// 1cv8 slash flags carrying secrets: /P, /UC, /ConfigurationRepositoryP
const SLASH_SECRET_RX = new RegExp(
  String.raw`(^|[\s"'\\,;=[(])(/(?:P|UC|ConfigurationRepositoryP))(?=(?:${QUOTED}|[ \t]|[^\s"']))(?:(${QUOTED})|([ \t]+)(${QUOTED}|(?!(?:\/(?:${KNOWN_1C_SWITCH_NAMES})(?=$|[\s"'=:])))[^\s"']+)|([^\s"']+))`,
  'gim',
);

// ibcmd CLI secret flags: --password=..., --password ..., --db-pwd=..., --db-pwd ...
const IBCMD_SECRET_RX = new RegExp(
  String.raw`(^|[\s"'\\,;=[(])(--(?:password|db-pwd))([ \t]*=[ \t]*|[ \t]+)(${QUOTED}|(?!--[a-z])[^\s"']+)`,
  'gim',
);

// Connection string password pairs: Pwd=..., Password=...
const CONN_PWD_RX = new RegExp(
  String.raw`(\b(?:Pwd|Password)\s*=\s*)(${QUOTED}|[^;\s"']+)`,
  'gi',
);

const QUICK_SECRET_HINT_RX = /\/(?:P|UC|ConfigurationRepositoryP)|\b(?:Pwd|Password)\s*=|--(?:password|db-pwd)/i;

function maskQuoted(value) {
  const m = /^(\\"|"|')/.exec(value);
  if (!m) return MASK;
  return value.length <= m[1].length * 2 ? value : `${m[1]}${MASK}${m[1]}`;
}

function maskText(text, launchContext) {
  let out = text.replace(CONN_PWD_RX, (_m, head, value) => `${head}${maskQuoted(value)}`);
  out = out.replace(IBCMD_SECRET_RX, (_m, lead, flag, sep, value) => `${lead}${flag}${sep}${maskQuoted(value)}`);
  if (launchContext || ONEC_LAUNCH_RX.test(out)) {
    out = out.replace(SLASH_SECRET_RX, (full, lead, flag, quoted, gap, spaced, joined, offset, str) => {
      if (quoted !== undefined) return `${lead}${flag}${maskQuoted(quoted)}`;
      if (joined !== undefined) {
        // Preserve Unix filesystem paths such as `/projects/release/build.cf` (or `/F /Projects/ib`),
        // while masking slash-prefixed passwords joined directly to `/P` (e.g. `/P/Secret123` or `/p/Secret123`).
        const prefix = str.slice(0, offset + lead.length);
        const looksLikeUnixPath = (PATH_ARG_FLAG_RX.test(prefix) && joined.includes('/'))
          || (flag === '/p' && /^[a-z0-9_.-]+\//i.test(joined));
        if (looksLikeUnixPath) return full;
        return `${lead}${flag}${MASK}`;
      }
      return `${lead}${flag}${gap}${maskQuoted(spaced)}`;
    });
  }
  return out;
}

/**
 * Redacts 1C secrets from plain text or JSON-encoded text strings.
 * @param {unknown} input
 * @returns {string}
 */
export function redactOnecSecretsInText(input) {
  const text = String(input ?? '');
  if (!QUICK_SECRET_HINT_RX.test(text)) return text;
  if (/^\s*[[{]/.test(text)) {
    try {
      const parsed = JSON.parse(text);
      const clean = redactOnecSecrets(parsed);
      return clean === parsed ? text : JSON.stringify(clean, null, /\n/.test(text.trim()) ? 2 : undefined);
    } catch { /* not valid JSON — redact as plain text */ }
  }
  return maskText(text, false);
}

/**
 * Recursively redacts 1C secrets in strings, argv arrays, and objects.
 * Returns the original reference unchanged when nothing needed masking.
 * @param {any} value
 * @returns {any}
 */
export function redactOnecSecrets(value) {
  if (typeof value === 'string') return redactOnecSecretsInText(value);
  if (Array.isArray(value)) {
    const isArgv = value.some((v) => typeof v === 'string' && (ARGV_1C_TOKEN_RX.test(v.trim()) || ONEC_LAUNCH_RX.test(v)));
    let changed = false;
    const out = value.map((item, i) => {
      let next;
      if (typeof item === 'string' && isArgv) {
        const prev = i > 0 ? String(value[i - 1]).trim() : '';
        const afterSlashFlag = /^\/(?:P|UC|ConfigurationRepositoryP)$/i.test(prev);
        const afterIbcmdFlag = /^--(?:password|db-pwd)$/i.test(prev);
        const afterPathFlag = PATH_ARG_FLAG_RX.test(prev);
        if (afterSlashFlag && item && !KNOWN_1C_SWITCH_RE.test(item.trim())) {
          next = MASK;
        } else if (afterIbcmdFlag && item && !/^--[a-z]/i.test(item)) {
          next = MASK;
        } else if (afterPathFlag) {
          next = item;
        } else {
          next = maskText(item, true);
        }
      } else {
        next = redactOnecSecrets(item);
      }
      if (next !== item) changed = true;
      return next;
    });
    return changed ? out : value;
  }
  if (value && typeof value === 'object') {
    let changed = false;
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      // Preserve base64 image payloads untouched.
      out[key] = key === 'data' && value.type === 'image' ? item : redactOnecSecrets(item);
      if (out[key] !== item) changed = true;
    }
    return changed ? out : value;
  }
  return value;
}

// Source-code and docs search MCP servers return BSL code snippets where `"/P" + Пароль` is source code.
const SOURCE_CODE_SERVERS_RX = /^mcp__(?:onec[-_]lite|onec[-_]bsl|its)(?:[-_]|$)/i;

export function isRedactableMcpTool(toolName) {
  const name = String(toolName || '');
  return /^mcp__/i.test(name) && !SOURCE_CODE_SERVERS_RX.test(name);
}

function hasNonEmptyContent(content) {
  if (content === undefined || content === null) return false;
  if (typeof content === 'string') return content.length > 0;
  if (Array.isArray(content)) return content.length > 0;
  return true;
}

/**
 * Applies secret redaction to a DSH `tools/post-execute` decision while preserving error messages.
 * @param {any} decision
 * @param {any} result
 * @returns {any}
 */
export function redactPostDecision(decision, result) {
  if (!decision) return decision;
  if (decision.kind === 'block') {
    const feedback = redactOnecSecrets(decision.feedback);
    return feedback === decision.feedback ? decision : { ...decision, feedback };
  }
  if (decision.kind !== 'accept') return decision;
  if (Object.hasOwn(decision, 'value')) {
    const value = redactOnecSecrets(decision.value);
    return value === decision.value ? decision : { ...decision, value };
  }
  const shown = decision.content !== undefined ? decision.content : result?.content;
  const content = redactOnecSecrets(shown);
  if (result?.isError) {
    const rawMsg = String(result.error?.message || '');
    const cleanMsg = redactOnecSecretsInText(rawMsg);
    const valueChanged = result && Object.hasOwn(result, 'value') && redactOnecSecrets(result.value) !== result.value;
    if (content === shown && cleanMsg === rawMsg && !valueChanged) return decision;
    const feedback = hasNonEmptyContent(content) ? content : (cleanMsg || 'Ошибка выполнения MCP-инструмента (секреты скрыты)');
    return {
      kind: 'block',
      feedback,
      ...(decision.additionalContexts ? { additionalContexts: decision.additionalContexts } : {}),
    };
  }
  const hasMedia = Array.isArray(shown) && shown.some((b) => b?.type !== 'text');
  if (!hasMedia && decision.content === undefined && result && Object.hasOwn(result, 'value')) {
    const value = redactOnecSecrets(result.value);
    if (value !== result.value) return { ...decision, value };
  }
  return content === shown ? decision : { ...decision, content };
}

/**
 * Installs `tools/post-execute` middleware (prepended) to redact 1C secrets from MCP tool outputs.
 * @param {any} ctx
 * @param {{ log?: ((msg: string) => void) | null }} [opts]
 * @returns {{ dispose(): void }}
 */
export function installMcpSecretRedactor(ctx, { log = null } = {}) {
  if (typeof ctx?.on !== 'function') return { dispose() {} };
  const handler = async (exec, result, next) => {
    const decision = await next();
    if (!isRedactableMcpTool(exec?.name)) return decision;
    const clean = redactPostDecision(decision, result);
    if (clean !== decision) log?.(`@open-1c-ai/dsh-kit-manager: redacted 1C secrets in ${exec.name} response`);
    return clean;
  };
  const dispose = ctx.on('tools/post-execute', handler, { prepend: true });
  return { dispose() { if (typeof dispose === 'function') dispose(); } };
}
