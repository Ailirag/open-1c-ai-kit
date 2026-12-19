// Clean-room MIT Windows network workspace (SMB/UNC/mapped drive) sandbox ACL guard for DeepSeek Harness.
// Prevents the agent from looping on `diagnose-windows-sandbox-acl` when the workspace resides on an SMB/DFS share
// where Windows `SetNamedSecurityInfoW` cannot set a Low integrity label without `WRITE_OWNER`.
import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { isAbsolute, win32 as pathWin32 } from 'node:path';
import { promisify } from 'node:util';

import { windowsSystemTool } from './file-acl.js';

const execFileAsync = promisify(execFile);

export const ACL_DIAGNOSIS_SKILL = 'diagnose-windows-sandbox-acl';
const SHELL_TOOL_NAMES = new Set(['pwsh', 'powershell', 'bash', 'sh', 'shell', 'exec', 'run_command']);
const SKILL_TOOL_NAMES = new Set(['skill', 'load_skill']);
const CONTEXT_SOURCE = 'plugin:open-1c-ai-kit:network-workspace-acl';

/** Matches UNC paths: `\\server\share`, `//server/share`, `\\?\UNC\server\share`. */
export function isUncPath(p = '') {
  const s = String(p || '').trim();
  return /^\\\\\?\\UNC\\/i.test(s) || /^(\\\\|\/\/)(?![?.][\\/])[^\\/]+[\\/]/.test(s);
}

/** Extracts Windows drive letter (without colon) or `''`. */
export function driveLetterOf(p = '') {
  const m = /^(?:\\\\\?\\)?([a-zA-Z]):/.exec(String(p || '').trim());
  return m ? m[1].toUpperCase() : '';
}

const driveTypeCache = new Map();

/**
 * Probes Windows drive type via `[System.IO.DriveInfo]` (`'Network'`, `'Fixed'`, etc.).
 * Enum name is locale-independent unlike `fsutil` / `net use`.
 */
export async function probeWindowsDriveType(letter) {
  const key = String(letter || '').toUpperCase();
  if (!/^[A-Z]$/.test(key)) return '';
  if (driveTypeCache.has(key)) return driveTypeCache.get(key);
  let type = '';
  try {
    const { stdout } = await execFileAsync(
      windowsSystemTool('WindowsPowerShell\\v1.0\\powershell.exe'),
      ['-NoProfile', '-NonInteractive', '-Command', `[System.IO.DriveInfo]::new('${key}').DriveType.ToString()`],
      { windowsHide: true, timeout: 5000 },
    );
    type = String(stdout || '').trim();
  } catch {
    type = '';
  }
  driveTypeCache.set(key, type);
  return type;
}

/**
 * Checks whether a path resides on a network share (UNC or mapped network drive letter).
 */
export async function isNetworkPath(p, { platform = process.platform, driveTypeProbe = probeWindowsDriveType } = {}) {
  if (!p) return false;
  if (isUncPath(p)) return true;
  if (platform !== 'win32') return false;
  const letter = driveLetterOf(p);
  if (!letter || letter === 'C') return false;
  try {
    return String(await driveTypeProbe(letter)).toLowerCase() === 'network';
  } catch {
    return false;
  }
}

/** Extracts `-Path` and `-AllowRoot` arguments from a `diagnose-windows-sandbox-acl` command line. */
export function parseAclDiagnosisCommand(command = '') {
  const text = String(command || '');
  if (!text.toLowerCase().includes(ACL_DIAGNOSIS_SKILL)) return null;
  const valueOf = (name) => {
    const rx = new RegExp(`-${name}\\s*(?::\\s*)?(?:'((?:[^']|'')*)'|"([^"]*)"|([^\\s'"]+))`, 'i');
    const m = rx.exec(text);
    if (!m) return '';
    return m[1] !== undefined ? m[1].replace(/''/g, "'") : (m[2] ?? m[3] ?? '');
  };
  return { path: valueOf('Path'), allowRoot: valueOf('AllowRoot') };
}

/** Flattens a tool result (`content`, `value`, `error`) into a searchable string. */
export function toolResultText(result, maxChars = 20000) {
  if (!result) return '';
  if (typeof result === 'string') return result.slice(0, maxChars);
  const parts = [];
  const content = Array.isArray(result.content) ? result.content : [];
  for (const block of content) {
    if (typeof block === 'string') parts.push(block);
    else if (typeof block?.text === 'string') parts.push(block.text);
  }
  if (result.error?.message) parts.push(String(result.error.message));
  if (result.value !== undefined) {
    try { parts.push(typeof result.value === 'string' ? result.value : JSON.stringify(result.value)); } catch { /* ignore */ }
  }
  return parts.join('\n').slice(0, maxChars);
}

/** Detects Windows sandbox ACL grant failure (`SetNamedSecurityInfoW` / `grantWrite` with Win32 error 5). */
export function isSandboxGrantFailure(text = '') {
  const s = String(text || '');
  if (!/SetNamedSecurityInfoW|grantWrite/i.test(s)) return false;
  return /Win32\s*(?:error\s*|code\s*)?5\b|\(5\)|ERROR_ACCESS_DENIED|access is denied|отказано в доступе|\bcode\s*5\b/i.test(s);
}

/** Detects contradictory ACL script output where `writeOwner=false` is reported as "no missing WRITE_OWNER". */
export function isContradictoryAclSkip(text = '') {
  const s = String(text || '');
  const missingOwner = /"?writeOwner"?\s*[:=]\s*"?false/i.test(s) || /WRITE_OWNER=False/i.test(s);
  return missingOwner && /no missing WRITE_DAC or WRITE_OWNER was observed/i.test(s);
}

/** Extracts the first UNC path mentioned in an error message. */
export function extractUncPath(text = '') {
  const m = /(\\\\\?\\UNC\\[^\s)'"]+|\\\\[^\\\s)'"]+\\[^)'"\r\n]+?)(?=[)'"\r\n]|$)/.exec(String(text || ''));
  return m ? m[1].trim() : '';
}

export function buildNetworkWorkspaceAdvice({ path = '', reason = 'grant' } = {}) {
  const where = path ? `«${path}»` : 'рабочая папка сессии';
  const head = {
    grant: `[Сетевая рабочая папка] Песочница DSH не смогла выдать права на ${where}: это сетевая папка.`,
    diagnosis: `[Сетевая рабочая папка] Запуск diagnose-windows-sandbox-acl для ${where} остановлен плагином: это сетевая папка.`,
    contradiction: `[Сетевая рабочая папка] Отчёт diagnose-windows-sandbox-acl противоречив: он показал writeOwner=false, но пропустил исправление. Это известное ограничение на сетевых папках, отчёту «прав хватает» не доверяй.`,
    skill: `[Сетевая рабочая папка] ${where} — сетевая папка, навык diagnose-windows-sandbox-acl здесь не поможет.`,
  }[reason] || '';
  return [
    head,
    'Причина: перед запуском pwsh песочница ставит на папку метку целостности (Low IL), для чего нужно право WRITE_OWNER, а файловый сервер SMB/DFS его обычному пользователю не выдаёт. Скрипт diagnose-windows-sandbox-acl это не исправит.',
    'Не запускай diagnose-windows-sandbox-acl и не меняй права на сетевой папке. Предложи пользователю один из вариантов:',
    '1) временно переключить эту сессию в режим «полный доступ» (full access) — тогда pwsh запустится без песочницы;',
    '2) скопировать нужные файлы в локальную папку и открыть новую сессию в ней (изменения потом вернуть вручную);',
    '3) открыть проект с локального диска.',
    'Для чтения файлов на сетевой папке можно пользоваться встроенными инструментами чтения файлов: им песочница не нужна.',
  ].join('\n');
}

function makeUserTextMessage(text) {
  return { id: randomUUID(), role: 'user', content: [{ type: 'text', text }], source: { kind: CONTEXT_SOURCE } };
}

function sessionIdOf(exec) {
  return String(exec?.agent?.session?.id || exec?.agent?.sessionId || exec?.sessionId || 'default');
}

/**
 * Installs `tools/pre-execute` and `tools/post-execute` guards for Windows network workspaces.
 */
export function installNetworkWorkspaceAclGuard(ctx, {
  isEnabled = () => true,
  resolveWorkspaceRoot = null,
  platform = process.platform,
  driveTypeProbe = probeWindowsDriveType,
  log = null,
} = {}) {
  const cleanups = [];
  const notified = new Map();
  const netOpts = { platform, driveTypeProbe };
  const enabled = () => {
    if (platform !== 'win32') return false;
    try { return isEnabled() !== false; } catch { return true; }
  };
  const workspaceOf = (exec) => {
    const sessionId = sessionIdOf(exec);
    const direct = String(exec?.agent?.cwd || exec?.agent?.workspace?.root || '').trim();
    if (direct) return direct;
    if (typeof resolveWorkspaceRoot !== 'function') return '';
    try { return String(resolveWorkspaceRoot({ sessionId, agent: exec?.agent || null }) || '').trim(); } catch { return ''; }
  };
  const firstTime = (sessionId, kind) => {
    let kinds = notified.get(sessionId);
    if (!kinds) { kinds = new Set(); notified.set(sessionId, kinds); }
    if (kinds.has(kind)) return false;
    kinds.add(kind);
    return true;
  };
  const on = (name, handler, opts) => {
    if (typeof ctx?.on !== 'function') return;
    let dispose;
    try { dispose = opts ? ctx.on(name, handler, opts) : ctx.on(name, handler); } catch { dispose = ctx.on(name, handler); }
    if (typeof dispose === 'function') cleanups.push(dispose);
  };

  on('tools/pre-execute', async (exec, next) => {
    if (!enabled()) return next();
    const toolName = String(exec?.name || '').toLowerCase();
    if (!SHELL_TOOL_NAMES.has(toolName)) return next();
    const args = exec?.arguments || {};
    const parsed = parseAclDiagnosisCommand(args.command || args.cmd || args.script || '');
    if (!parsed) return next();
    const workspace = workspaceOf(exec);
    const candidates = [parsed.path, parsed.allowRoot, parsed.path || parsed.allowRoot ? '' : workspace].filter(Boolean);
    let networkPath = '';
    for (const candidate of candidates) {
      const abs = isAbsolute(candidate) || pathWin32.isAbsolute(candidate) || !workspace ? candidate : pathWin32.resolve(workspace, candidate);
      if (await isNetworkPath(abs, netOpts)) { networkPath = candidate; break; }
    }
    if (!networkPath) return next();
    log?.(`@open-1c-ai/dsh-kit-manager: diagnose-windows-sandbox-acl for network path ${networkPath} blocked`);
    return { kind: 'deny', reason: buildNetworkWorkspaceAdvice({ path: networkPath, reason: 'diagnosis' }) };
  }, { prepend: true });

  on('tools/post-execute', async (exec, result, next) => {
    const decision = await next();
    if (!enabled() || !decision || decision.kind !== 'accept') return decision;
    const sessionId = sessionIdOf(exec);
    const toolName = String(exec?.name || '').toLowerCase();
    const args = exec?.arguments || {};
    const extra = [];
    try {
      if (SKILL_TOOL_NAMES.has(toolName) && String(args.name || args.skill || '') === ACL_DIAGNOSIS_SKILL) {
        const workspace = workspaceOf(exec);
        if (workspace && await isNetworkPath(workspace, netOpts) && firstTime(sessionId, 'skill')) {
          extra.push(buildNetworkWorkspaceAdvice({ path: workspace, reason: 'skill' }));
        }
      } else {
        const text = toolResultText(result);
        if (isContradictoryAclSkip(text)) {
          if (firstTime(sessionId, 'contradiction')) extra.push(buildNetworkWorkspaceAdvice({ path: extractUncPath(text), reason: 'contradiction' }));
        } else if (isSandboxGrantFailure(text)) {
          const failedPath = extractUncPath(text);
          const workspace = workspaceOf(exec);
          const target = failedPath || workspace;
          if (target && await isNetworkPath(target, netOpts) && firstTime(sessionId, 'grant')) {
            extra.push(buildNetworkWorkspaceAdvice({ path: target, reason: 'grant' }));
          }
        }
      }
    } catch {
      // advisory hint is non-fatal
    }
    if (extra.length === 0) return decision;
    return {
      ...decision,
      additionalContexts: [...(decision.additionalContexts || []), ...extra.map(makeUserTextMessage)],
    };
  });

  const forget = (session) => notified.delete(String(session?.id || session || ''));
  on('session/closed', forget);
  on('session/deleted', forget);

  return {
    dispose() {
      while (cleanups.length > 0) {
        try { cleanups.pop()(); } catch { /* ignore */ }
      }
      notified.clear();
    },
  };
}
