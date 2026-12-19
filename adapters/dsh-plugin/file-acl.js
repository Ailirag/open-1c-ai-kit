import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { chmod, mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
let cachedWinUserSid;

/**
 * Absolute path to a Windows system tool (%SystemRoot%\System32\<exe>).
 * A bare name may resolve to a look-alike earlier in PATH (e.g. MSYS whoami from Git Bash,
 * which does not understand `/user /fo csv`).
 */
export function windowsSystemTool(exe) {
  if (process.platform !== 'win32') return String(exe || '').replace(/\.exe$/i, '');
  const root = process.env.SystemRoot || process.env.windir || '';
  const full = root ? join(root, 'System32', exe) : '';
  return full && existsSync(full) ? full : exe;
}

/**
 * Resolve and cache the current Windows user SID asynchronously so ACL calls never block the event loop.
 */
export async function getCurrentWindowsUserSidAsync() {
  if (process.platform !== 'win32') return '';
  if (cachedWinUserSid !== undefined) return cachedWinUserSid;
  try {
    const { stdout } = await execFileAsync(windowsSystemTool('whoami.exe'), ['/user', '/fo', 'csv', '/nh'], {
      windowsHide: true,
      timeout: 3000,
    });
    const line = String(stdout || '').trim().split(/\r?\n/)[0] || '';
    const match = line.match(/"(S-1-[0-9-]+)"/);
    cachedWinUserSid = match ? match[1] : '';
  } catch {
    cachedWinUserSid = '';
  }
  return cachedWinUserSid;
}

/**
 * Lock a local file (temp 1C params, YAML config, local secrets) to the current OS user only.
 */
export async function lockFileToCurrentUser(filePath) {
  if (!filePath) return;
  if (process.platform !== 'win32') {
    await chmod(filePath, 0o600).catch(() => {});
    return;
  }
  const sid = await getCurrentWindowsUserSidAsync();
  const principal = sid
    ? `*${sid}`
    : `${process.env.USERDOMAIN ? `${process.env.USERDOMAIN}\\` : ''}${process.env.USERNAME || ''}`.trim();
  if (!principal) return;
  try {
    await execFileAsync(windowsSystemTool('icacls.exe'), [
      filePath,
      '/inheritance:r',
      '/grant:r',
      `${principal}:(F)`,
    ], { windowsHide: true, timeout: 3000 });
  } catch {
    // Best-effort hardening on Windows
  }
}

/**
 * TOCTOU-free creation of a user-only file:
 * creates an empty file first, restricts ACL/mode to current OS user, and only then writes content.
 */
export async function writeLockedFile(filePath, content, encoding = 'utf8') {
  if (!filePath) throw new Error('writeLockedFile: filePath is required');
  await mkdir(dirname(filePath), { recursive: true });
  await writeFile(filePath, '', { encoding: 'utf8', mode: 0o600 });
  await lockFileToCurrentUser(filePath);
  if (Buffer.isBuffer(content)) {
    await writeFile(filePath, content, { mode: 0o600 });
  } else {
    await writeFile(filePath, String(content ?? ''), { encoding, mode: 0o600 });
  }
  return filePath;
}
