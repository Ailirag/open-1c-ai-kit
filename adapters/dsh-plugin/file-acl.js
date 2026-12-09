import { execFile } from 'node:child_process';
import { chmod, mkdir, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
let cachedWinUserSid;

/**
 * Resolve and cache the current Windows user SID asynchronously so ACL calls never block the event loop.
 */
export async function getCurrentWindowsUserSidAsync() {
  if (process.platform !== 'win32') return '';
  if (cachedWinUserSid !== undefined) return cachedWinUserSid;
  try {
    const { stdout } = await execFileAsync('whoami', ['/user', '/fo', 'csv', '/nh'], {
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
    await execFileAsync('icacls.exe', [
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
