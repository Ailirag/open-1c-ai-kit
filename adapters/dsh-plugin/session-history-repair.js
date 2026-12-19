// Clean-room MIT read-only diagnostic and opt-in backup-protected repair utility for DSH session JSONL[.zstd] logs.
// Repairs message events that lack a required non-empty `id` without touching unrelated events or frames.
// Never monkey-patches DSH core prototypes automatically.
import { randomUUID } from 'node:crypto';
import { copyFile, mkdir, readdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { basename, join } from 'node:path';
import * as zlib from 'node:zlib';

/** Session event types whose message requires a non-empty `id`. */
export const MESSAGE_EVENT_TYPES = new Set([
  'developer/message',
  'system/message',
  'user/message',
  'assistant/message',
  'tool/result',
]);

export const REPAIRED_ID_PREFIX = 'onec-repaired-';
const ZSTD_MAGIC = 0xfd2fb528;
const SESSION_LOG_RX = /^session(?:\.v\d+)?\.jsonl(?:\.zstd)?$/;

const isPlainObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);
const defaultMakeId = () => `${REPAIRED_ID_PREFIX}${randomUUID()}`;

function messageOf(type, data) {
  if (!isPlainObject(data)) return undefined;
  return type === 'user/message' ? data : data.message;
}

/** True when event is a message event whose message object has a missing or empty `id`. */
export function needsMessageId(type, data) {
  if (!MESSAGE_EVENT_TYPES.has(type)) return false;
  const message = messageOf(type, data);
  return isPlainObject(message) && (typeof message.id !== 'string' || message.id === '');
}

/** Returns a new event data object with an assigned `id` (never mutates input). */
export function withMessageId(type, data, makeId = defaultMakeId) {
  if (!needsMessageId(type, data)) return data;
  if (type === 'user/message') return { ...data, id: makeId() };
  return { ...data, message: { ...data.message, id: makeId() } };
}

/**
 * Scans Zstandard frame boundaries without decompressing.
 * A truncated trailing frame is returned as `tornStart` and preserved untouched.
 */
export function scanZstdFrames(buffer) {
  const frames = [];
  let offset = 0;
  while (offset < buffer.length) {
    const start = offset;
    if (buffer.length - offset < 5) return { frames, tornStart: start };
    if (buffer.readUInt32LE(offset) !== ZSTD_MAGIC) throw new Error(`неверная сигнатура кадра Zstandard на байте ${offset}`);
    offset += 4;
    const descriptor = buffer.readUInt8(offset);
    offset += 1;
    if ((descriptor & 24) !== 0) throw new Error(`зарезервированный бит заголовка кадра на байте ${offset - 1}`);
    const contentSizeFlag = descriptor >>> 6;
    const singleSegment = (descriptor & 32) !== 0;
    const checksum = (descriptor & 4) !== 0;
    const dictionaryFlag = descriptor & 3;
    const dictionaryBytes = dictionaryFlag === 3 ? 4 : dictionaryFlag;
    const contentSizeBytes = contentSizeFlag === 0 ? (singleSegment ? 1 : 0) : 1 << contentSizeFlag;
    const headerBytes = (singleSegment ? 0 : 1) + dictionaryBytes + contentSizeBytes;
    if (buffer.length - offset < headerBytes) return { frames, tornStart: start };
    offset += headerBytes;
    for (;;) {
      if (buffer.length - offset < 3) return { frames, tornStart: start };
      const blockHeader = buffer.readUIntLE(offset, 3);
      offset += 3;
      const blockType = (blockHeader >>> 1) & 3;
      if (blockType === 3) throw new Error(`зарезервированный тип блока на байте ${offset - 3}`);
      const payload = blockType === 1 ? 1 : blockHeader >>> 3;
      if (buffer.length - offset < payload) return { frames, tornStart: start };
      offset += payload;
      if ((blockHeader & 1) !== 0) break;
    }
    if (checksum) {
      if (buffer.length - offset < 4) return { frames, tornStart: start };
      offset += 4;
    }
    frames.push({ start, end: offset });
  }
  return { frames };
}

/** Repairs JSONL text by adding missing `id` only to affected message event lines. */
export function repairJsonlText(text, makeId = defaultMakeId) {
  const repaired = [];
  const parts = text.split(/(\r?\n)/);
  for (let i = 0; i < parts.length; i += 2) {
    const line = parts[i];
    if (!line || (!line.includes('/message') && !line.includes('tool/result'))) continue;
    let event;
    try { event = JSON.parse(line); } catch { continue; }
    if (!isPlainObject(event) || !needsMessageId(event.type, event.data)) continue;
    const data = withMessageId(event.type, event.data, makeId);
    parts[i] = JSON.stringify({ ...event, data });
    repaired.push({ seq: event.seq, type: event.type, id: messageOf(event.type, data).id });
  }
  return { text: repaired.length ? parts.join('') : text, repaired };
}

function compressFrame(plain) {
  if (typeof zlib.zstdCompressSync !== 'function') {
    throw new Error('Node.js runtime does not support native zlib.zstdCompressSync (requires Node 22.15+/24+).');
  }
  const flag = zlib.constants?.ZSTD_c_checksumFlag;
  return flag !== undefined
    ? zlib.zstdCompressSync(plain, { params: { [flag]: 1 } })
    : zlib.zstdCompressSync(plain);
}

/** Repairs a single session log buffer (plain JSONL or Zstandard-framed JSONL), leaving healthy frames untouched. */
export function repairSessionLogBuffer(buffer, { compressed = false, makeId = defaultMakeId } = {}) {
  if (!compressed) {
    const { text, repaired } = repairJsonlText(buffer.toString('utf8'), makeId);
    return { buffer: repaired.length ? Buffer.from(text, 'utf8') : buffer, repaired };
  }
  if (typeof zlib.zstdDecompressSync !== 'function') {
    throw new Error('Node.js runtime does not support native zlib.zstdDecompressSync (requires Node 22.15+/24+).');
  }
  const { frames, tornStart } = scanZstdFrames(buffer);
  const out = [];
  const repaired = [];
  for (const { start, end } of frames) {
    const frame = buffer.subarray(start, end);
    const plain = zlib.zstdDecompressSync(frame).toString('utf8');
    const fixed = repairJsonlText(plain, makeId);
    if (fixed.repaired.length === 0) {
      out.push(frame);
      continue;
    }
    repaired.push(...fixed.repaired);
    out.push(compressFrame(Buffer.from(fixed.text, 'utf8')));
  }
  if (tornStart !== undefined) out.push(buffer.subarray(tornStart));
  return { buffer: repaired.length ? Buffer.concat(out) : buffer, repaired };
}

/**
 * Inspects or repairs a single session log file with optional backup, atomic temp rename,
 * and concurrent-modification detection. Defaults to `dryRun: true` (read-only).
 */
export async function repairSessionLogFile(file, { backupDir = '', dryRun = true, minIdleMs = 0, now = Date.now(), makeId } = {}) {
  const before = await stat(file);
  const original = await readFile(file);
  const { buffer, repaired } = repairSessionLogBuffer(original, { compressed: file.endsWith('.zstd'), makeId });
  if (repaired.length === 0) return { file, status: 'ok', repaired };
  if (dryRun) return { file, status: 'needs-repair', repaired };
  if (minIdleMs > 0 && now - before.mtimeMs < minIdleMs) return { file, status: 'skipped-recently-modified', repaired: [] };
  let backup = '';
  if (backupDir) {
    const sessionDir = basename(join(file, '..'));
    const dir = join(backupDir, sessionDir);
    await mkdir(dir, { recursive: true });
    backup = join(dir, `${basename(file)}.${new Date(now).toISOString().replace(/[:.]/g, '-')}.bak`);
    await copyFile(file, backup);
  }
  const tmp = `${file}.onec-repair-tmp`;
  await writeFile(tmp, buffer);
  const after = await stat(file);
  if (after.size !== before.size || after.mtimeMs !== before.mtimeMs) {
    await rm(tmp, { force: true });
    return { file, status: 'skipped-changed-during-repair', repaired: [], ...(backup ? { backup } : {}) };
  }
  await rename(tmp, file);
  return { file, status: 'repaired', repaired, ...(backup ? { backup } : {}) };
}

async function listSessionLogs(root) {
  const files = [];
  const walk = async (dir, depth) => {
    let entries;
    try { entries = await readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (depth < 3) await walk(full, depth + 1);
      } else if (entry.isFile() && SESSION_LOG_RX.test(entry.name)) {
        files.push(full);
      }
    }
  };
  await walk(root, 0);
  return files.sort();
}

/**
 * Scans session logs under `root`. Defaults to read-only `dryRun: true`; pass `dryRun: false`
 * with `backupDir` to apply backup-protected repairs explicitly.
 */
export async function repairSessionHistories({ root, backupDir = '', sessionId = '', dryRun = true, minIdleMs = 0, makeId } = {}) {
  const result = { ok: true, root: String(root || ''), dryRun: Boolean(dryRun), scanned: 0, repaired: [], needsRepair: [], skipped: [], errors: [] };
  if (!root) return { ...result, ok: false, error: 'Не найден каталог сессий DSH.' };
  for (const file of await listSessionLogs(root)) {
    if (sessionId && !file.includes(sessionId)) continue;
    result.scanned += 1;
    try {
      const res = await repairSessionLogFile(file, { backupDir, dryRun, minIdleMs, makeId });
      const entry = {
        file,
        events: res.repaired.map(({ seq, type }) => ({ seq, type })),
        ...(res.backup ? { backup: res.backup } : {}),
      };
      if (res.status === 'repaired') result.repaired.push(entry);
      else if (res.status === 'needs-repair') result.needsRepair.push(entry);
      else if (res.status.startsWith('skipped')) result.skipped.push({ file, reason: res.status });
    } catch (err) {
      result.errors.push({ file, error: String(err?.message || err) });
    }
  }
  if (result.errors.length) result.ok = false;
  return result;
}
