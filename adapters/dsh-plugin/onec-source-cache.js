// Clean-room MIT 1C source snapshot cache & clickable 1C code links prompt section for DSH.
//
// DSH opens Markdown file links locally on the host where the session runs. Remote `onec_lite`
// server paths (e.g. `/repos/.../src/CommonModules/...`) cannot be opened directly from chat.
// This module downloads the whole module via `read_module`/`read_file` into a content-addressed
// local cache `<cacheDir>/<workspace>/<source>/<hash12>/<rel_path>` so chat links stay clickable
// and stable across revisions, with Windows NTFS reserved-name escaping, MAX_PATH folding,
// atomic writes with antivirus rename-retry, and size/age pruning.

import { createHash, randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';

export const CODE_LINKS_SECTION_NAME = 'open-1c:1c-code-links';
/** Immediately after DSH built-in deliverable-file-references (9000), before structured output (9900). */
export const CODE_LINKS_SECTION_ORDER = 9050;

export const CODE_LINKS_PROMPT = [
  '1C code links (applies when the workspace holds 1C configuration sources, *.bsl):',
  '- Every 1C module file has a generic name (Module.bsl, ObjectModule.bsl, ManagerModule.bsl, RecordSetModule.bsl, CommandModule.bsl); only the object folder tells them apart. A link target must be the full path to that file, e.g. <src/CommonModules/ИнтеграцияОбмен/Ext/Module.bsl#L120>, <src/Catalogs/Номенклатура/Ext/ObjectModule.bsl#L10>, <src/Documents/ЗаказКлиента/Forms/ФормаДокумента/Ext/Form/Module.bsl#L5>.',
  '- Copy the path from grep/read/glob output of this session. Never assemble it from the module name or reuse the path of another link; check that the object folder in the path matches the label.',
  '- Line anchors in the target: only #L24 or #L24-L30 (ASCII hyphen). Never put :24, an en dash or the label text into the target.',
  '- Label: object or module name plus lines, e.g. [ИнтеграцияОбмен:120](<…/Module.bsl#L120>). A line range of the same module still needs its own full target: [ИнтеграцияОбмен:120–135](<…/Module.bsl#L120-L135>); never link a bare line number.',
  '- If the exact path is unknown, find it first or write the name as plain text without a link.',
  '- Paths returned by remote MCP onec_lite (mcp__onec_lite__* / mcp__onec-lite__*, e.g. /repos/<project>/src/...) live on the onec_lite server; the chat cannot open them. Never use them as link targets. If the tool `onec_source_snapshot` is available, call it once per module with the workspace and the path from the onec_lite result, then link the returned local path with #L anchors (line numbers match onec_lite). Without that tool: if a local 1C export holds the same object, link that local file after checking its lines; otherwise write the module name and lines as plain text, e.g. `ИнтеграцияОбмен:120` (onec_lite).',
].join('\n');

export const SNAPSHOT_DEFAULTS = Object.freeze({
  freshMs: 30 * 60 * 1000,
  maxAgeMs: 7 * 24 * 60 * 60 * 1000,
  maxTotalBytes: 200 * 1024 * 1024,
  cleanupEveryMs: 60 * 60 * 1000,
  pageLines: 20000,
  maxPages: 50,
  maxPathLength: 240,
});

const SAFE_SEGMENT = /^[\p{L}\p{N}_.\- ]+$/u;
const ALLOWED_EXT = /\.(bsl|xml|txt|md|json|os)$/i;
const WIN_RESERVED = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i;

/** Validate and normalize a relative path inside an onec_lite source root. */
export function normalizeRelPath(raw) {
  const str = String(raw || '').trim().replace(/\\/g, '/').replace(/^\/+/, '');
  if (!str) return { ok: false, error: 'Пустой путь к файлу.' };
  if (isAbsolute(str) || /^[a-z]:/i.test(str)) {
    return { ok: false, error: 'Нужен путь относительно корня источника onec_lite, а не абсолютный.' };
  }
  const parts = str.split('/');
  for (const p of parts) {
    if (!p || p === '.' || p === '..' || !SAFE_SEGMENT.test(p)) {
      return { ok: false, error: `Недопустимый сегмент пути: «${p}».` };
    }
  }
  if (!ALLOWED_EXT.test(str)) {
    return { ok: false, error: 'Поддерживаются только текстовые исходники (.bsl, .xml, .txt, .md, .json, .os).' };
  }
  return { ok: true, relPath: parts.join('/') };
}

/** Escape Windows NTFS reserved device names and trailing dots/spaces for local filesystem storage. */
export function toFsSegment(seg) {
  let s = String(seg);
  if (WIN_RESERVED.test(s)) {
    const dot = s.indexOf('.');
    s = dot === -1 ? `${s}_` : `${s.slice(0, dot)}_${s.slice(dot)}`;
  }
  if (/[. ]$/.test(s)) s = `${s}_`;
  return s;
}

/** Returns true if `target` is strictly inside `root` (including Windows drive roots like `C:\`). */
export function isInside(root, target) {
  const rel = relative(resolve(root), resolve(target));
  return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel);
}

function safeName(raw, fallback) {
  const s = String(raw || '').trim();
  return s && SAFE_SEGMENT.test(s) && s !== '.' && s !== '..' ? s : fallback;
}

const cacheLocks = new Map();
export function withCacheLock(cacheDir, fn) {
  const key = resolve(cacheDir).toLowerCase();
  const prev = cacheLocks.get(key) || Promise.resolve();
  const run = prev.then(fn, fn);
  const tail = run.catch(() => {});
  cacheLocks.set(key, tail);
  tail.then(() => { if (cacheLocks.get(key) === tail) cacheLocks.delete(key); });
  return run;
}

function uniqueTmp(filePath) {
  return `${filePath}.${process.pid}.${Date.now().toString(36)}.${randomBytes(4).toString('hex')}.tmp`;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function renameRetry(from, to, attempts = 6) {
  for (let i = 0; ; i += 1) {
    try {
      await rename(from, to);
      return;
    } catch (err) {
      if (i >= attempts - 1 || !['EPERM', 'EBUSY', 'EACCES'].includes(err?.code)) throw err;
      await sleep(40 * (i + 1));
    }
  }
}

async function writeAtomic(filePath, data) {
  await mkdir(dirname(filePath), { recursive: true });
  const tmp = uniqueTmp(filePath);
  try {
    await writeFile(tmp, data, 'utf8');
    await renameRetry(tmp, filePath);
  } catch (err) {
    await rm(tmp, { force: true }).catch(() => {});
    throw err;
  }
}

/**
 * Invoke a host MCP tool supporting both DSH 0.3 batch `tools.execute({ calls, signal, agent })`
 * and legacy `tools.invoke(name, args)` / `tools.call(name, args)`.
 */
export async function invokeHostOnecLiteTool(toolsSvc, toolName, toolArgs, execCtx = null) {
  const hasInvoke = typeof toolsSvc?.invoke === 'function';
  const hasCall = typeof toolsSvc?.call === 'function';
  const hasExecute = typeof toolsSvc?.execute === 'function';
  if (!hasInvoke && !hasCall && !hasExecute) {
    throw new Error('Инструмент MCP onec_lite недоступен в текущем хосте DSH (нет tools.execute/invoke/call).');
  }
  const candidates = [`mcp__onec_lite__${toolName}`, `mcp__onec-lite__${toolName}`, `onec_lite.${toolName}`, toolName];
  let lastErr = null;
  for (const cand of candidates) {
    try {
      if (hasInvoke) {
        return await toolsSvc.invoke(cand, toolArgs);
      }
      if (hasCall) {
        return await toolsSvc.call(cand, toolArgs);
      }
      const callId = `snap-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      const batchRes = await toolsSvc.execute({
        calls: [{ id: callId, name: cand, arguments: toolArgs }],
        signal: execCtx?.signal,
        agent: execCtx?.agent,
      });
      const results = Array.isArray(batchRes?.results) ? batchRes.results : null;
      if (!results) {
        if (batchRes && typeof batchRes === 'object' && !batchRes.isError && !batchRes.error) {
          return batchRes;
        }
        throw new Error(String(batchRes?.error || `Некорректный ответ tools.execute для ${cand}`));
      }
      const item = results.find((r) => r?.id === callId || r?.callId === callId) || results[0];
      if (!item || item.isError || item.error || item.ok === false) {
        const errMsg = typeof item?.error === 'string'
          ? item.error
          : (item?.error?.message || item?.result?.error || `Ошибка вызова ${cand}`);
        throw new Error(String(errMsg));
      }
      if (item.result !== undefined) return item.result;
      if (item.output !== undefined) return item.output;
      return item;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`Не удалось вызвать MCP-инструмент onec_lite:${toolName}`);
}

/** Extract structured payload from an MCP tools/call response (`structuredContent` or JSON text content). */
export function extractToolPayload(result) {
  if (typeof result === 'string') {
    try {
      const parsed = JSON.parse(result);
      if (parsed && typeof parsed === 'object') return extractToolPayload(parsed) || parsed;
    } catch { /* not JSON */ }
    return null;
  }
  if (!result || typeof result !== 'object') return null;
  if (result.structuredContent && typeof result.structuredContent === 'object') return result.structuredContent;
  if (typeof result.text === 'string' && ('total_lines' in result || 'path' in result)) return result;
  const content = Array.isArray(result.content) ? result.content : [];
  for (const c of content) {
    if (typeof c?.text !== 'string') continue;
    try {
      const parsed = JSON.parse(c.text);
      if (parsed && typeof parsed === 'object') return parsed;
    } catch { /* not JSON */ }
  }
  return null;
}

function indexPath(cacheDir) {
  return join(cacheDir, 'index.json');
}

async function loadIndex(cacheDir) {
  try {
    const parsed = JSON.parse(await readFile(indexPath(cacheDir), 'utf8'));
    return parsed && typeof parsed === 'object' && parsed.entries ? parsed : { entries: {}, lastCleanupAt: 0 };
  } catch {
    return { entries: {}, lastCleanupAt: 0 };
  }
}

async function saveIndex(cacheDir, index) {
  await writeAtomic(indexPath(cacheDir), JSON.stringify(index));
}

function entryKey({ workspace, source, relPath, kind, name, module }) {
  return relPath
    ? `${workspace}|${source || ''}|file|${relPath}`
    : `${workspace}|${source || ''}|module|${kind}|${name}|${module || 'Module'}`;
}

/**
 * Compute local copy relative path inside version directory, escaping NTFS reserved names and
 * shortening nested segments if the resulting path would exceed Windows MAX_PATH headroom.
 */
export function localCopyRelPath(cacheDir, versionDir, relPath, maxLen = SNAPSHOT_DEFAULTS.maxPathLength) {
  const parts = relPath.split('/').map(toFsSegment);
  const full = parts.join('/');
  if (join(resolve(cacheDir), versionDir, full).length <= maxLen) return full;
  const short = parts.length > 3 ? [parts[0], parts[1], parts[parts.length - 1]].join('/') : full;
  if (join(resolve(cacheDir), versionDir, short).length <= maxLen) return short;
  return null;
}

/**
 * Fetch an entire 1C module/file via paginated onec_lite `read_file` or `read_module` calls.
 */
export async function fetchWholeModule(callTool, { workspace, source, relPath, kind, name, module }, opts = {}) {
  const pageLines = opts.pageLines ?? SNAPSHOT_DEFAULTS.pageLines;
  const maxPages = opts.maxPages ?? SNAPSHOT_DEFAULTS.maxPages;
  const toolName = relPath ? 'read_file' : 'read_module';
  const baseArgs = relPath
    ? { workspace, rel_path: relPath, ...(source ? { source } : {}) }
    : { workspace, kind, name, ...(module ? { module } : {}), ...(source ? { source } : {}) };
  const chunks = [];
  let start = 1;
  let total = null;
  let path = relPath || '';
  let src = source || '';
  for (let page = 0; page < maxPages; page += 1) {
    const result = await callTool(toolName, { ...baseArgs, start_line: start, max_lines: pageLines });
    const payload = extractToolPayload(result);
    if (!payload || typeof payload.text !== 'string') {
      const errText = Array.isArray(result?.content)
        ? result.content.map((c) => c?.text || '').join('\n').trim().slice(0, 400)
        : '';
      throw new Error(`onec_lite ${toolName} вернул неожиданный ответ${errText ? `: ${errText}` : ''}`);
    }
    if (payload.path) path = String(payload.path);
    if (payload.source) src = String(payload.source);
    total = Number(payload.total_lines) || 0;
    const end = Number(payload.end_line) || (start - 1);
    chunks.push(payload.text);
    if (total === 0 || end >= total || end < start) break;
    start = end + 1;
  }
  const text = chunks.join('\n');
  const lineCount = text === '' ? 0 : text.split('\n').length;
  if (total !== null && total > 0 && lineCount < total) {
    throw new Error(`onec_lite вернул ${lineCount} из ${total} строк — модуль скачан не полностью.`);
  }
  return { text, totalLines: total ?? lineCount, path, source: src, tool: toolName };
}

async function dirSize(dir) {
  let total = 0;
  let entries = [];
  try { entries = await readdir(dir, { withFileTypes: true }); } catch { return 0; }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) total += await dirSize(p);
    else {
      try { total += (await stat(p)).size; } catch { /* ignore */ }
    }
  }
  return total;
}

/** Evict cached versions older than `maxAgeMs` and LRU versions above `maxTotalBytes`. */
export async function cleanupSnapshotCache(cacheDir, index, opts = {}, now = Date.now()) {
  const maxAgeMs = opts.maxAgeMs ?? SNAPSHOT_DEFAULTS.maxAgeMs;
  const maxTotalBytes = opts.maxTotalBytes ?? SNAPSHOT_DEFAULTS.maxTotalBytes;
  const versions = new Map();
  for (const entry of Object.values(index.entries)) {
    const vdir = entry.versionDir;
    if (!vdir) continue;
    const prev = versions.get(vdir) || 0;
    versions.set(vdir, Math.max(prev, Number(entry.usedAt) || 0));
  }
  for (const ws of await readdir(cacheDir, { withFileTypes: true }).catch(() => [])) {
    if (!ws.isDirectory()) continue;
    for (const src of await readdir(join(cacheDir, ws.name), { withFileTypes: true }).catch(() => [])) {
      if (!src.isDirectory()) continue;
      for (const ver of await readdir(join(cacheDir, ws.name, src.name), { withFileTypes: true }).catch(() => [])) {
        if (!ver.isDirectory()) continue;
        const vdir = join(ws.name, src.name, ver.name);
        if (!versions.has(vdir)) versions.set(vdir, 0);
      }
    }
  }
  const removed = new Set();
  const removeVersion = async (vdir) => {
    await rm(join(cacheDir, vdir), { recursive: true, force: true });
    removed.add(vdir);
  };
  for (const [vdir, usedAt] of versions) {
    if (now - usedAt > maxAgeMs) await removeVersion(vdir);
  }
  const alive = [...versions.entries()].filter(([v]) => !removed.has(v)).sort((a, b) => a[1] - b[1]);
  const sizes = new Map();
  let total = 0;
  for (const [vdir] of alive) {
    const s = await dirSize(join(cacheDir, vdir));
    sizes.set(vdir, s);
    total += s;
  }
  for (const [vdir] of alive) {
    if (total <= maxTotalBytes) break;
    total -= sizes.get(vdir) || 0;
    await removeVersion(vdir);
  }
  for (const [key, entry] of Object.entries(index.entries)) {
    if (removed.has(entry.versionDir)) delete index.entries[key];
  }
  index.lastCleanupAt = now;
  return removed.size;
}

/**
 * Resolve or download a local snapshot copy of an onec_lite module for clickable chat `#L` links.
 * When `localRoot` is set (`local_stdio` mode), resolves directly from the local export without network calls.
 */
export async function snapshotOnecSource(request, deps) {
  const {
    cacheDir,
    callTool,
    localRoot = null,
    now = () => Date.now(),
    options = {},
  } = deps;
  const workspace = safeName(request?.workspace, '');
  if (!workspace) return { ok: false, error: 'Укажите workspace onec_lite (например main_config).' };
  const source = request?.source ? safeName(request.source, '') : '';
  let relPath = '';
  if (request?.path || request?.rel_path) {
    const norm = normalizeRelPath(request.path || request.rel_path);
    if (!norm.ok) return { ok: false, error: norm.error };
    relPath = norm.relPath;
  }
  const kind = String(request?.kind || '').trim();
  const name = String(request?.name || '').trim();
  const module = String(request?.module || '').trim();
  if (!relPath && (!kind || !name)) {
    return { ok: false, error: 'Передайте path (относительный путь из ответа onec_lite) или пару kind + name.' };
  }

  if (localRoot) {
    if (!relPath) {
      return { ok: false, error: 'В локальном режиме onec_lite передайте path из ответа onec_lite: файл уже лежит в локальной выгрузке.' };
    }
    const localFile = resolve(localRoot, ...relPath.split('/'));
    if (isInside(localRoot, localFile) && existsSync(localFile)) {
      return withLink({ ok: true, path: localFile, relPath, workspace, source, totalLines: null, fromCache: false, local: true }, request);
    }
    return {
      ok: false,
      error: `Файл ${relPath} не найден в локальной выгрузке ${localRoot}. Обновите выгрузку или переключите onec_lite в серверный режим; до тех пор указывайте модуль и строки текстом без ссылки.`,
    };
  }

  if (typeof callTool !== 'function') {
    return { ok: false, error: 'MCP-клиент onec_lite недоступен для скачивания модуля (нет callTool и не задан localRoot).' };
  }

  const t = now();
  const fresh = options.freshMs ?? SNAPSHOT_DEFAULTS.freshMs;
  const key = entryKey({ workspace, source, relPath, kind, name, module });

  if (!request?.refresh) {
    const hit = await withCacheLock(cacheDir, async () => {
      const index = await loadIndex(cacheDir);
      const cached = index.entries[key];
      if (!cached || t - (Number(cached.fetchedAt) || 0) >= fresh) return null;
      const p = join(cacheDir, cached.versionDir, cached.localRelPath || cached.relPath);
      if (!existsSync(p)) return null;
      cached.usedAt = t;
      await saveIndex(cacheDir, index);
      return { cached, path: p };
    });
    if (hit) {
      return withLink({
        ok: true,
        path: hit.path,
        relPath: hit.cached.relPath,
        workspace,
        source: hit.cached.source,
        totalLines: hit.cached.totalLines,
        fromCache: true,
      }, request);
    }
  }

  let fetched;
  try {
    fetched = await fetchWholeModule(callTool, { workspace, source, relPath, kind, name, module }, options);
  } catch (err) {
    return { ok: false, error: String(err?.message || err) };
  }
  const norm = normalizeRelPath(fetched.path || relPath);
  if (!norm.ok) return { ok: false, error: `onec_lite вернул недопустимый путь: ${norm.error}` };
  const hash12 = createHash('sha256').update(fetched.text).digest('hex').slice(0, 12);
  const sourceDir = toFsSegment(safeName(fetched.source || source, '_'));
  const versionDir = join(toFsSegment(workspace), sourceDir, hash12);
  const localRelPath = localCopyRelPath(cacheDir, versionDir, norm.relPath, options.maxPathLength);
  if (!localRelPath) {
    return {
      ok: false,
      error: `Путь к копии длиннее ${options.maxPathLength ?? SNAPSHOT_DEFAULTS.maxPathLength} символов (ограничение Windows). Пишите модуль и строки текстом, без ссылки.`,
    };
  }
  const filePath = join(cacheDir, versionDir, ...localRelPath.split('/'));
  if (!isInside(cacheDir, filePath)) return { ok: false, error: 'Путь копии выходит за пределы кэша.' };

  try {
    await withCacheLock(cacheDir, async () => {
      if (!existsSync(filePath)) {
        await writeAtomic(filePath, `\uFEFF${fetched.text}\n`);
      }
      const index = await loadIndex(cacheDir);
      index.entries[key] = {
        versionDir,
        relPath: norm.relPath,
        localRelPath,
        source: fetched.source || source,
        totalLines: fetched.totalLines,
        fetchedAt: t,
        usedAt: t,
      };
      const cleanupEvery = options.cleanupEveryMs ?? SNAPSHOT_DEFAULTS.cleanupEveryMs;
      if (t - (Number(index.lastCleanupAt) || 0) > cleanupEvery) {
        await cleanupSnapshotCache(cacheDir, index, options, t).catch(() => 0);
      }
      await saveIndex(cacheDir, index);
    });
  } catch (err) {
    return { ok: false, error: `Не удалось сохранить копию модуля: ${err?.code || ''} ${err?.message || err}`.trim() };
  }
  return withLink({
    ok: true,
    path: filePath,
    relPath: norm.relPath,
    workspace,
    source: fetched.source || source,
    totalLines: fetched.totalLines,
    fromCache: false,
  }, request);
}

function withLink(res, request) {
  const label = String(request?.name || res.relPath.split('/').slice(-3, -2)[0] || 'Модуль');
  return {
    ...res,
    linkExample: `[${label}:10–20](<${res.path}#L10-L20>)`,
    hint: 'Ставьте в ссылку path из этого ответа и якорь #L<n> или #L<a>-L<b>; серверный путь /repos/... из onec_lite в ссылку не ставьте.',
  };
}
