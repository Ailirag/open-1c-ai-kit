// Clean-room MIT opt-in partial config/extension apply from an immutable `build/` snapshot
// into an explicitly authorized dev stand (requires `allowAgentPartialLoad === true` and
// acquires `withInfobaseWriteLock` per physical infobase).
import { spawn as nodeSpawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';

import { authorizeStandWrite, withInfobaseWriteLock } from './infobase-lock.js';
import { expandFormBundleRelPaths, isServiceDumpFile, validateGitBuildManifest } from './git-build-manager.js';
import { checkDiskHeadroom } from './sandbox-hardening.js';
import { detectChangedScopes } from './stub-cf-builder.js';
import { buildConnectionArgs } from './yaxunit-runner.js';

const LOCKED_LOG_RE = /(конфигуратор уже запущен|активн\w* сеанс|монопольн\w* режим|не удалось захватить|locked|exclusive)/i;
const DELETED_SCHEMA_TAG_RE = /^-\s*<(Attribute|TabularSection|Dimension|Resource)\s+uuid=/m;

/**
 * Semantic safety preflight before automated partial load into the main configuration.
 * Blocks Configuration.xml edits, deleted files, and deleted schema tags (restructuring risk).
 */
export function inspectPartialApplySafety({ changedFiles = [], changesPatch = '', repoDir = '' } = {}) {
  const normFiles = (Array.isArray(changedFiles) ? changedFiles : [])
    .filter((f) => typeof f === 'string')
    .map((f) => f.replace(/\\/g, '/').replace(/^\/+/, ''))
    .filter(Boolean);
  const mainFiles = normFiles.filter((f) => !/^extensions\//i.test(f));

  if (mainFiles.some((f) => /^(?:src\/)?Configuration\.xml$/i.test(f))) {
    return {
      safe: false,
      code: 'PARTIAL_LOAD_MANUAL_REQUIRED',
      reason: 'В diff затронут Configuration.xml (добавление/удаление объектов или корневые свойства). Для безопасности примените готовый delta.cf + merge-settings.xml из build/ вручную.',
    };
  }

  if (repoDir) {
    const missing = mainFiles.filter((f) => !isServiceDumpFile(f) && !existsSync(join(repoDir, f)));
    if (missing.length > 0) {
      return {
        safe: false,
        code: 'PARTIAL_LOAD_MANUAL_REQUIRED',
        reason: `Обнаружены удалённые файлы (${missing.slice(0, 3).join(', ')}). Удаления не применяются автоматически — выполните перенос вручную из build/.`,
      };
    }
  }

  if (changesPatch && DELETED_SCHEMA_TAG_RE.test(String(changesPatch))) {
    return {
      safe: false,
      code: 'PARTIAL_LOAD_MANUAL_REQUIRED',
      reason: 'В diff обнаружено удаление реквизита/ТЧ/измерения в XML (риск реструктуризации БД). Примените пакет из build/ вручную.',
    };
  }

  return { safe: true };
}

function runDesignerProcess(exePath, args, { spawnFn = nodeSpawn, timeoutMs = 900_000 } = {}) {
  return new Promise((resolvePromise) => {
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    const child = spawnFn(exePath, args, { windowsHide: true });
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        if (process.platform === 'win32' && child?.pid) {
          const killer = nodeSpawn('taskkill', ['/F', '/T', '/PID', String(child.pid)], { windowsHide: true, stdio: 'ignore' });
          killer.on?.('error', () => { try { child.kill('SIGKILL'); } catch { /* ignore */ } });
          killer.on?.('close', (kc) => { if (kc !== 0) { try { child.kill('SIGKILL'); } catch { /* ignore */ } } });
        } else {
          child.kill('SIGKILL');
        }
      } catch { try { child.kill('SIGKILL'); } catch { /* ignore */ } }
    }, timeoutMs);
    if (child.stdout) child.stdout.on('data', (d) => { stdout += String(d); });
    if (child.stderr) child.stderr.on('data', (d) => { stderr += String(d); });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolvePromise({ ok: false, exitCode: -1, timedOut, stdout, stderr: String(err?.message || err) });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolvePromise({ ok: !timedOut && code === 0, exitCode: code ?? -1, timedOut, stdout, stderr });
    });
  });
}

function readLogText(logPath) {
  if (!existsSync(logPath)) return '';
  try {
    return readFileSync(logPath, 'utf8').replace(/^\uFEFF/, '').trim();
  } catch {
    return '';
  }
}

function collectFilesRecursive(rootDir, curDir = rootDir, out = { files: [], symlinks: [], nonRegular: [] }) {
  for (const ent of readdirSync(curDir, { withFileTypes: true })) {
    const abs = join(curDir, ent.name);
    const rel = relative(rootDir, abs).replace(/\\/g, '/');
    if (ent.isSymbolicLink()) {
      out.symlinks.push(rel);
      continue;
    }
    if (ent.isDirectory()) collectFilesRecursive(rootDir, abs, out);
    else if (ent.isFile()) out.files.push(rel);
    else out.nonRegular.push(rel);
  }
  return out;
}

function isInsideRealRoot(realRoot, candidateRealPath) {
  const normRoot = resolve(realRoot);
  const normCand = resolve(candidateRealPath);
  const rel = relative(normRoot, normCand);
  if (!rel) return false;
  if (rel.startsWith('..') || /^[a-zA-Z]:/.test(rel)) return false;
  if (process.platform === 'win32') {
    const rootLow = normRoot.toLowerCase().replace(/[\\/]+$/, '');
    const candLow = normCand.toLowerCase();
    return candLow.startsWith(`${rootLow}\\`) || candLow.startsWith(`${rootLow}/`);
  }
  return true;
}

function readRegularFileNoSymlink(deltaRoot, deltaRealRoot, normRel) {
  const absDelta = resolve(deltaRoot);
  const absPath = resolve(absDelta, normRel);
  const relCheck = relative(absDelta, absPath);
  if (!relCheck || relCheck.startsWith('..') || /^[a-zA-Z]:/.test(relCheck)) {
    return { status: 'traversal' };
  }
  if (hasSymlinkComponentUnder(absDelta, absPath)) {
    return { status: 'symlink' };
  }
  let lst;
  try {
    lst = lstatSync(absPath);
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') return { status: 'missing' };
    return { status: 'error', error: err };
  }
  if (lst.isSymbolicLink()) return { status: 'symlink' };
  if (!lst.isFile()) return { status: 'non_regular' };

  const openFlags = fsConstants.O_RDONLY | (typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0);
  let fd = -1;
  try {
    fd = openSync(absPath, openFlags);
    const fst = fstatSync(fd);
    if (!fst.isFile()) return { status: 'non_regular' };
    const realFile = realpathSync(absPath);
    if (!isInsideRealRoot(deltaRealRoot, realFile)) return { status: 'symlink' };
    const buf = readFileSync(fd);
    return { status: 'ok', buf, sha256: createHash('sha256').update(buf).digest('hex') };
  } catch (err) {
    if (err?.code === 'ELOOP') return { status: 'symlink' };
    if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') return { status: 'missing' };
    return { status: 'error', error: err };
  } finally {
    if (fd >= 0) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function hasSymlinkComponentUnder(baseDir, targetPath) {
  const absBase = resolve(baseDir);
  const absTarget = resolve(targetPath);
  const rel = relative(absBase, absTarget);
  if (!rel || rel.startsWith('..')) return false;
  let cur = absBase;
  for (const part of rel.split(/[\\/]+/).filter(Boolean)) {
    cur = join(cur, part);
    try {
      if (lstatSync(cur).isSymbolicLink()) return true;
    } catch {
      return false;
    }
  }
  return false;
}

/**
 * Applies changed XML/BSL files from an immutable `build/` snapshot into a personal dev infobase
 * (plus optional `/UpdateDBCfg`). Protected by `authorizeStandWrite` and `withInfobaseWriteLock`.
 */
export async function applyPartialChangesToStand({
  repoDir,
  expectedRepoDir = '',
  buildDir,
  manifest,
  stand,
  password = '',
  exePath = '',
  updateDb = true,
  lockRoot,
  spawnFn = nodeSpawn,
  statfsImpl,
  timeoutSec = 900,
} = {}) {
  const auth = authorizeStandWrite(stand, { action: 'partial_load' });
  if (!auth.ok) return auth;

  const manifestCheck = validateGitBuildManifest(manifest);
  if (!manifestCheck.ok) return manifestCheck;

  const normDir = (p) => {
    const clean = typeof p === 'string' ? p.trim() : '';
    return clean ? resolve(clean).replace(/[\\/]+$/, '').toLowerCase() : '';
  };
  if (expectedRepoDir) {
    const manifestRepo = typeof manifest?.source?.repoDir === 'string' ? manifest.source.repoDir.trim() : '';
    if (!manifestRepo || normDir(expectedRepoDir) !== normDir(manifestRepo)) {
      return {
        ok: false,
        code: 'BUILD_REPO_MISMATCH',
        error: `Пакет сборки создан из другого или неизвестного репозитория («${manifestRepo || 'не указан'}»), а активный клон — «${expectedRepoDir}». Пересоберите пакет для текущего клона.`,
      };
    }
  }

  const standFilePath = stand.filePath || stand.file_path || '';
  if (stand.kind !== 'file' && stand.kind !== 'server') {
    return { ok: false, code: 'STAND_KIND_UNSUPPORTED', error: `База «${stand.name || stand.id}» не поддерживает Конфигуратор (нужна файловая или серверная ИБ).` };
  }
  if (stand.kind === 'file' && !standFilePath) {
    return { ok: false, code: 'STAND_PATH_MISSING', error: `У файловой базы «${stand.id}» не указан путь.` };
  }
  if (stand.kind === 'server' && !(stand.server && stand.ref)) {
    return { ok: false, code: 'STAND_SERVER_MISSING', error: `У серверной базы «${stand.id}» не указаны server и ref.` };
  }
  if (!exePath || (spawnFn === nodeSpawn && !existsSync(exePath))) {
    return { ok: false, code: 'PLATFORM_NOT_FOUND', error: 'Не найден 1cv8.exe для частичной загрузки конфигурации.' };
  }

  const disk = checkDiskHeadroom([{ label: 'TEMP', path: tmpdir(), minFreeGb: 2 }], { statfsImpl });
  if (!disk.ok) return { ok: false, code: disk.code, error: disk.error };

  const rawChangedFiles = Array.isArray(manifest?.changedFiles) ? manifest.changedFiles : [];
  if (rawChangedFiles.length === 0) {
    return { ok: false, code: 'NO_CHANGES', error: 'В манифесте сборки нет изменённых файлов для загрузки.' };
  }
  // Filter service dump files (e.g. ConfigDumpInfo.xml) before scope detection and Designer -listFile.
  const changedFiles = rawChangedFiles.filter((f) => !isServiceDumpFile(f));
  if (changedFiles.length === 0) {
    return {
      ok: false,
      code: 'NOTHING_APPLIED',
      standId: stand.id,
      buildDir,
      loadedFilesCount: 0,
      dbUpdated: false,
      testsReady: false,
      steps: [],
      error: 'В манифесте сборки содержатся только служебные файлы (ConfigDumpInfo.xml), не подлежащие частичной загрузке.',
    };
  }

  const patchPath = buildDir ? join(buildDir, 'changes.patch') : '';
  if (patchPath) {
    let patchIsSym = false;
    try { patchIsSym = lstatSync(patchPath).isSymbolicLink(); } catch { patchIsSym = false; }
    if (patchIsSym) {
      return {
        ok: false,
        code: 'SNAPSHOT_SYMLINK_FORBIDDEN',
        standId: stand.id,
        symlinks: ['changes.patch'],
        error: 'Файл changes.patch в пакете сборки является символической ссылкой. Загрузка отменена.',
      };
    }
  }
  const changesPatch = patchPath && existsSync(patchPath) ? readFileSync(patchPath, 'utf8') : '';
  const safety = inspectPartialApplySafety({ changedFiles, changesPatch, repoDir });
  if (!safety.safe) {
    return { ok: false, code: safety.code, error: safety.reason };
  }

  const scopes = detectChangedScopes(repoDir, changedFiles);
  const deltaRoot = join(buildDir, 'artifact', 'xml-delta');
  // 0. Reject any symlink on deltaRoot (including dangling symlinks on artifact/ or xml-delta/) BEFORE any snapshot read!
  let deltaSelfSym = false;
  try { deltaSelfSym = lstatSync(deltaRoot).isSymbolicLink(); } catch { deltaSelfSym = false; }
  if (deltaSelfSym || (buildDir && hasSymlinkComponentUnder(buildDir, deltaRoot))) {
    return {
      ok: false,
      code: 'SNAPSHOT_SYMLINK_FORBIDDEN',
      standId: stand.id,
      symlinks: ['artifact/xml-delta'],
      error: 'Каталог снимка artifact/xml-delta содержит символическую ссылку. Загрузка отменена ради целостности снимка.',
    };
  }
  if (!existsSync(deltaRoot)) {
    return { ok: false, code: 'DELTA_DIR_MISSING', error: `В пакете сборки отсутствует каталог ${deltaRoot}.` };
  }
  // 1. Walk deltaRoot FIRST and reject any symlink or non-regular entry BEFORE reading ANY file inside deltaRoot.
  const diskWalk = collectFilesRecursive(deltaRoot);
  if (diskWalk.symlinks.length > 0) {
    return {
      ok: false,
      code: 'SNAPSHOT_SYMLINK_FORBIDDEN',
      standId: stand.id,
      symlinks: diskWalk.symlinks.slice(0, 10),
      error: `В снимке xml-delta/ обнаружены символические ссылки (${diskWalk.symlinks.slice(0, 3).join(', ')}). Загрузка отменена ради целостности снимка.`,
    };
  }
  if (diskWalk.nonRegular.length > 0) {
    return {
      ok: false,
      code: 'SNAPSHOT_HASH_MISMATCH',
      standId: stand.id,
      mismatchedFiles: diskWalk.nonRegular.slice(0, 10).map((f) => ({ file: f, expected: 'regular-file', actual: 'non-regular' })),
      error: `В снимке xml-delta/ обнаружены нестандартные файловые записи (${diskWalk.nonRegular.slice(0, 3).join(', ')}). Загрузка отменена.`,
    };
  }

  const confirmedFullSnapshots = Array.isArray(manifest?.fullExtensionSnapshots)
    ? new Set(manifest.fullExtensionSnapshots.filter((x) => typeof x === 'string'))
    : new Set();
  for (const ext of scopes.extensions) {
    if (!confirmedFullSnapshots.has(ext.dirName)) {
      return {
        ok: false,
        code: 'EXT_SNAPSHOT_MISSING',
        standId: stand.id,
        error: `В снимке сборки отсутствует подтверждённый полный каталог расширения «${ext.name}» (${join(deltaRoot, 'extensions', ext.dirName)}). Пересоберите пакет через onec_git_build(operation="build").`,
      };
    }
  }

  const fileHashes = manifest?.fileHashes && typeof manifest.fileHashes === 'object' && !Array.isArray(manifest.fileHashes)
    ? manifest.fileHashes
    : null;
  const hashKeys = fileHashes ? Object.keys(fileHashes).sort() : [];
  const expectedAggSha = typeof manifest?.xmlDeltaSha256 === 'string' ? manifest.xmlDeltaSha256.trim().toLowerCase() : '';
  if (!fileHashes || hashKeys.length === 0 || !/^[0-9a-f]{64}$/.test(expectedAggSha)) {
    return {
      ok: false,
      code: 'MANIFEST_HASHES_MISSING',
      standId: stand.id,
      error: 'В manifest.json сборки отсутствуют обязательные поля целостности fileHashes / xmlDeltaSha256. Пересоберите пакет через onec_git_build(operation="build").',
    };
  }

  const deltaRealRoot = realpathSync(deltaRoot);
  const missingSnapshotFiles = [];
  const mismatchedSnapshotFiles = [];
  const detectedSymlinks = [];
  const verifiedPaths = new Set();
  const verifiedBytes = new Map();

  const verifySnapshotFile = (relUnderDelta) => {
    const normRel = String(relUnderDelta || '').replace(/\\/g, '/').replace(/^\/+/, '');
    if (!normRel || verifiedPaths.has(normRel)) return;
    verifiedPaths.add(normRel);
    const readRes = readRegularFileNoSymlink(deltaRoot, deltaRealRoot, normRel);
    if (readRes.status === 'symlink') {
      detectedSymlinks.push(normRel);
      return;
    }
    if (readRes.status === 'traversal' || readRes.status === 'non_regular') {
      mismatchedSnapshotFiles.push({ file: normRel, expected: 'regular-file-inside-delta', actual: readRes.status });
      return;
    }
    if (readRes.status === 'missing') {
      missingSnapshotFiles.push(normRel);
      return;
    }
    if (readRes.status !== 'ok') {
      mismatchedSnapshotFiles.push({ file: normRel, expected: 'readable-file', actual: String(readRes.error?.code || 'read-error') });
      return;
    }
    const expected = typeof fileHashes[normRel] === 'string' ? fileHashes[normRel].trim().toLowerCase() : '';
    if (!expected || readRes.sha256 !== expected) {
      mismatchedSnapshotFiles.push({ file: normRel, expected: expected || 'missing-in-manifest', actual: readRes.sha256 });
      return;
    }
    verifiedBytes.set(normRel, readRes.buf);
  };

  const confirmedDeleted = new Set(
    (Array.isArray(manifest?.deletedFiles) ? manifest.deletedFiles : [])
      .filter((f) => typeof f === 'string')
      .map((f) => {
        const norm = f.replace(/\\/g, '/').replace(/^\/+/, '');
        return process.platform === 'win32' ? norm.toLowerCase() : norm;
      }),
  );
  const isDeletedInManifest = (relPath) => {
    const norm = String(relPath || '').replace(/\\/g, '/').replace(/^\/+/, '');
    if (!norm) return false;
    return confirmedDeleted.has(process.platform === 'win32' ? norm.toLowerCase() : norm);
  };

  // 2. Manifest -> Disk: every file recorded in manifest.fileHashes (including all unchanged files of full extension snapshots) MUST exist as a regular file and match SHA-256.
  for (const relKey of hashKeys) {
    verifySnapshotFile(relKey);
  }
  // 3. Scope -> Manifest/Disk: every non-deleted changed mainConfig and extension file MUST exist and be covered by manifest.fileHashes.
  if (scopes.mainConfig && scopes.mainConfig.files.length > 0) {
    for (const f of scopes.mainConfig.files) {
      if (isDeletedInManifest(f)) continue;
      verifySnapshotFile(f);
    }
  }
  for (const ext of scopes.extensions) {
    for (const f of ext.files || []) {
      if (isDeletedInManifest(f)) continue;
      verifySnapshotFile(f);
    }
  }
  // 4. Disk -> Manifest: every regular file inside deltaRoot MUST be covered by manifest.fileHashes (reject unexpected/injected files).
  for (const relOnDisk of diskWalk.files) {
    verifySnapshotFile(relOnDisk);
  }

  if (detectedSymlinks.length > 0) {
    return {
      ok: false,
      code: 'SNAPSHOT_SYMLINK_FORBIDDEN',
      standId: stand.id,
      symlinks: detectedSymlinks.slice(0, 10),
      error: `В снимке xml-delta/ обнаружены символические ссылки (${detectedSymlinks.slice(0, 3).join(', ')}). Загрузка отменена ради целостности снимка.`,
    };
  }
  // 5. Mandatory aggregate xmlDeltaSha256 verification.
  if (missingSnapshotFiles.length === 0 && mismatchedSnapshotFiles.length === 0) {
    const digestLines = hashKeys.map((k) => `${k}\0${String(fileHashes[k]).trim().toLowerCase()}\n`).join('');
    const computedAgg = createHash('sha256').update(digestLines, 'utf8').digest('hex');
    if (computedAgg !== expectedAggSha) {
      mismatchedSnapshotFiles.push({ file: 'xml-delta (aggregate)', expected: expectedAggSha, actual: computedAgg });
    }
  }
  if (missingSnapshotFiles.length > 0) {
    return {
      ok: false,
      code: 'SNAPSHOT_FILE_MISSING',
      standId: stand.id,
      missingFiles: [...new Set(missingSnapshotFiles)],
      error: `В снимке сборки xml-delta/ отсутствуют обязательные файлы (${[...new Set(missingSnapshotFiles)].slice(0, 5).join(', ')}). Пересоберите пакет через onec_git_build(operation="build").`,
    };
  }
  if (mismatchedSnapshotFiles.length > 0) {
    return {
      ok: false,
      code: 'SNAPSHOT_HASH_MISMATCH',
      standId: stand.id,
      mismatchedFiles: mismatchedSnapshotFiles.slice(0, 10),
      error: `Нарушена целостность снимка xml-delta/: несовпадение SHA-256 для ${mismatchedSnapshotFiles.slice(0, 3).map((m) => m.file).join(', ')}. Загрузка отменена.`,
    };
  }

  // 6. Resolve extension metadata exclusively from the verified in-memory Buffers (zero re-reads from deltaRoot).
  const resolvedExtSnapshots = [];
  for (const ext of scopes.extensions) {
    const directCfgRel = `extensions/${ext.dirName}/Configuration.xml`;
    const nestedCfgRel = `extensions/${ext.dirName}/src/Configuration.xml`;
    const cfgRel = verifiedBytes.has(directCfgRel)
      ? directCfgRel
      : (verifiedBytes.has(nestedCfgRel) ? nestedCfgRel : '');
    if (!cfgRel) {
      return {
        ok: false,
        code: 'EXT_SNAPSHOT_MISSING',
        standId: stand.id,
        error: `В снимке сборки отсутствует подтверждённый полный каталог расширения «${ext.name}» (${join(deltaRoot, 'extensions', ext.dirName)}). Пересоберите пакет через onec_git_build(operation="build").`,
      };
    }
    const extRelDir = cfgRel === directCfgRel
      ? `extensions/${ext.dirName}`
      : `extensions/${ext.dirName}/src`;
    let snapExtName = ext.name;
    try {
      const cfgXml = verifiedBytes.get(cfgRel).toString('utf8');
      const nm = cfgXml.match(/<Name>([^<]+)<\/Name>/);
      if (nm?.[1]?.trim()) snapExtName = nm[1].trim();
    } catch { /* fallback to ext.name */ }
    resolvedExtSnapshots.push({ ...ext, name: snapExtName, extRelDir });
  }

  const doUpdateDb = updateDb !== false;
  const connArgs = buildConnectionArgs(stand, { password });
  const timeoutMs = Math.max(60, Number(timeoutSec) || 900) * 1000;

  return withInfobaseWriteLock(stand, async () => {
    const workTmp = join(tmpdir(), `onec-partial-apply-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`);
    mkdirSync(workTmp, { recursive: true });
    const steps = [];
    let loadedFilesCount = 0;

    try {
      // Materialize verified in-memory snapshot bytes into an isolated temp directory (eliminates post-verify TOCTOU on deltaRoot).
      const verifiedDeltaRoot = join(workTmp, 'verified-delta');
      for (const [relPath, buf] of verifiedBytes.entries()) {
        const dest = join(verifiedDeltaRoot, ...relPath.split('/'));
        mkdirSync(dirname(dest), { recursive: true });
        writeFileSync(dest, buf);
      }

      if (scopes.mainConfig && scopes.mainConfig.files.length > 0) {
        const nonServiceFiles = scopes.mainConfig.files.filter((f) => !isServiceDumpFile(f) && !isDeletedInManifest(f));
        const hasSrcPrefix = nonServiceFiles.length > 0 && nonServiceFiles.every((f) => /^src\//i.test(f));
        const deltaSrcDir = hasSrcPrefix ? join(verifiedDeltaRoot, 'src') : verifiedDeltaRoot;
        const baseRelFiles = nonServiceFiles
          .map((f) => (hasSrcPrefix ? f.slice(4) : f))
          .filter((rel) => !isServiceDumpFile(rel) && existsSync(join(deltaSrcDir, rel)));
        // Expand complete form bundles strictly from the isolated verified-delta staging dir so 1C never zeroes form modules.
        const relFiles = expandFormBundleRelPaths(baseRelFiles, [deltaSrcDir])
          .filter((rel) => !isServiceDumpFile(rel) && existsSync(join(deltaSrcDir, rel)));
        const baseSet = new Set(baseRelFiles.map((r) => (process.platform === 'win32' ? r.toLowerCase() : r)));
        const formCompanionFiles = relFiles.filter((r) => !baseSet.has(process.platform === 'win32' ? r.toLowerCase() : r));

        if (relFiles.length > 0) {
          const listFile = join(workTmp, 'files-list.txt');
          const logFile = join(workTmp, 'load-main.log');
          writeFileSync(listFile, `${relFiles.map((f) => f.replace(/\//g, '\\')).join('\r\n')}\r\n`, 'utf8');

          const args = [
            'DESIGNER',
            ...connArgs,
            '/LoadConfigFromFiles', deltaSrcDir,
            '-listFile', listFile,
            ...(doUpdateDb ? ['/UpdateDBCfg'] : []),
            '/Out', logFile,
            '/DisableStartupDialogs',
            '/DisableStartupMessages',
          ];
          const t0 = Date.now();
          const res = await runDesignerProcess(exePath, args, { spawnFn, timeoutMs });
          const logText = readLogText(logFile);
          steps.push({
            scope: 'main_config',
            filesCount: relFiles.length,
            ...(formCompanionFiles.length ? { formCompanionFiles } : {}),
            updatedDb: doUpdateDb,
            ok: res.ok,
            exitCode: res.exitCode,
            durationMs: Date.now() - t0,
            log: logText.slice(0, 1000),
          });
          if (!res.ok) {
            const combined = `${logText}\n${res.stderr}\n${res.stdout}`;
            const code = res.timedOut
              ? 'APPLY_TIMEOUT'
              : (LOCKED_LOG_RE.test(combined) ? 'CONFIGURATOR_LOCKED' : 'PARTIAL_LOAD_FAILED');
            return {
              ok: false,
              code,
              standId: stand.id,
              steps,
              error: code === 'CONFIGURATOR_LOCKED'
                ? `База «${stand.name || stand.id}» заблокирована открытым Конфигуратором или активными сеансами. Закройте Конфигуратор и повторите.`
                : `Частичная загрузка завершилась с ошибкой (exit=${res.exitCode}): ${logText.slice(0, 400) || res.stderr.slice(0, 400)}`,
            };
          }
          loadedFilesCount += relFiles.length;
        }
      }

      for (const ext of resolvedExtSnapshots) {
        const snapshotExtDir = join(verifiedDeltaRoot, ...ext.extRelDir.split('/'));
        const logFile = join(workTmp, `load-ext-${ext.dirName}.log`);
        const args = [
          'DESIGNER',
          ...connArgs,
          '/LoadConfigFromFiles', snapshotExtDir,
          '-Extension', ext.name,
          ...(doUpdateDb ? ['/UpdateDBCfg', '-Extension', ext.name] : []),
          '/Out', logFile,
          '/DisableStartupDialogs',
          '/DisableStartupMessages',
        ];
        const t0 = Date.now();
        const res = await runDesignerProcess(exePath, args, { spawnFn, timeoutMs });
        const logText = readLogText(logFile);
        steps.push({
          scope: `extension:${ext.name}`,
          filesCount: ext.files.length,
          updatedDb: doUpdateDb,
          ok: res.ok,
          exitCode: res.exitCode,
          durationMs: Date.now() - t0,
          log: logText.slice(0, 1000),
        });
        if (!res.ok) {
          const combined = `${logText}\n${res.stderr}\n${res.stdout}`;
          const code = res.timedOut
            ? 'APPLY_TIMEOUT'
            : (LOCKED_LOG_RE.test(combined) ? 'CONFIGURATOR_LOCKED' : 'PARTIAL_LOAD_EXT_FAILED');
          return {
            ok: false,
            code,
            standId: stand.id,
            steps,
            error: code === 'CONFIGURATOR_LOCKED'
              ? `База «${stand.name || stand.id}» заблокирована. Закройте Конфигуратор и повторите.`
              : `Загрузка расширения «${ext.name}» завершилась с ошибкой (exit=${res.exitCode}): ${logText.slice(0, 400) || res.stderr.slice(0, 400)}`,
          };
        }
        loadedFilesCount += ext.files.length;
      }

      if (steps.length === 0 || loadedFilesCount === 0) {
        return {
          ok: false,
          code: 'NOTHING_APPLIED',
          standId: stand.id,
          buildDir,
          loadedFilesCount: 0,
          dbUpdated: false,
          testsReady: false,
          steps,
          error: 'Ни один файл из манифеста сборки не был найден в снимке xml-delta/ и не был загружен в ИБ.',
        };
      }

      return {
        ok: true,
        standId: stand.id,
        standName: stand.name || stand.id,
        buildDir,
        loadedFilesCount,
        dbUpdated: doUpdateDb,
        testsReady: doUpdateDb,
        ...(doUpdateDb ? {} : { warning: 'updateDb=false: конфигурация БД не обновлена, прогон автотестов YAxUnit невалиден до выполнения /UpdateDBCfg.' }),
        steps,
      };
    } finally {
      try { rmSync(workTmp, { recursive: true, force: true, maxRetries: 3, retryDelay: 150 }); } catch { /* ignore */ }
    }
  }, { lockRoot, op: 'onec_git_build apply_partial' });
}
