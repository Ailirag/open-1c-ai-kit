// Clean-room MIT opt-in partial config/extension apply from an immutable `build/` snapshot
// into an explicitly authorized dev stand (requires `allowAgentPartialLoad === true` and
// acquires `withInfobaseWriteLock` per physical infobase).
import { spawn as nodeSpawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';

import { authorizeStandWrite, withInfobaseWriteLock } from './infobase-lock.js';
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
  const normFiles = changedFiles.map((f) => String(f || '').replace(/\\/g, '/').replace(/^\/+/, '')).filter(Boolean);
  const mainFiles = normFiles.filter((f) => !/^extensions\//i.test(f));

  if (mainFiles.some((f) => /^(?:src\/)?Configuration\.xml$/i.test(f))) {
    return {
      safe: false,
      code: 'PARTIAL_LOAD_MANUAL_REQUIRED',
      reason: 'В diff затронут Configuration.xml (добавление/удаление объектов или корневые свойства). Для безопасности примените готовый delta.cf + merge-settings.xml из build/ вручную.',
    };
  }

  if (repoDir) {
    const missing = mainFiles.filter((f) => !existsSync(join(repoDir, f)));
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

function sha256FileSync(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

function collectFilesRecursive(rootDir, curDir = rootDir, out = []) {
  for (const ent of readdirSync(curDir, { withFileTypes: true })) {
    const abs = join(curDir, ent.name);
    if (ent.isDirectory()) collectFilesRecursive(rootDir, abs, out);
    else if (ent.isFile()) out.push(relative(rootDir, abs).replace(/\\/g, '/'));
  }
  return out;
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

  const normDir = (p) => {
    const clean = String(p || '').trim();
    return clean ? resolve(clean).replace(/[\\/]+$/, '').toLowerCase() : '';
  };
  if (expectedRepoDir) {
    const manifestRepo = String(manifest?.source?.repoDir || '').trim();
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

  const changedFiles = Array.isArray(manifest?.changedFiles) ? manifest.changedFiles : [];
  if (changedFiles.length === 0) {
    return { ok: false, code: 'NO_CHANGES', error: 'В манифесте сборки нет изменённых файлов для загрузки.' };
  }

  const patchPath = buildDir ? join(buildDir, 'changes.patch') : '';
  const changesPatch = patchPath && existsSync(patchPath) ? readFileSync(patchPath, 'utf8') : '';
  const safety = inspectPartialApplySafety({ changedFiles, changesPatch, repoDir });
  if (!safety.safe) {
    return { ok: false, code: safety.code, error: safety.reason };
  }

  const scopes = detectChangedScopes(repoDir, changedFiles);
  const deltaRoot = join(buildDir, 'artifact', 'xml-delta');
  if (!existsSync(deltaRoot)) {
    return { ok: false, code: 'DELTA_DIR_MISSING', error: `В пакете сборки отсутствует каталог ${deltaRoot}.` };
  }

  const confirmedFullSnapshots = Array.isArray(manifest?.fullExtensionSnapshots)
    ? new Set(manifest.fullExtensionSnapshots.map(String))
    : new Set();
  const resolvedExtSnapshots = [];
  for (const ext of scopes.extensions) {
    const directSnap = join(deltaRoot, 'extensions', ext.dirName);
    const nestedSnap = join(directSnap, 'src');
    const snapshotExtDir = existsSync(join(directSnap, 'Configuration.xml'))
      ? directSnap
      : (existsSync(join(nestedSnap, 'Configuration.xml')) ? nestedSnap : '');
    const isConfirmed = confirmedFullSnapshots.has(ext.dirName);
    if (!snapshotExtDir || !isConfirmed) {
      return {
        ok: false,
        code: 'EXT_SNAPSHOT_MISSING',
        standId: stand.id,
        error: `В снимке сборки отсутствует подтверждённый полный каталог расширения «${ext.name}» (${directSnap}). Пересоберите пакет через onec_git_build(operation="build").`,
      };
    }
    let snapExtName = ext.name;
    try {
      const cfgXml = readFileSync(join(snapshotExtDir, 'Configuration.xml'), 'utf8');
      const nm = cfgXml.match(/<Name>([^<]+)<\/Name>/);
      if (nm?.[1]?.trim()) snapExtName = nm[1].trim();
    } catch { /* fallback to ext.name */ }
    resolvedExtSnapshots.push({ ...ext, name: snapExtName, snapshotExtDir });
  }

  const fileHashes = manifest?.fileHashes && typeof manifest.fileHashes === 'object' && !Array.isArray(manifest.fileHashes)
    ? manifest.fileHashes
    : null;
  const hashKeys = fileHashes ? Object.keys(fileHashes).sort() : [];
  if (!fileHashes || hashKeys.length === 0) {
    return {
      ok: false,
      code: 'MANIFEST_HASHES_MISSING',
      standId: stand.id,
      error: 'В manifest.json сборки отсутствует обязательная карта хешей fileHashes. Пересоберите пакет через onec_git_build(operation="build").',
    };
  }

  const missingSnapshotFiles = [];
  const mismatchedSnapshotFiles = [];
  const verifiedPaths = new Set();

  const verifySnapshotFile = (relUnderDelta) => {
    const normRel = String(relUnderDelta || '').replace(/\\/g, '/').replace(/^\/+/, '');
    if (!normRel || verifiedPaths.has(normRel)) return;
    verifiedPaths.add(normRel);
    const absPath = join(deltaRoot, normRel);
    if (!existsSync(absPath)) {
      missingSnapshotFiles.push(normRel);
      return;
    }
    const expected = typeof fileHashes[normRel] === 'string' ? fileHashes[normRel].trim().toLowerCase() : '';
    const actual = sha256FileSync(absPath);
    if (!expected || actual !== expected) {
      mismatchedSnapshotFiles.push({ file: normRel, expected: expected || 'missing-in-manifest', actual });
    }
  };

  // 1. Manifest -> Disk: every file recorded in manifest.fileHashes (including all unchanged files of full extension snapshots) MUST exist and match SHA-256.
  for (const relKey of hashKeys) {
    verifySnapshotFile(relKey);
  }
  // 2. Scope -> Manifest/Disk: every changed mainConfig and extension file MUST exist and be covered by manifest.fileHashes.
  if (scopes.mainConfig && scopes.mainConfig.files.length > 0) {
    for (const f of scopes.mainConfig.files) {
      verifySnapshotFile(f);
    }
  }
  for (const ext of resolvedExtSnapshots) {
    for (const f of ext.files || []) {
      verifySnapshotFile(f);
    }
    // 3. Disk -> Manifest: reject any unexpected/injected file inside the extension snapshot directory.
    for (const relInExt of collectFilesRecursive(ext.snapshotExtDir)) {
      const relUnderDelta = relative(deltaRoot, join(ext.snapshotExtDir, relInExt)).replace(/\\/g, '/');
      verifySnapshotFile(relUnderDelta);
    }
  }
  // 4. Aggregate xmlDeltaSha256 check when present in manifest.
  if (missingSnapshotFiles.length === 0 && mismatchedSnapshotFiles.length === 0 && typeof manifest?.xmlDeltaSha256 === 'string' && manifest.xmlDeltaSha256.trim()) {
    const digestLines = hashKeys.map((k) => `${k}\0${String(fileHashes[k]).trim().toLowerCase()}\n`).join('');
    const computedAgg = createHash('sha256').update(digestLines, 'utf8').digest('hex');
    if (computedAgg !== manifest.xmlDeltaSha256.trim().toLowerCase()) {
      mismatchedSnapshotFiles.push({ file: 'xml-delta (aggregate)', expected: manifest.xmlDeltaSha256.trim().toLowerCase(), actual: computedAgg });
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

  const doUpdateDb = updateDb !== false;
  const connArgs = buildConnectionArgs(stand, { password });
  const timeoutMs = Math.max(60, Number(timeoutSec) || 900) * 1000;

  return withInfobaseWriteLock(stand, async () => {
    const workTmp = join(tmpdir(), `onec-partial-apply-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`);
    mkdirSync(workTmp, { recursive: true });
    const steps = [];
    let loadedFilesCount = 0;

    try {
      if (scopes.mainConfig && scopes.mainConfig.files.length > 0) {
        const hasSrcPrefix = scopes.mainConfig.files.every((f) => /^src\//i.test(f));
        const deltaSrcDir = hasSrcPrefix ? join(deltaRoot, 'src') : deltaRoot;
        const relFiles = scopes.mainConfig.files
          .map((f) => (hasSrcPrefix ? f.slice(4) : f));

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
          ];
          const t0 = Date.now();
          const res = await runDesignerProcess(exePath, args, { spawnFn, timeoutMs });
          const logText = readLogText(logFile);
          steps.push({
            scope: 'main_config',
            filesCount: relFiles.length,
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
        const snapshotExtDir = ext.snapshotExtDir;
        const logFile = join(workTmp, `load-ext-${ext.dirName}.log`);
        const args = [
          'DESIGNER',
          ...connArgs,
          '/LoadConfigFromFiles', snapshotExtDir,
          '-Extension', ext.name,
          ...(doUpdateDb ? ['/UpdateDBCfg', '-Extension', ext.name] : []),
          '/Out', logFile,
          '/DisableStartupDialogs',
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
  }, { lockRoot });
}
