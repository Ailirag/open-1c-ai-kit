import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

import {
  clearActiveJobPointer,
  evaluateJobProgress,
  findActiveJobForWorkspace,
  findJobById,
  getJobFilePath,
  inspectDumpProgress,
  readJobRecord,
  setActiveJobPointer,
  writeJobRecordAtomic,
} from '../cr-job-tracker.js';
import {
  CR_REPORT_MARKERS_RX,
  detectCrFailureInOutput,
  executeCrRepoOperation,
  looksLikeProdCrTarget,
  redactSecretsInText,
  REPO_OPS_SCRIPT_PATH,
  resolveCrConnectionContext,
  resolveCrProfileSelection,
  sanitizeCrTextArg,
  sanitizeCrVersionArg,
  summarizeCrStatusReport,
  validateCrRepoOperation,
} from '../cr-repo-manager.js';
import {
  assertDistinctSandboxTarget,
  buildIbcmdBaseAExportArgs,
  buildIbcmdSandboxImportArgs,
  buildIbcmdServerConfigYaml,
  decodeWindowsCliBuffer,
  executeCrSandboxSync,
  mapXmlPathsTo1cObjects,
  normalizeCrBindingEntry,
  parseCrHistoryReport,
  parseCrLockedObjects,
  parseCrRepoAddress,
  routeWorkspaceFilesByBinding,
  runExecNoStdin,
  throwIfOnecLoadLogHasError,
} from '../cr-sandbox-sync.js';
import {
  build1cExternalArtifact,
  buildIbcmdArgsForAction,
  check1cXmlSourceIntegrity,
  decode1cLogBuffer,
  inspect1cClientConfCfg,
  parse1cCheckConfigProblems,
  resolveDefault1cClientConfPath,
  resolvePreferred1cExecutable,
  resolvePreferredIbcmd,
  selectPreferredPlatformEntry,
  syncUnsafeActionProtectionConfCfg,
  validateUnsafeActionRegex,
} from '../platform-tools.js';

const execFileAsync = promisify(execFile);

test('decodeWindowsCliBuffer decodes UTF-8 and OEM CP866 Russian text', () => {
  assert.equal(decodeWindowsCliBuffer(Buffer.from('Привет UTF-8', 'utf8')), 'Привет UTF-8');
  // CP866 bytes for "Ошибка Ёё" -> О(0x8E) ш(0xE8) и(0xA8) б(0xA1) к(0xAA) а(0xA0) ' '(0x20) Ё(0xF0) ё(0xF1)
  const cp866Buf = Buffer.from([0x8e, 0xe8, 0xa8, 0xa1, 0xaa, 0xa0, 0x20, 0xf0, 0xf1]);
  assert.equal(decodeWindowsCliBuffer(cp866Buf, { forceCp866: true }), 'Ошибка Ёё');
  assert.equal(decodeWindowsCliBuffer(Buffer.alloc(0)), '');
});

test('throwIfOnecLoadLogHasError detects errors after 7000 chars (before 6000-char truncation)', () => {
  const cleanLog = `${'OK line\n'.repeat(1000)}Done.`;
  assert.doesNotThrow(() => throwIfOnecLoadLogHasError(cleanLog, 'ibcmd'));

  const padding = 'x'.repeat(7200);
  const lateErrorLog = `${padding}\nОшибка: Неизвестный объект метаданных CommonModule.Отсутствует\nЗавершено.`;
  assert.throws(
    () => throwIfOnecLoadLogHasError(lateErrorLog, '1cv8 DESIGNER'),
    (err) => {
      assert.match(err.message, /Неизвестный объект метаданных/);
      assert.ok(String(err.stderr || '').includes('CommonModule.Отсутствует'));
      return true;
    },
  );
});

test('parseCrRepoAddress and normalizeCrBindingEntry handle Cyrillic CFE names without collisions', () => {
  const parsed = parseCrRepoAddress('tcp://cr-dev.local:1542/MyRepo/Sub');
  assert.deepEqual(parsed, {
    isUrl: true,
    repoHost: 'cr-dev.local',
    repoPort: 1542,
    repoName: 'MyRepo/Sub',
  });
  const plain = parseCrRepoAddress('\\MyRepo\\');
  assert.equal(plain.isUrl, false);
  assert.equal(plain.repoName, 'MyRepo');

  const cfDefaults = { repoHost: 'cr-dev.local', repoPort: 1542, repoName: 'MainRepo', repoUser: 'dev' };
  const ext1 = normalizeCrBindingEntry({ kind: 'cfe', extensionName: 'РасширениеУчета', repoName: 'Ext1' }, 0, cfDefaults, 'multi_root');
  const ext2 = normalizeCrBindingEntry({ kind: 'cfe', extensionName: 'РасширениеОплаты', repoName: 'Ext2' }, 1, cfDefaults, 'multi_root');
  const extNoDefaultHost = normalizeCrBindingEntry({ kind: 'cfe', extensionName: 'Тест', inheritAuthFromCf: false }, 2, {}, 'flat');

  assert.match(ext1.id, /^cfe_rasshirenieucheta_[0-9a-f]{4}$/);
  assert.match(ext2.id, /^cfe_rasshirenieoplaty_[0-9a-f]{4}$/);
  assert.notEqual(ext1.id, ext2.id);
  assert.equal(ext1.subdir, 'src/cfe/РасширениеУчета');
  assert.equal(ext1.repoHost, 'cr-dev.local');
  assert.equal(extNoDefaultHost.repoHost, '');
});

test('validateCrRepoOperation enforces prod, root, forbidden ops, policy, and force guards', () => {
  // Forbidden operations
  assert.equal(validateCrRepoOperation({ operation: 'bind' }).ok, false);
  assert.equal(validateCrRepoOperation({ operation: 'unbind' }).ok, false);
  assert.equal(validateCrRepoOperation({ operation: 'create' }).ok, false);

  // Prod targets blocked
  assert.equal(validateCrRepoOperation({ operation: 'status', contour: 'prod' }).ok, false);
  assert.equal(validateCrRepoOperation({ operation: 'status', ibServer: 'app-prod', ibRef: 'db_dev' }).ok, false);
  assert.equal(validateCrRepoOperation({ operation: 'status', ibServer: 'app-dev', ibRef: 'erp_prod' }).ok, false);
  assert.equal(looksLikeProdCrTarget({ ibServer: 'app-dev', ibRef: 'dev_01' }), false);

  // Wildcards blocked
  assert.equal(validateCrRepoOperation({ operation: 'lock', objects: ['*'] }).ok, false);
  assert.equal(validateCrRepoOperation({ operation: 'lock', objects: ['Configuration'] }).ok, false);

  // Commit policy (allowAgentCommit=false by default)
  const commitBlocked = validateCrRepoOperation({ operation: 'commit', objects: ['CommonModule.Test'], comment: 'TASK-10: fix' });
  assert.equal(commitBlocked.ok, false);
  assert.equal(commitBlocked.blockedByPolicy, true);
  assert.equal(
    validateCrRepoOperation({ operation: 'commit', objects: ['CommonModule.Test'], comment: 'TASK-10: fix', allowAgentCommit: true }).ok,
    true,
  );

  // Root config protection & allowLoadToBaseA policy
  const rootBlocked = validateCrRepoOperation({
    operation: 'load-files',
    sourceDir: 'C:\\src',
    files: ['Configuration.xml'],
  });
  assert.equal(rootBlocked.ok, false);
  assert.equal(rootBlocked.blockedByRootConfig, true);

  const loadPolicyBlocked = validateCrRepoOperation({
    operation: 'load-files',
    sourceDir: 'C:\\src',
    files: ['CommonModules/Test/Ext/Module.bsl'],
  });
  assert.equal(loadPolicyBlocked.ok, false);
  assert.equal(loadPolicyBlocked.blockedByPolicy, true);

  const loadAllowed = validateCrRepoOperation({
    operation: 'load-files',
    sourceDir: 'C:\\src',
    files: ['CommonModules/Test/Ext/Module.bsl'],
    allowLoadToBaseA: true,
  });
  assert.equal(loadAllowed.ok, true);

  // Double confirm for force
  assert.equal(validateCrRepoOperation({ operation: 'unlock', objects: ['CommonModule.Test'], force: true }).ok, false);
  assert.equal(validateCrRepoOperation({ operation: 'unlock', objects: ['CommonModule.Test'], force: true, confirmForce: true }).ok, true);

  // CLI injection guards
  assert.throws(() => sanitizeCrTextArg('foo /DumpIB bar', 'comment'), /запрещённую директиву/i);
  assert.throws(() => sanitizeCrTextArg('-force', 'repoUser'), /флага CLI/i);
  assert.throws(() => sanitizeCrVersionArg('12abc', 'versionTo'), /номером версии/i);
  assert.equal(sanitizeCrVersionArg('42', 'versionTo'), '42');
});

test('detectCrFailureInOutput, summarizeCrStatusReport, and redactSecretsInText work cleanly', () => {
  assert.match(detectCrFailureInOutput('Ошибка аутентификации пользователя хранилища', { operation: 'lock' }), /Ошибка аутентификации/);
  // Inside a valid status report, commit comments mentioning auth errors must NOT trigger false failure
  const validReport = 'ONEC_CR_REPORT_META lines=120 maxVersion=45 truncated=true\nКомментарий: исправлена ошибка аутентификации';
  assert.equal(detectCrFailureInOutput(validReport, { operation: 'status' }), '');
  assert.equal(CR_REPORT_MARKERS_RX.test(validReport), true);
  assert.match(summarizeCrStatusReport(validReport, 'tcp://cr-dev:1542/Demo'), /подтверждено.*v45/);
  assert.match(summarizeCrStatusReport('some random output', 'tcp://cr-dev:1542/Demo'), /не подтверждено/);

  const redacted = redactSecretsInText('1cv8 /N admin /P "SuperSecret123" --password=MyPass456');
  assert.ok(!redacted.includes('SuperSecret123'));
  assert.ok(!redacted.includes('MyPass456'));
});

test('resolveCrProfileSelection & resolveCrConnectionContext support multi-profile, CFE inherit, and Base A DB auth', async () => {
  const state = {
    devKit: {
      crRepo: { enabled: true },
      activeCrProfileId: 'p1',
      crProfiles: [
        {
          id: 'p1',
          name: 'Main Dev',
          repoHost: 'cr-dev.local',
          repoPort: 1542,
          repoName: 'MainRepo',
          repoUser: 'dev1',
          repoPasswordEnv: 'TEST_CR_PWD',
          ibServer: 'app-dev',
          ibRef: 'base_a_dev',
          ibDbAuthMode: 'sql',
          ibDbServer: 'sql-dev',
          ibDbName: 'base_a_db',
          ibDbUser: 'sa_dev',
          ibDbPasswordEnv: 'TEST_DB_A_PWD',
          devBaseKind: 'server',
          devBaseDbServer: 'sql-dev',
          devBaseDbName: 'base_b_db',
          devBaseDbAuthMode: 'os',
          workspaceDir: 'C:\\work\\main',
          bindings: [
            { id: 'cf', kind: 'cf', repoName: 'MainRepo', subdir: 'src/cf' },
            { id: 'cfe_ext', kind: 'cfe', extensionName: 'МоеРасширение', repoName: 'ExtRepo', inheritAuthFromCf: true, subdir: 'src/cfe/МоеРасширение' },
          ],
        },
      ],
    },
  };
  const sel = resolveCrProfileSelection({ args: { profileId: 'p1' }, state });
  assert.equal(sel.ok, true);
  assert.equal(sel.profile.id, 'p1');

  const secrets = { TEST_CR_PWD: 'cr_sec_1', TEST_DB_A_PWD: 'db_a_sec_2' };
  const conn = await resolveCrConnectionContext({
    args: { profileId: 'p1', bindingId: 'cfe_ext' },
    state,
    resolveSecret: async (k) => secrets[k] || '',
  });
  assert.equal(conn.ok, true);
  assert.equal(conn.repoHost, 'cr-dev.local');
  assert.equal(conn.repoName, 'ExtRepo');
  assert.equal(conn.repoPwd, 'cr_sec_1');
  assert.equal(conn.effBaseADbAuthMode, 'sql');
  assert.equal(conn.effBaseADbUser, 'sa_dev');
  assert.equal(conn.effBaseADbPassword, 'db_a_sec_2');
  assert.equal(conn.extensionName, 'МоеРасширение');

  // Empty state must NOT default repoHost to any corporate IP
  const emptyConn = await resolveCrConnectionContext({ args: {}, state: {} });
  assert.equal(emptyConn.repoHost, '');
});

test('selectPreferredPlatformEntry, resolvePreferred1cExecutable, and resolvePreferredIbcmd respect prefix & stand priority', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'onec-plat-test-'));
  try {
    const ext = process.platform === 'win32' ? '.exe' : '';
    const v8325 = join(sandbox, '8.3.25.1257', 'bin');
    const v8327a = join(sandbox, '8.3.27.1400', 'bin');
    const v8327b = join(sandbox, '8.3.27.1500', 'bin');
    const v85 = join(sandbox, '8.5.4.2056', 'bin');
    for (const d of [v8325, v8327a, v8327b, v85]) {
      await mkdir(d, { recursive: true });
      await writeFile(join(d, `1cv8${ext}`), 'stub');
      await writeFile(join(d, `ibcmd${ext}`), 'stub');
    }
    await writeFile(join(v8327b, `1cv8c${ext}`), 'stub');

    const platforms = [
      { version: '8.5.4.2056', path: v85 },
      { version: '8.3.27.1400', path: v8327a },
      { version: '8.3.27.1500', path: v8327b },
      { version: '8.3.25.1257', path: v8325 },
    ];

    // Prefix match 8.3.27 -> max 8.3.27.*
    const byPrefix = selectPreferredPlatformEntry(platforms, '8.3.27');
    assert.equal(byPrefix.version, '8.3.27.1500');
    assert.equal(byPrefix.path, v8327b);
    assert.equal(byPrefix.binDir, v8327b);

    // Stand platform overrides global explicitExe
    const standExe = resolvePreferred1cExecutable(platforms, {
      stand: { platform: '8.3.25' },
      explicitExe: join(v85, `1cv8${ext}`),
    });
    assert.equal(standExe, join(v8325, `1cv8${ext}`));

    // Thin client 1cv8c resolution
    const thinExe = resolvePreferred1cExecutable(platforms, { preferredVersion: '8.3.27', exeName: '1cv8c' });
    assert.equal(thinExe, join(v8327b, `1cv8c${ext}`));

    // ibcmd priority with preferredVersion
    const ibcmd = resolvePreferredIbcmd(platforms, join(v85, `1cv8${ext}`), '8.3.27');
    assert.equal(ibcmd, join(v8327b, `ibcmd${ext}`));
  } finally {
    await rm(sandbox, { recursive: true, force: true });
  }
});

test('check1cXmlSourceIntegrity detects Git conflicts, missing/orphan objects, and duplicate child UUIDs', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'onec-xml-int-'));
  try {
    await mkdir(join(sandbox, 'CommonModules', 'ModA', 'Ext'), { recursive: true });
    const sharedUuid = '11111111-2222-3333-4444-555555555555';
    await writeFile(
      join(sandbox, 'Configuration.xml'),
      `<MetaDataObject><Configuration uuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"><ChildObjects><CommonModule>ModA</CommonModule><CommonModule>MissingMod</CommonModule></ChildObjects></Configuration></MetaDataObject>`,
      'utf8',
    );
    await writeFile(
      join(sandbox, 'CommonModules', 'ModA.xml'),
      `<MetaDataObject><CommonModule uuid="bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"><Attribute uuid="${sharedUuid}"/><Form uuid="${sharedUuid}"/></CommonModule></MetaDataObject>`,
      'utf8',
    );
    await writeFile(
      join(sandbox, 'CommonModules', 'OrphanMod.xml'),
      `<MetaDataObject><CommonModule uuid="cccccccc-bbbb-cccc-dddd-eeeeeeeeeeee"></CommonModule></MetaDataObject>`,
      'utf8',
    );
    await writeFile(
      join(sandbox, 'CommonModules', 'ModA', 'Ext', 'Module.bsl'),
      '<<<<<<< HEAD\nА = 1;\n=======\nА = 2;\n>>>>>>> branch\n',
      'utf8',
    );

    const res = check1cXmlSourceIntegrity(sandbox);
    assert.equal(res.ok, false);
    const kinds = new Set(res.errors.map((e) => e.kind));
    assert.ok(kinds.has('merge_conflict'));
    assert.ok(kinds.has('missing_object_file'));
    assert.ok(kinds.has('orphan_object_file'));
    assert.ok(kinds.has('duplicate_uuid'));
  } finally {
    await rm(sandbox, { recursive: true, force: true });
  }
});

test('parse1cCheckConfigProblems handles Designer A1/A2/B and ibcmd formats with semantic codes', () => {
  const log = [
    '{ОбщийМодуль.МойМодуль.Модуль(42,15)}: Переменная не определена (Неизв)',
    '{Документ.Заказ.МодульОбъекта}(10, 5): Обращение к процедуре объекта как к функции',
    'Справочник.Номенклатура.МодульМенеджера',
    '  {(7,3)}: Синтаксическая ошибка',
    '[Error] Документ.Реализация: Ссылка на несуществующий объект',
    '[Warning] ОбщийМодуль.Тест: Предупреждение компиляции',
  ].join('\n');

  const probs = parse1cCheckConfigProblems(log);
  assert.equal(probs.length, 5);
  assert.equal(probs[0].code, 'UNDEFINED_VARIABLE');
  assert.equal(probs[0].line, 42);
  assert.equal(probs[1].code, 'PROC_AS_FUNC');
  assert.equal(probs[1].line, 10);
  assert.equal(probs[2].code, 'SYNTAX_ERROR');
  assert.equal(probs[2].object, 'Справочник.Номенклатура');
  assert.equal(probs[3].code, 'BROKEN_REFERENCE');
  assert.equal(probs[4].severity, 'warning');
});

test('buildIbcmdArgsForAction omits --threads on 8.3.x import/check and build1cExternalArtifact falls back to 1cv8 on empty ibcmd output', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'onec-build-test-'));
  try {
    const ext = process.platform === 'win32' ? '.exe' : '';
    const binDir = join(sandbox, 'bin');
    const srcXml = join(sandbox, 'src', 'MyProc.xml');
    const outEpf = join(sandbox, 'out', 'MyProc.epf');
    const fileIb = join(sandbox, 'dev_ib');
    await mkdir(binDir, { recursive: true });
    await mkdir(join(sandbox, 'src'), { recursive: true });
    await mkdir(fileIb, { recursive: true });
    await writeFile(join(binDir, `1cv8${ext}`), 'stub');
    await writeFile(join(binDir, `ibcmd${ext}`), 'stub');
    await writeFile(srcXml, '<MetaDataObject/>', 'utf8');

    const ibSteps = buildIbcmdArgsForAction({
      action: 'compile_epf',
      dbPath: fileIb,
      sourcePath: srcXml,
      outputPath: outEpf,
    });
    assert.ok(!ibSteps.some((step) => step.some((arg) => arg.startsWith('--threads='))), 'ibcmd import on 1C 8.3.x must NOT pass --threads=');

    const calls = [];
    const res = await build1cExternalArtifact({
      action: 'compile_epf',
      sourcePath: srcXml,
      outputPath: outEpf,
      platformPath: binDir,
      stand: { file_path: fileIb, user: 'Admin', password: 'secret-password' },
      engine: 'auto',
      execRunner: async (exe, args) => {
        calls.push({ exe, args });
        if (exe.includes('ibcmd')) {
          // Simulate exit 0 but empty/missing output file -> triggers fallback!
          return { stdout: 'ibcmd exited 0 without creating file', stderr: '' };
        }
        // Verify /@ param file was used because /P password is present
        assert.equal(args[0], '/@');
        const paramText = await readFile(args[1], 'utf8');
        assert.match(paramText, /\/P\s+"secret-password"/);
        await writeFile(outEpf, 'EPF-BINARY-DATA', 'utf8');
        return { stdout: '', stderr: '' };
      },
    });
    assert.equal(res.ok, true);
    assert.equal(res.engine, 'designer');
    assert.equal(res.ibcmdFallback, true);
    assert.ok(res.outputSizeBytes > 0);
    assert.equal(calls.length, 2);
  } finally {
    await rm(sandbox, { recursive: true, force: true });
  }
});

test('validateUnsafeActionRegex rejects wildcards/prod and syncUnsafeActionProtectionConfCfg manages conf.cfg', async () => {
  assert.equal(validateUnsafeActionRegex('.*').ok, false);
  assert.equal(validateUnsafeActionRegex('^.*$').ok, false);
  assert.equal(validateUnsafeActionRegex('.*prod.*').ok, false);
  assert.equal(validateUnsafeActionRegex('.*(dev|test).*').ok, true);

  const sandbox = await mkdtemp(join(tmpdir(), 'onec-conf-cfg-'));
  try {
    const confPath = join(sandbox, 'conf.cfg');
    await writeFile(confPath, 'UseHwLicenses=1\r\n', 'utf8');
    const syncRes = syncUnsafeActionProtectionConfCfg({
      confPath,
      devKit: {
        unsafeActionProtection: { enabled: true, regex: '.*(dev|sandbox).*' },
        stands: [{ id: 's1', name: 'MyDevBase', kind: 'file', filePath: 'C:\\bases\\my_dev_ib', role: 'dev', disableUnsafeActionProtection: true }],
      },
    });
    assert.equal(syncRes.ok, true);
    assert.equal(syncRes.changed, true);
    assert.ok(existsSync(`${confPath}.bak-onec`));

    const info = inspect1cClientConfCfg(confPath);
    assert.equal(info.hasDirective, true);
    assert.match(info.currentRegex, /my_dev_ib/);

    // Verify default conf path honors ConfLocation=
    const fakeBin = join(sandbox, '1cv8', 'bin');
    const customConfDir = join(sandbox, 'custom-conf');
    await mkdir(join(fakeBin, 'conf'), { recursive: true });
    await writeFile(join(fakeBin, 'conf', 'conf.cfg'), `ConfLocation=${customConfDir}\n`, 'utf8');
    if (process.platform === 'win32') {
      assert.equal(resolveDefault1cClientConfPath(fakeBin), join(customConfDir, 'conf.cfg'));
    }
  } finally {
    await rm(sandbox, { recursive: true, force: true });
  }
});

test('cr-job-tracker atomic writes, active pointers, progress inspection, and stall/crash detection', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'onec-jobs-test-'));
  const prevEnv = process.env.ONEC_CR_JOBS_DIR;
  process.env.ONEC_CR_JOBS_DIR = join(sandbox, 'jobs-root');
  try {
    const wsDir = join(sandbox, 'ws');
    const logFile = join(sandbox, 'dump.log');
    await mkdir(wsDir, { recursive: true });
    await writeFile(join(wsDir, 'Configuration.xml'), '<MetaDataObject/>', 'utf8');
    await writeFile(logFile, 'dumping...', 'utf8');

    const jobFile = getJobFilePath('job-001', wsDir);
    const startedAt = new Date(Date.now() - 400_000).toISOString();
    writeJobRecordAtomic(jobFile, {
      jobId: 'job-001',
      status: 'running',
      platformPid: 999999,
      wrapperPid: 999998,
      outputPath: wsDir,
      logFile,
      startedAt,
      lastActivityAt: startedAt,
      initialFilesCount: 0,
    });
    setActiveJobPointer(wsDir, { jobId: 'job-001', jobFile });

    assert.equal(readJobRecord(jobFile).jobId, 'job-001');
    assert.equal(findJobById('job-001', wsDir).record.status, 'running');

    const snap = inspectDumpProgress(wsDir, logFile, { maxMs: 1500 });
    assert.equal(snap.filesCount, 1);
    assert.ok(snap.logSizeBytes > 0);

    // Stall detection when alive=true and idle >= 300s
    const stallEval = evaluateJobProgress(
      {
        status: 'running',
        platformPid: 1234,
        startedAt,
        lastActivityAt: startedAt,
        lastProgress: { filesCount: 1, logSizeBytes: snap.logSizeBytes, newestMtimeMs: Date.parse(startedAt) },
      },
      {
        nowMs: Date.now(),
        stallThresholdSec: 300,
        processChecker: () => true,
        progressOverride: { filesCount: 1, dirsCount: 0, logSizeBytes: snap.logSizeBytes, newestMtimeMs: Date.parse(startedAt), truncated: false },
      },
    );
    assert.equal(stallEval.status, 'running');
    assert.equal(stallEval.stalled, true);

    // Crashed PID detection when alive=false
    const crashEval = evaluateJobProgress(
      { status: 'running', platformPid: 999999, startedAt },
      { processChecker: () => false, progressOverride: snap },
    );
    assert.equal(crashEval.status, 'failed');

    const active = findActiveJobForWorkspace(wsDir, { processChecker: () => false });
    assert.equal(active.alive, false);
    clearActiveJobPointer(wsDir, 'job-001');
    assert.equal(findActiveJobForWorkspace(wsDir), null);
  } finally {
    if (prevEnv === undefined) delete process.env.ONEC_CR_JOBS_DIR;
    else process.env.ONEC_CR_JOBS_DIR = prevEnv;
    await rm(sandbox, { recursive: true, force: true });
  }
});

test('cr-sandbox-sync apply_dev catches late >7000-char load error and supports predefined retry + 1cv8 fallback', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'onec-sb-test-'));
  try {
    const wsDir = join(sandbox, 'ws');
    const baseB = join(sandbox, 'base_b');
    await mkdir(join(wsDir, 'CommonModules', 'DemoMod', 'Ext'), { recursive: true });
    await mkdir(baseB, { recursive: true });
    await writeFile(join(wsDir, 'Configuration.xml'), '<MetaDataObject><Configuration/></MetaDataObject>', 'utf8');
    await writeFile(join(wsDir, 'CommonModules', 'DemoMod', 'Ext', 'Module.bsl'), '// test', 'utf8');

    const state = {
      devKit: {
        crRepo: { enabled: true },
        crProfiles: [
          {
            id: 'dev',
            name: 'Dev',
            repoHost: 'cr-dev',
            repoName: 'Demo',
            ibFilePath: join(sandbox, 'base_a'),
            devBaseKind: 'file',
            devBasePath: baseB,
            workspaceDir: wsDir,
          },
        ],
      },
    };

    // 1. Late load error (>7000 chars) at exit 0 returns ok:false + needsFullImport:true
    const lateRes = await executeCrSandboxSync({
      args: {
        operation: 'apply_dev',
        profileId: 'dev',
        files: ['CommonModules/DemoMod/Ext/Module.bsl'],
        ibcmdPath: 'ibcmd.exe',
      },
      state,
      ibcmdRunner: async () => ({
        stdout: `${'A'.repeat(7500)}\nНеизвестный объект метаданных: CommonModule.DemoMod\n`,
        stderr: '',
      }),
    });
    assert.equal(lateRes.ok, false);
    assert.equal(lateRes.needsFullImport, true);

    // 2. Predefined error on fullImport -> 1 ibcmd retry -> 1cv8 DESIGNER fallback
    let ibcmdCalls = 0;
    let designerCalls = 0;
    const fbRes = await executeCrSandboxSync({
      args: {
        operation: 'apply_dev',
        profileId: 'dev',
        fullImport: true,
        ibcmdPath: 'ibcmd.exe',
        platformExe: '1cv8.exe',
      },
      state,
      ibcmdRunner: async (_exe, callArgs) => {
        ibcmdCalls += 1;
        assert.ok(!callArgs.some((a) => a.startsWith('--threads=')), 'ibcmd infobase config import must NOT pass --threads= on 1C 8.3.x');
        const err = new Error('Ссылка на неизвестный предопределенный элемент');
        err.stderr = 'Ссылка на неизвестный предопределенный элемент';
        throw err;
      },
      execRunner: async (_exe, callArgs) => {
        designerCalls += 1;
        assert.ok(callArgs.includes('/LoadConfigFromFiles'));
        assert.ok(callArgs.includes('/UpdateDBCfg'));
        return { stdout: 'OK', stderr: '' };
      },
    });
    assert.equal(fbRes.ok, true);
    assert.equal(fbRes.usedDesignerFallback, true);
    assert.equal(fbRes.retriedPredefinedCount, 1);
    assert.equal(ibcmdCalls, 2);
    assert.equal(designerCalls, 1);

    // 3. mapXmlPathsTo1cObjects & routeWorkspaceFilesByBinding order CF before CFE
    const routed = routeWorkspaceFilesByBinding(
      ['src/cfe/MyExt/CommonModules/M1/Ext/Module.bsl', 'src/cf/Catalogs/Items/Forms/ItemForm/Ext/Form/Module.bsl'],
      {
        workspaceLayout: 'multi_root',
        bindings: [
          { id: 'cfe_1', kind: 'cfe', extensionName: 'MyExt', subdir: 'src/cfe/MyExt' },
          { id: 'cf', kind: 'cf', extensionName: '', subdir: 'src/cf' },
        ],
      },
      wsDir,
    );
    assert.equal(routed.groups.length, 2);
    assert.equal(routed.groups[0].binding.kind, 'cf');
    assert.equal(routed.groups[1].binding.kind, 'cfe');

    const mapped = mapXmlPathsTo1cObjects(routed.groups[0].bindingRelativeFiles);
    assert.deepEqual(mapped.objects, ['Catalog.Items']);
    assert.equal(mapped.includeSubordinateRecommended, true);

    // 4. History & lock parsers
    const hist = parseCrHistoryReport('ONEC_CR_REPORT_META lines=100 maxVersion=77 truncated=true\nВерсия: 77\nПользователь: dev\nИзменены:\nCommonModule.DemoMod');
    assert.equal(hist.latestVersion, 77);
    const locks = parseCrLockedObjects('CommonModule.DemoMod - Захвачен пользователем dev1');
    assert.equal(locks.get('commonmodule.demomod')?.owner, 'dev1');

    // 5. Same Base A / Base B guard + YAML builder
    const sameCheck = assertDistinctSandboxTarget({ ibFilePath: baseB, devBaseKind: 'file', devBasePath: baseB });
    assert.equal(sameCheck.ok, false);
    assert.equal(sameCheck.sameInfobase, true);
    const yaml = buildIbcmdServerConfigYaml({ dbms: 'MSSQLServer', dbServer: 'sql-dev', dbName: 'dev_db', dbAuthMode: 'sql', dbUser: 'u1', dbPwd: 'p1' });
    assert.match(yaml, /dbms: "MSSQLServer"/);
    assert.match(yaml, /user: "u1"/);
    const expArgs = buildIbcmdBaseAExportArgs({ dbPath: baseB, workspaceDir: wsDir, incremental: true });
    assert.ok(expArgs.includes('--threads=3'));
    assert.ok(expArgs.includes('--sync'));
    const impArgs = buildIbcmdSandboxImportArgs({ devBasePath: baseB, workspaceDir: wsDir, dataDir: sandbox, files: ['a.bsl'] });
    assert.ok(!impArgs.importArgs.some((a) => a.startsWith('--threads=')), 'ibcmd import files must not pass --threads= on 1C 8.3.x');
  } finally {
    await rm(sandbox, { recursive: true, force: true });
  }
});

test('repo-ops.ps1 DryRun produces XML Objects, /DumpResult, and masks secrets', { skip: process.platform !== 'win32' }, async () => {
  const { stdout } = await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy', 'Bypass',
      '-File', REPO_OPS_SCRIPT_PATH,
      '-Operation', 'lock',
      '-PlatformExe', 'C:\\1cv8\\1cv8.exe',
      '-RepoAddress', 'tcp://cr-dev:1542/Demo',
      '-FilePath', 'C:\\dev\\base_a',
      '-IbAuthMode', '1c',
      '-IbUser', 'admin',
      '-RepoUser', 'dev1',
      '-Objects', 'CommonModule.DemoMod',
      '-IncludeSubordinate',
      '-DryRun',
    ],
    {
      env: {
        ...process.env,
        ONEC_IB_PASSWORD: 'TopSecretIbPassword',
        ONEC_CR_REPO_PASSWORD: 'TopSecretRepoPassword',
      },
      windowsHide: true,
      timeout: 15000,
    },
  );
  const preview = JSON.parse(stdout.trim());
  assert.equal(preview.dryRun, true);
  assert.match(preview.argsLine, /\/DumpResult/);
  assert.match(preview.objectsXml, /xmlns="http:\/\/v8\.1c\.ru\/8\.3\/config\/objects"/);
  assert.match(preview.objectsXml, /fullName="CommonModule\.DemoMod" includeChildObjects="true"/);
  assert.ok(!preview.argsLine.includes('TopSecretIbPassword'));
  assert.ok(!preview.argsLine.includes('TopSecretRepoPassword'));
});

test('decode1cLogBuffer and runExecNoStdin abort on login prompt', async () => {
  assert.equal(decode1cLogBuffer(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('Тест', 'utf8')])), 'Тест');
  await assert.rejects(
    () => runExecNoStdin(process.execPath, ['-e', 'process.stdout.write("Имя пользователя: "); setTimeout(() => {}, 10000);'], { timeout: 5000 }),
    /Требуется аутентификация/i,
  );
});

test('executeCrRepoOperation supports legacy flat calls and detects false success at exit 0', async () => {
  const res = await executeCrRepoOperation({
    operation: 'status',
    platformExe: '1cv8.exe',
    ibPath: 'C:\\dev\\base_a',
    repoUrl: 'tcp://cr-dev:1542/Demo',
    repoUser: 'dev1',
    execRunner: async () => ({ stdout: 'Ошибка аутентификации пользователя', stderr: '' }),
  });
  assert.equal(res.ok, false);
  assert.match(res.error, /Ошибка аутентификации/);

  const okRes = await executeCrRepoOperation({
    operation: 'status',
    platformExe: '1cv8.exe',
    ibPath: 'C:\\dev\\base_a',
    repoUrl: 'tcp://cr-dev:1542/Demo',
    repoUser: 'dev1',
    execRunner: async () => ({ stdout: 'ONEC_CR_REPORT_META lines=40 maxVersion=12 truncated=false', stderr: '' }),
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.connectionConfirmed, true);
});
