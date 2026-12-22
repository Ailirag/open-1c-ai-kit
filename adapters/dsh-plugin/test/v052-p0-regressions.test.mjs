import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { deflateRawSync } from 'node:zlib';

import {
  STARTING_GRACE_SEC,
  evaluateJobProgress,
  getBaseAJobKey,
  getPsStateFilePath,
  readJobRecord,
  resolveDetachedJobOutcome,
  writeJobRecordAtomic,
} from '../cr-job-tracker.js';
import {
  CR_UPDATE_TIMEOUT_SEC,
  buildBackgroundWrapperSpawnOptions,
  explainCrAccessError,
} from '../cr-repo-manager.js';
import {
  buildIbcmdSandboxImportArgs,
  classifyOnecLoadFailure,
  cleanupStaleWorkbenchTempEntries,
  describeProcessFailure,
  ensureBaseBranchCheckedOut,
  executeCrSandboxSync,
  gitSafeDirectoryArgs,
  gitSubcommandLabel,
  importXmlViaFileBase,
  isNetworkLikeDumpDir,
  replaceDumpDirContents,
  verifyDumpedXmlTargets,
} from '../cr-sandbox-sync.js';
import { readOfficeOrPdfDocument } from '../document-reader.js';
import {
  EvidenceLedger,
  evaluateToolEvidence,
  parseJunitXml,
  renderEvidenceReceiptHtml,
} from '../evidence-receipt.js';
import { windowsSystemTool } from '../file-acl.js';
import { admitHttpRequest, toLosslessJsonValue } from '../index.js';
import { findMatchingStand, readStandsRegistry, upsertStand } from '../kit-state.js';
import { runNativeJobBody, startNativeDshJob } from '../native-job.js';
import {
  checkBslPathWithRustAnalyzer,
  checkVendorSupportGuard,
  getSupportMapCacheSize,
  isAutonomousExternalObjectPath,
  isValidCompleteJsonl,
  parseParentConfigurationsBin,
  stripNtfsAdsSuffix,
} from '../onec-guards.js';
import { build1cExternalArtifact, buildIbcmdArgsForAction } from '../platform-tools.js';
import {
  JobStatusThrottle,
  checkDiskHeadroom,
  classify1cOperationError,
  isBaseBWriteBlocked,
  recordDeliveryState,
  resetBaseBIntegrityLock,
  validateConfigDumpInfo,
} from '../sandbox-hardening.js';

test('P0-01: EvidenceLedger anti-false-PASS, coveredFiles, TOCTOU hash, fallbackLatest isolation & JUnit passed>0', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-p001-'));
  try {
    const f1 = join(sandbox, 'A.bsl');
    const f2 = join(sandbox, 'B.bsl');
    await writeFile(f1, '// A v1', 'utf8');
    await writeFile(f2, '// B v1', 'utf8');

    const ledger = new EvidenceLedger();
    ledger.recordModifiedFile('sess-1', f1);
    ledger.recordModifiedFile('sess-1', f2);

    // 1. Degraded / skipped / background / unscoped checks MUST NOT verify files
    const degradedEv = evaluateToolEvidence('onec_check_bsl', { path: f1 }, { ok: true, bslCheckDegraded: true, filesChecked: 1 });
    ledger.recordCheck('sess-1', degradedEv);
    const skippedEv = evaluateToolEvidence('onec_check_bsl', { path: f1 }, { ok: true, skipped: true });
    ledger.recordCheck('sess-1', skippedEv);
    const bgEv = evaluateToolEvidence('onec_build_artifact', { action: 'check_config', sourcePath: f1 }, { ok: true, inProgress: true });
    ledger.recordCheck('sess-1', bgEv);
    const zeroFilesEv = evaluateToolEvidence('onec_check_bsl', { path: sandbox }, { ok: true, filesChecked: 0, verified: false });
    ledger.recordCheck('sess-1', zeroFilesEv);

    let snap = ledger.buildSnapshot('sess-1');
    assert.equal(snap.overallStatus, 'UNVERIFIED');
    assert.equal(snap.summary.checksSkipped, 1);
    assert.equal(snap.summary.checksDegraded, 2); // degraded + zeroFiles (verified: false)

    // 2. Partial coverage (only f1 checked) leaves overallStatus UNVERIFIED (f2 still unverified)
    const evF1 = evaluateToolEvidence('onec_check_bsl', { path: f1 }, {
      ok: true,
      verified: true,
      filesChecked: 1,
      checkedFiles: [f1],
    });
    ledger.recordCheck('sess-1', evF1);
    snap = ledger.buildSnapshot('sess-1');
    assert.equal(snap.overallStatus, 'UNVERIFIED');
    assert.equal(snap.summary.verifiedFilesCount, 1);
    assert.equal(snap.summary.unverifiedFilesCount, 1);

    // 3. TOCTOU: pre-check hash differs from current disk content -> STALE!
    const evF2Stale = evaluateToolEvidence('onec_check_bsl', { path: f2 }, {
      ok: true,
      verified: true,
      filesChecked: 1,
      checkedFiles: [f2],
      checkedFileHashes: { [resolve(f2)]: 'deadbeef0000' },
    });
    ledger.recordCheck('sess-1', evF2Stale);
    snap = ledger.buildSnapshot('sess-1');
    assert.equal(snap.overallStatus, 'STALE');
    assert.equal(snap.summary.staleFilesCount, 1);

    // 4. fallbackLatest NEVER substitutes another session for an explicit non-default sessionId
    const explicitEmpty = ledger.buildSnapshot('explicit-other-session', { fallbackLatest: true });
    assert.equal(explicitEmpty.sessionId, 'explicit-other-session');
    assert.equal(explicitEmpty.files.length, 0);

    // 5. JUnit all-skipped (passed === 0) must NOT be ok
    const allSkipped = parseJunitXml('<testsuite name="S"><testcase name="T1"><skipped/></testcase></testsuite>');
    assert.equal(allSkipped.passed, 0);
    assert.equal(allSkipped.ok, false);

    // 6. HTML rendering includes pills for BG/SKIP/DEGRADED
    const html = renderEvidenceReceiptHtml(snap);
    assert.match(html, /SKIP|DEGRADED|BG/);
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('P0-02: BSL checker rejects empty dir as unverified, rejects truncated JSONL/killed process, returns checkedFileHashes', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-p002-'));
  try {
    // 1. Empty dir -> ok: true, verified: false, checkLevel: 'none', filesChecked: 0
    const emptyRes = await checkBslPathWithRustAnalyzer(sandbox, {
      execRunner: async () => ({ stdout: '' }),
    });
    assert.equal(emptyRes.ok, true);
    assert.equal(emptyRes.verified, false);
    assert.equal(emptyRes.checkLevel, 'none');
    assert.deepEqual(emptyRes.checkedFiles, []);

    // 2. Truncated JSONL line or killed process MUST NOT return clean full pass
    const modFile = join(sandbox, 'Mod.bsl');
    await writeFile(modFile, 'Процедура Тест()\r\nКонецПроцедуры\r\n', 'utf8');

    assert.equal(isValidCompleteJsonl('{"type":"file","diagnostics":['), false);
    assert.equal(isValidCompleteJsonl('{"type":"done"}\n'), true);

    const killedRes = await checkBslPathWithRustAnalyzer(modFile, {
      execRunner: async () => {
        const err = new Error('timed out');
        err.killed = true;
        err.signal = 'SIGTERM';
        err.stdout = '{"type":"file","diagnostics":[]}';
        throw err;
      },
    });
    assert.equal(killedRes.bslCheckDegraded, true);
    assert.equal(killedRes.verified, false);

    const truncRes = await checkBslPathWithRustAnalyzer(modFile, {
      execRunner: async () => ({
        stdout: '{"type":"file","path":"Mod.bsl","diagnostics":[{"code":"ParseError"',
      }),
    });
    assert.equal(truncRes.bslCheckDegraded, true);
    assert.equal(truncRes.verified, false);

    // 3. Clean full run returns verified: true + checkedFiles + checkedFileHashes
    const okRes = await checkBslPathWithRustAnalyzer(modFile, {
      execRunner: async () => ({ stdout: '{"type":"done"}\n' }),
    });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.verified, true);
    assert.equal(okRes.filesChecked, 1);
    assert.deepEqual(okRes.checkedFiles, [resolve(modFile)]);
    assert.match(okRes.checkedFileHashes[resolve(modFile)], /^[0-9a-f]{64}$/);
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('P0-03/05/08: native-job contract, lossless JSON, document-reader no undefined hint, fail-closed admitHttpRequest', async () => {
  // 1. runNativeJobBody catches throws and prefixes Ошибка:
  const errSummary = await runNativeJobBody({
    label: 'Test',
    runFn: async () => { throw new Error('boom'); },
  });
  assert.match(errSummary, /^Ошибка:/);

  // 2. startNativeDshJob handles string ID and { id } return, never rejects done
  let handleRef = null;
  let specRef = null;
  const { id, started } = startNativeDshJob({
    start(spec) {
      specRef = spec;
      handleRef = spec.run({ id: 'j1' });
      return 'j1';
    },
  }, {
    kind: 'test',
    label: 'Test Job',
    toolCallId: 'tc-1',
    work: async () => 'Ошибка: failed',
  });
  assert.equal(id, 'j1');
  assert.equal(started, true);
  assert.deepEqual(specRef.toolCall, { callId: 'tc-1', rootCallId: 'tc-1' });
  const res = await handleRef.done;
  assert.deepEqual(res, { status: 'completed', exitCode: 1, detail: 'Ошибка: failed', result: 'Ошибка: failed' });

  // 3. toLosslessJsonValue handles circular, undefined, NaN, Infinity, BigInt, Date, Map, Set
  const circ = { a: 1, drop: undefined, nan: NaN, inf: Infinity, big: 99n, dt: new Date('2026-01-01T00:00:00Z') };
  circ.self = circ;
  const clean = toLosslessJsonValue(circ);
  assert.equal('drop' in clean, false);
  assert.equal(clean.nan, null);
  assert.equal(clean.inf, null);
  assert.equal(clean.big, '99');
  assert.equal(clean.dt, '2026-01-01T00:00:00.000Z');
  assert.equal(clean.self, '[Circular]');
  assert.doesNotThrow(() => JSON.stringify(clean));

  // 4. document-reader omits `hint` key on text-rich PDF (no undefined value)
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-pdf-'));
  try {
    const pdfPath = join(sandbox, 'text.pdf');
    const body = '%PDF-1.4\n1 0 obj\n<< /Length 80 >>\nstream\nBT /F1 12 Tf (Hello World from 1C AI Kit document reader test!) Tj ET\nendstream\nendobj\n%%EOF';
    await writeFile(pdfPath, body, 'latin1');
    const pdfRes = readOfficeOrPdfDocument(pdfPath);
    assert.equal(pdfRes.ok, true);
    assert.equal(pdfRes.isLikelyScan, false);
    assert.equal('hint' in pdfRes, false, 'non-scan PDF must omit hint key rather than setting undefined');
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }

  // 5. admitHttpRequest fails closed on non-loopback when no peer and no connection service
  const out = { status: 0 };
  const fakeRes = { writeHead(c) { out.status = c; }, end() {} };
  const allowedRemote = await admitHttpRequest({}, { socket: { remoteAddress: '203.0.113.10' } }, fakeRes, undefined);
  assert.equal(allowedRemote, false);
  assert.equal(out.status, 403);
});

test('P0-06/07/09/10: cr-job-tracker sidecar, spawn options, verifyDumpedXmlTargets, git helpers, sandbox-hardening, file-acl', async () => {
  // 1. Windows spawn options: detached false on win32, true on linux
  assert.equal(buildBackgroundWrapperSpawnOptions({}, null, 'win32').detached, false);
  assert.equal(buildBackgroundWrapperSpawnOptions({}, null, 'linux').detached, true);
  assert.equal(CR_UPDATE_TIMEOUT_SEC, 4200);
  assert.match(explainCrAccessError('Ошибка разделения доступа'), /onec_cr_sandbox_sync/);

  // 2. Sidecar merge: node terminal status overrides stale PS running status
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-p006-'));
  try {
    const jobFile = join(sandbox, 'j.json');
    const psFile = getPsStateFilePath(jobFile);
    writeJobRecordAtomic(jobFile, { jobId: 'j1', status: 'cancelled', statusSetBy: 'node', error: 'stopped' });
    await writeFile(psFile, JSON.stringify({ status: 'running', platformPid: 99999 }), 'utf8');
    const merged = readJobRecord(jobFile);
    assert.equal(merged.status, 'cancelled');
    assert.equal(merged.platformPid, 99999);

    // STARTING_GRACE_SEC keeps brand-new starting job alive without platformPid
    const evStart = evaluateJobProgress({
      status: 'starting',
      startedAt: new Date().toISOString(),
      wrapperPid: 0,
      platformPid: 0,
    }, { processChecker: () => ({ alive: false }) });
    assert.equal(evStart.status, 'starting');
    assert.equal(STARTING_GRACE_SEC, 120);

    // resolveDetachedJobOutcome tolerates 2 transient misses, finishes with error on 3rd
    assert.equal(resolveDetachedJobOutcome({ err: new Error('EAGAIN'), prevMisses: 0 }).action, 'wait');
    assert.equal(resolveDetachedJobOutcome({ err: new Error('EAGAIN'), prevMisses: 1 }).action, 'wait');
    const miss3 = resolveDetachedJobOutcome({ err: new Error('EAGAIN'), prevMisses: 2 });
    assert.equal(miss3.action, 'finish');
    assert.equal(miss3.ok, false);
    const settled = resolveDetachedJobOutcome({ res: { ok: true, inProgress: false } });
    assert.equal(settled.action, 'finish');
    assert.equal(settled.ok, true);

    // getBaseAJobKey normalizes file and server targets
    assert.equal(getBaseAJobKey({ ibFilePath: 'C:\\Dev\\IB\\' }), resolve('C:\\Dev\\IB\\'));
    assert.match(getBaseAJobKey({ ibServer: 'SRV', ibRef: 'Ref1' }), /_bases[\\/]srv__ref1$/i);

    // verifyDumpedXmlTargets rejects missing Configuration.xml
    const vFail = verifyDumpedXmlTargets([{ targetDir: sandbox, extensionName: '' }], sandbox);
    assert.equal(vFail.ok, false);
    await writeFile(join(sandbox, 'Configuration.xml'), '<MetaDataObject/>', 'utf8');
    assert.equal(verifyDumpedXmlTargets([{ targetDir: sandbox, extensionName: '' }], sandbox).ok, true);

    // isNetworkLikeDumpDir
    assert.equal(isNetworkLikeDumpDir('\\\\srv\\share\\xml'), true);
    assert.equal(isNetworkLikeDumpDir('Z:\\xml'), true);
    assert.equal(isNetworkLikeDumpDir('C:\\xml'), false);

    // gitSafeDirectoryArgs + gitSubcommandLabel
    const safeArgs = gitSafeDirectoryArgs(sandbox);
    assert.equal(safeArgs[0], '-c');
    assert.ok(safeArgs[1].startsWith('safe.directory='));
    assert.equal(gitSubcommandLabel(['-c', 'core.quotepath=false', 'commit', '-m', 'secret']), 'commit');

    // ensureBaseBranchCheckedOut on unborn repo
    const calls = [];
    const unborn = await ensureBaseBranchCheckedOut(sandbox, 'main', {
      gitRunner: async (_cmd, a) => {
        calls.push(a);
        if (a.includes('rev-parse')) {
          const e = new Error('not found');
          e.code = 1;
          throw e;
        }
        return { stdout: '', stderr: '' };
      },
    });
    assert.equal(unborn.created, true);
    assert.ok(calls.some((a) => a.includes('symbolic-ref') && a.includes('refs/heads/main')));

    // replaceDumpDirContents preserves .git and replaces XML atomically
    const targetDir = join(sandbox, 'target');
    const freshDir = join(sandbox, 'fresh');
    await mkdir(join(targetDir, '.git'), { recursive: true });
    await writeFile(join(targetDir, '.git', 'HEAD'), 'ref: refs/heads/main', 'utf8');
    await writeFile(join(targetDir, 'OldFile.xml'), 'old', 'utf8');
    await mkdir(freshDir, { recursive: true });
    await writeFile(join(freshDir, 'Configuration.xml'), '<MetaDataObject/>', 'utf8');
    replaceDumpDirContents(targetDir, freshDir);
    assert.equal(verifyDumpedXmlTargets([{ targetDir }], targetDir).ok, true);

    // sandbox-hardening: validateConfigDumpInfo, classify1cOperationError, checkDiskHeadroom, deliveryLedger, JobStatusThrottle
    const badDumpInfo = join(sandbox, 'bad-ConfigDumpInfo.xml');
    await writeFile(badDumpInfo, '<?xml version="1.0"?><MetaDataObject/>', 'utf8');
    assert.equal(validateConfigDumpInfo(badDumpInfo).code, 'CORRUPT_CONFIG_DUMP_INFO');
    const goodDumpInfo = join(sandbox, 'good-ConfigDumpInfo.xml');
    await writeFile(goodDumpInfo, '<?xml version="1.0"?><ConfigDumpInfo formatVersion="2.17"/>', 'utf8');
    assert.equal(validateConfigDumpInfo(goodDumpInfo).ok, true);

    const brokenClass = classify1cOperationError('Нарушена целостность структуры конфигурации');
    assert.equal(brokenClass.code, 'DB_INTEGRITY_ERROR');
    assert.equal(brokenClass.stopFurtherWrites, true);
    assert.equal(classifyOnecLoadFailure('Нарушена целостность структуры конфигурации').code, 'config_broken');

    const lowDisk = checkDiskHeadroom([{ label: 'ws', path: sandbox, minFreeGb: 5 }], {
      statfsImpl: () => ({ bavail: 1024, bsize: 4096 }),
    });
    assert.equal(lowDisk.ok, false);
    assert.equal(lowDisk.code, 'LOW_DISK_SPACE');

    let ledger = recordDeliveryState({}, { baseBKey: 'b1', stage: 'loadedToEditor', integrityBroken: true, error: 'corrupt' });
    assert.equal(isBaseBWriteBlocked(ledger, 'b1').blocked, true);
    ledger = resetBaseBIntegrityLock(ledger, 'b1');
    assert.equal(isBaseBWriteBlocked(ledger, 'b1').blocked, false);

    const throttle = new JobStatusThrottle({ minIntervalMs: 30_000 });
    assert.equal(throttle.check('j1', { hasNativePush: true, now: 1000 }).throttled, false);
    assert.equal(throttle.check('j1', { hasNativePush: true, now: 5000 }).throttled, true);
    assert.equal(throttle.check('j1', { hasNativePush: true, isTerminal: true, now: 6000 }).throttled, false);

    // describeProcessFailure & cleanupStaleWorkbenchTempEntries
    const desc = describeProcessFailure({ code: 1, stderr: 'bad param', stdout: '[INFO] ok' });
    assert.match(desc.text, /bad param/);
    const staleTmp = join(sandbox, 'onec-ibcmd-probe-deadbeef');
    await mkdir(staleTmp, { recursive: true });
    const cleaned = cleanupStaleWorkbenchTempEntries({ tempRoot: sandbox, maxAgeMs: 0, now: Date.now() + 10000 });
    assert.equal(cleaned.removed, 1);

    // importXmlViaFileBase executes 4 ibcmd steps
    const viaSteps = [];
    await importXmlViaFileBase({
      runner: async (_exe, argv) => { viaSteps.push(argv.slice(0, 3).join(' ')); return { stdout: 'ok', stderr: '' }; },
      ibcmdPath: 'ibcmd',
      workspaceDir: sandbox,
      workDir: join(sandbox, 'via'),
      baseFlags: ['--config=srv.yml'],
    });
    assert.deepEqual(viaSteps, ['infobase create --db-path=' + resolve(join(sandbox, 'via', 'via-file-base')), 'infobase config import', 'infobase config save', 'infobase config load']);

    // file-acl windowsSystemTool
    if (process.platform === 'win32') {
      assert.match(windowsSystemTool('icacls.exe'), /System32\\icacls\.exe$/i);
    }
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('P0-11: Support Guard v6 structural parser (K>=2, raw DEFLATE, global G=1, ADS strip, autonomous EPF/ERF)', async () => {
  const uuidLocked = '11111111-1111-1111-1111-111111111111';
  const uuidEditable = '22222222-2222-2222-2222-222222222222';
  const parent1 = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
  const parent2 = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
  const cfg1 = 'cccccccc-cccc-cccc-cccc-cccccccccccc';
  const cfg2 = 'dddddddd-dddd-dddd-dddd-dddddddddddd';

  // Multi-section v6 payload with inter-section `0,0` and escaped quotes `""`
  const v6Text = `{6,0,2,${parent1},1,${cfg1},"1.0","Vendor ""A""","Cfg1",1,0,0,${uuidLocked},${parent1},0,0,${parent2},1,${cfg2},"2.0","Vendor B","Cfg2",1,1,0,${uuidEditable},${parent2}}`;
  const parsedRaw = parseParentConfigurationsBin(deflateRawSync(Buffer.from(v6Text, 'utf8')));
  assert.equal(parsedRaw.format, 'v6');
  assert.equal(parsedRaw.sectionCount, 2);
  assert.equal(parsedRaw.supportByUuid.get(uuidLocked), 0);
  assert.equal(parsedRaw.supportByUuid.get(uuidEditable), 1);

  // ADS stripping preserves drive letters and \\?\ prefix
  assert.equal(stripNtfsAdsSuffix('C:\\cfg\\Catalogs\\Items.xml::$DATA'), 'C:\\cfg\\Catalogs\\Items.xml');
  assert.equal(stripNtfsAdsSuffix('\\\\?\\D:\\cfg\\Rights.xml:stream'), '\\\\?\\D:\\cfg\\Rights.xml');

  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-p011-'));
  try {
    await mkdir(join(sandbox, 'Ext'), { recursive: true });
    await mkdir(join(sandbox, 'Catalogs'), { recursive: true });
    await writeFile(join(sandbox, 'Configuration.xml'), '<MetaDataObject><Configuration/></MetaDataObject>', 'utf8');
    await writeFile(join(sandbox, 'Ext', 'ParentConfigurations.bin'), deflateRawSync(Buffer.from(v6Text, 'utf8')));
    await writeFile(join(sandbox, 'Catalogs', 'LockedCat.xml'), `<MetaDataObject><Catalog uuid="${uuidLocked}"/></MetaDataObject>`, 'utf8');

    // ADS path MUST still be blocked by Support Guard
    const adsGuard = checkVendorSupportGuard(`${join(sandbox, 'Catalogs', 'LockedCat.xml')}::$DATA`);
    assert.equal(adsGuard.protected, true);
    assert.ok(getSupportMapCacheSize() <= 4);

    // Autonomous ExternalDataProcessor nested inside config dir is NOT mistakenly treated as part of main config
    const epfDir = join(sandbox, 'Tools', 'MyTool');
    await mkdir(join(epfDir, 'Ext'), { recursive: true });
    await writeFile(join(sandbox, 'Tools', 'MyTool.xml'), '<MetaDataObject><ExternalDataProcessor uuid="99999999-9999-9999-9999-999999999999"/></MetaDataObject>', 'utf8');
    await writeFile(join(epfDir, 'Ext', 'ObjectModule.bsl'), '// epf', 'utf8');
    assert.equal(isAutonomousExternalObjectPath(join(epfDir, 'Ext', 'ObjectModule.bsl')), true);
    assert.equal(checkVendorSupportGuard(join(epfDir, 'Ext', 'ObjectModule.bsl')).protected, false);
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('P0-12: Stand deduplication never collides IPv4/ports and coerces allow_write strictly', async () => {
  const stands = {
    srv1: { kind: 'server', server: '192.0.2.1:1541', ref: 'ut_dev' },
    srv_p2: { kind: 'server', server: 'app-dev.local:2541', ref: 'ut_dev' },
  };
  assert.equal(findMatchingStand(stands, { kind: 'server', server: '192.0.2.2:1541', ref: 'ut_dev' }), '');
  assert.equal(findMatchingStand(stands, { kind: 'server', server: '192.0.2.1:1541', ref: 'ut_dev' }), 'srv1');
  assert.equal(findMatchingStand(stands, { kind: 'server', server: 'app-dev.local:1541', ref: 'ut_dev' }), '');
  assert.equal(findMatchingStand(stands, { kind: 'server', server: 'app-dev:2541', ref: 'ut_dev' }), 'srv_p2');

  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-p012-'));
  try {
    const standsFile = join(sandbox, 'stands.json');
    await upsertStand(standsFile, 'st_bad_aw', {
      kind: 'http',
      url: 'http://localhost/dev1',
      role: 'dev',
      allow_write: 'false',
    });
    const reg = await readStandsRegistry(standsFile);
    assert.equal(reg.stands.st_bad_aw.allow_write, false, 'string "false" must coerce to false');

    // Legacy JSON file with allow_write: "false" on disk is also normalized strictly on read
    await writeFile(standsFile, JSON.stringify({
      default: 'legacy',
      stands: { legacy: { kind: 'http', url: 'http://localhost/dev2', role: 'dev', allow_write: 'false' } },
    }), 'utf8');
    const regLegacy = await readStandsRegistry(standsFile);
    assert.equal(regLegacy.stands.legacy.allow_write, false);
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('P0-13/14: check_config returns ok:false on severity error and ibcmd 8.3.x never passes --threads= on import/check', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-p013-'));
  try {
    const binDir = join(sandbox, 'bin');
    const fileIb = join(sandbox, 'ib');
    const ext = process.platform === 'win32' ? '.exe' : '';
    await mkdir(binDir, { recursive: true });
    await mkdir(fileIb, { recursive: true });
    await writeFile(join(binDir, `ibcmd${ext}`), 'stub');
    await writeFile(join(binDir, `1cv8${ext}`), 'stub');

    for (const action of ['compile_epf', 'compile_erf', 'compile_cf', 'compile_cfe', 'check_config']) {
      const steps = buildIbcmdArgsForAction({
        action,
        dbPath: fileIb,
        sourcePath: join(sandbox, 'src.xml'),
        outputPath: join(sandbox, 'out.epf'),
        extensionName: action === 'compile_cfe' ? 'DemoExt' : '',
      });
      assert.ok(Array.isArray(steps), `${action} should return command steps`);
      assert.ok(!steps.flat().some((a) => String(a).startsWith('--threads=')), `${action} must not pass --threads=`);
    }

    const impArgs = buildIbcmdSandboxImportArgs({ devBasePath: fileIb, workspaceDir: sandbox, dataDir: sandbox, files: ['A.bsl'] });
    assert.ok(!impArgs.importArgs.some((a) => String(a).startsWith('--threads=')));

    // check_config with exit 0 but error diagnostic in stdout MUST return ok: false
    const checkRes = await build1cExternalArtifact({
      action: 'check_config',
      platformPath: binDir,
      stand: { file_path: fileIb },
      engine: 'ibcmd',
      execRunner: async () => ({
        stdout: 'Ошибка: ОбщийМодуль.Тест.Модуль(10,5): Переменная не определена (НеизвестнаяПеременная)',
        stderr: '',
      }),
    });
    assert.equal(checkRes.ok, false);
    assert.ok(checkRes.errorsCount >= 1);
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});
