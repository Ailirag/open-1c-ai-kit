import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { executeCrSandboxSync } from '../cr-sandbox-sync.js';
import { evaluateToolEvidence } from '../evidence-receipt.js';
import { packageGitBuildArtifact } from '../git-build-manager.js';
import { authorizeStandWrite } from '../infobase-lock.js';
import { createOnecOps } from '../onec-ext-ops.js';
import { extractToolPayload, invokeHostOnecLiteTool } from '../onec-source-cache.js';
import { applyPartialChangesToStand } from '../partial-apply-manager.js';
import { filterTestClientProcesses, infobaseProcessKey, parseVanessaStatus, runVanessaTests } from '../vanessa-runner.js';
import { runYaxunitTests } from '../yaxunit-runner.js';
import { apply, classifyStandCrRoles, executeSyncAndApplyFlow, mapBslCheckToBuildCheck } from '../index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = resolve(__dirname, '..', '..', '..');

function makeTmpDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function createFakeSpawn(handler) {
  return (cmd, args = [], opts = {}) => {
    const child = new EventEmitter();
    child.pid = 51515;
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.kill = () => {
      if (!child._closed) {
        child._closed = true;
        queueMicrotask(() => child.emit('close', 1));
      }
    };
    queueMicrotask(async () => {
      try {
        const res = await handler(cmd, args, opts, child);
        if (child._closed) return;
        if (res?.stdout) child.stdout.emit('data', Buffer.from(res.stdout, 'utf8'));
        if (res?.stderr) child.stderr.emit('data', Buffer.from(res.stderr, 'utf8'));
        if (res?.hang) return;
        child._closed = true;
        child.emit('close', res?.code ?? 0);
      } catch (err) {
        if (!child._closed) {
          child._closed = true;
          child.emit('error', err);
        }
      }
    });
    return child;
  };
}

// ============================================================================
// SKILL YAML: kit/skills/1c-minimal-change/SKILL.md frontmatter
// ============================================================================
test('Astra fix: 1c-minimal-change SKILL.md frontmatter description is safely quoted', () => {
  const skillPath = join(KIT_ROOT, 'kit', 'skills', '1c-minimal-change', 'SKILL.md');
  const raw = readFileSync(skillPath, 'utf8');
  const fmMatch = raw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  assert.ok(fmMatch, 'SKILL.md must have YAML frontmatter');
  const descLine = fmMatch[1].split(/\r?\n/).find((l) => l.startsWith('description:'));
  assert.ok(descLine, 'frontmatter must include description');
  assert.match(descLine, /^description:\s*"[^"]+"$/, 'description containing colons must be double-quoted');
});

// ============================================================================
// P0-01: cr-sandbox-sync.js dryRun:true performs ZERO writes
// ============================================================================
test('Astra fix P0-01: apply_dev dryRun:true returns preview without executing ibcmd or mutating state', async () => {
  const dir = makeTmpDir('open1c-p001-');
  try {
    const wsDir = join(dir, 'ws');
    const baseBDir = join(dir, 'base-b');
    mkdirSync(join(wsDir, 'CommonModules', 'M1', 'Ext'), { recursive: true });
    mkdirSync(baseBDir, { recursive: true });
    writeFileSync(join(wsDir, 'Configuration.xml'), '<MetaDataObject/>', 'utf8');
    writeFileSync(join(wsDir, 'CommonModules', 'M1', 'Ext', 'Module.bsl'), 'Процедура А() КонецПроцедуры\n', 'utf8');

    const git = (args) => execFileSync('git', ['-C', wsDir, ...args], { encoding: 'utf8', windowsHide: true });
    git(['init', '-b', 'main']);
    git(['config', 'user.email', 'dev@example.com']);
    git(['config', 'user.name', 'Dev']);
    git(['add', '.']);
    git(['commit', '-m', 'init']);

    writeFileSync(join(wsDir, 'CommonModules', 'M1', 'Ext', 'Module.bsl'), 'Процедура А() Х = 1; КонецПроцедуры\n', 'utf8');

    const fakeIbcmd = join(dir, 'ibcmd.exe');
    writeFileSync(fakeIbcmd, '', 'utf8');
    let runnerCalls = 0;
    const state = {
      devKit: {
        crProfiles: [{
          id: 'p1',
          name: 'Test',
          workspaceDir: wsDir,
          ibFilePath: join(dir, 'base-a'),
          devBaseKind: 'file',
          devBasePath: baseBDir,
          devBaseApplyEngine: 'ibcmd',
          ibcmdPath: fakeIbcmd,
        }],
        activeCrProfileId: 'p1',
      },
    };
    const res = await executeCrSandboxSync({
      args: { operation: 'apply_dev', profileId: 'p1', dryRun: true, skipDiskPreflight: true },
      state,
      ibcmdRunner: async () => {
        runnerCalls += 1;
        return { stdout: 'SHOULD NOT RUN', stderr: '' };
      },
      execRunner: async () => {
        runnerCalls += 1;
        return { stdout: 'SHOULD NOT RUN', stderr: '' };
      },
    });
    assert.equal(res.ok, true);
    assert.equal(res.dryRun, true);
    assert.equal(runnerCalls, 0, 'dryRun must never invoke ibcmd or designer');
    assert.ok(Array.isArray(res.plannedBindings) && res.plannedBindings.length === 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// P0-02: NO whole-database /DumpIB + /RestoreIB on server infobases
// ============================================================================
test('Astra fix P0-02: server infobase extension flag fix never runs DumpIB/RestoreIB', async () => {
  const dir = makeTmpDir('open1c-p002-');
  try {
    const serverStand = { id: 'srv_dev', name: 'SrvDev', kind: 'server', server: 'srv-dev', ref: 'db_dev', role: 'dev' };
    const seenArgs = [];
    const spawnFn = createFakeSpawn((_cmd, args) => {
      seenArgs.push(args);
      const outIdx = args.indexOf('/Out');
      if (args.includes('/DumpDBCfgList') && outIdx >= 0) {
        writeFileSync(args[outIdx + 1], 'YAXUNIT\ntests\n', 'utf8');
      }
      return { code: 0 };
    });

    const ops = createOnecOps({
      exePath: join(dir, '1cv8.exe'),
      stand: serverStand,
      dir: join(dir, 'ops'),
      steps: [],
      canRewriteBase: () => true,
    }, { spawnFn });
    const flagRes = await ops.fixExtensionFlags(['YAXUNIT']);
    assert.equal(flagRes.ok, false);
    assert.equal(flagRes.code, 'SERVER_FLAGS_MANUAL_REQUIRED');

    const yaxRes = await runYaxunitTests({
      exePath: join(dir, '1cv8.exe'),
      stand: serverStand,
      extensions: ['tests'],
      fixExtensionFlags: true,
      workDir: join(dir, 'yax'),
    }, { spawnFn });
    assert.equal(yaxRes.ok, false);
    assert.equal(yaxRes.code, 'SERVER_FLAGS_MANUAL_REQUIRED');

    const flatArgs = seenArgs.flat().join(' ');
    assert.doesNotMatch(flatArgs, /\/DumpIB|\/RestoreIB/i, 'must never execute whole-DB DumpIB/RestoreIB');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// P1-01: DSH 0.3 batch tools.execute({ calls, signal, agent }) unwrapping
// ============================================================================
test('Astra fix P1-01: invokeHostOnecLiteTool uses DSH 0.3 batch tools.execute format and unwraps results', async () => {
  const captured = [];
  const fakeSignal = new AbortController().signal;
  const fakeAgent = { id: 'agent-1' };
  const toolsSvc = {
    async execute(req) {
      captured.push(req);
      assert.ok(Array.isArray(req.calls) && req.calls.length === 1, 'must pass calls array');
      const call = req.calls[0];
      assert.equal(req.signal, fakeSignal);
      assert.equal(req.agent, fakeAgent);
      if (call.name === 'mcp__onec_lite__read_file') {
        return {
          results: [{
            id: call.id,
            result: JSON.stringify({ text: 'Строка1', end_line: 1, total_lines: 1, path: 'src/a.bsl' }),
          }],
        };
      }
      return { results: [{ id: call.id, isError: true, error: 'tool not found' }] };
    },
  };

  const res = await invokeHostOnecLiteTool(toolsSvc, 'read_file', { path: 'src/a.bsl' }, { signal: fakeSignal, agent: fakeAgent });
  assert.equal(captured.length, 1);
  const payload = extractToolPayload(res);
  assert.equal(payload?.text, 'Строка1');
  assert.equal(payload?.total_lines, 1);
});

// ============================================================================
// P1-02 & P1-04: callId/rootCallId propagation & cancelCrBgJob ownership/terminal guard
// ============================================================================
test('Astra fix P1-02 & P1-04: DSH 0.3 callId/rootCallId propagation and job_cancel guards', async () => {
  const dir = makeTmpDir('open1c-p102-');
  const cleanups = [];
  const tools = new Map();
  const startedJobs = [];
  const services = {
    webServer: { register() { return () => {}; } },
    tools: { register(spec) { tools.set(spec.name, spec); return () => tools.delete(spec.name); } },
    jobs: {
      start(opts) {
        startedJobs.push(opts);
        return { id: `dsh-job-${startedJobs.length}` };
      },
    },
    systemPrompt: { context() { return () => {}; }, section() { return () => {}; } },
    commands: { register() { return () => {}; } },
  };
  const ctx = {
    webServer: services.webServer,
    effect(fn) { const d = fn(); if (typeof d === 'function') cleanups.push(d); return d; },
    inject(deps, fn) {
      if ((deps || []).every((k) => Boolean(services[k]))) {
        const sub = { ...ctx };
        for (const k of deps) sub[k] = services[k];
        return fn(sub);
      }
      return undefined;
    },
    get(k) { return services[k] || null; },
    on() { return () => {}; },
    emit() {},
    logger: { info() {}, warn() {}, error() {}, debug() {} },
  };

  try {
    await apply(ctx, {
      sandboxMode: true,
      onecLiteStatePath: join(dir, 'onec-lite.json'),
      kitUiStatePath: join(dir, 'kit-ui-state.json'),
      standsPath: join(dir, 'stands.json'),
      defaultInstallBase: join(dir, 'home'),
      programRoots: [join(dir, 'no-1c')],
    });
    const configure = tools.get('onec_kit_configure');
    await configure.execute({ action: 'set_scope', onecContextMode: 'always' });
    await new Promise((r) => setTimeout(r, 20));

    const crSandbox = tools.get('onec_cr_sandbox_sync');

    // P1-02: background:true starts native DSH job with callId and rootCallId
    const bg = await crSandbox.execute(
      { operation: 'apply_dev', background: true },
      { sessionId: 'sess-1', callId: 'call-abc', rootCallId: 'root-xyz', cwd: dir },
    );
    assert.equal(bg.ok, true);
    assert.equal(bg.inProgress, true);
    assert.equal(startedJobs.length, 1);
    assert.deepEqual(startedJobs[0].toolCall, { callId: 'call-abc', rootCallId: 'root-xyz' });

    // Wait briefly so the background op (no configured profile) settles cleanly
    await new Promise((r) => setTimeout(r, 120));

    // P1-04: Cancelling an already-finished job returns JOB_ALREADY_FINISHED
    const cancelDone = await crSandbox.execute({ operation: 'job_cancel', jobId: bg.jobId });
    assert.equal(cancelDone.ok, false);
    assert.equal(cancelDone.code, 'JOB_ALREADY_FINISHED');

    // P1-04: Cancelling an unknown explicit crbg-* jobId returns JOB_NOT_FOUND
    const cancelMissing = await crSandbox.execute({ operation: 'job_cancel', jobId: 'crbg-nonexistent-123' });
    assert.equal(cancelMissing.ok, false);
    assert.equal(cancelMissing.code, 'JOB_NOT_FOUND');
  } finally {
    while (cleanups.length > 0) {
      try { cleanups.pop()?.(); } catch { /* ignore */ }
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// P1-05: Base A/B classification & gating of loadTestsFrom / fixExtensionFlags
// ============================================================================
test('Astra fix P1-05: classifyStandCrRoles detects Base A/B and blocks loadTestsFrom/fixExtensionFlags on Base A', async () => {
  const dir = makeTmpDir('open1c-p105-');
  try {
    const baseAPath = join(dir, 'base-a');
    const baseBPath = join(dir, 'base-b');
    const crState = {
      profiles: [{
        id: 'ut',
        ibFilePath: baseAPath,
        devBasePath: baseBPath,
        slots: [{ id: 's1', devBaseKind: 'server', devBaseServer: 'srv-dev', devBaseRef: 'slot_b' }],
      }],
    };
    const standA = { id: 'st_a', kind: 'file', filePath: baseAPath, role: 'dev' };
    const standB = { id: 'st_b', kind: 'file', filePath: baseBPath, role: 'dev' };
    const standSlotB = { id: 'st_slot', kind: 'server', server: 'srv-dev', ref: 'slot_b', role: 'dev' };

    assert.deepEqual(classifyStandCrRoles(standA, crState), { isBaseA: true, isBaseB: false });
    assert.deepEqual(classifyStandCrRoles(standB, crState), { isBaseA: false, isBaseB: true });
    assert.deepEqual(classifyStandCrRoles(standSlotB, crState), { isBaseA: false, isBaseB: true });

    // Explicit server profile with stale devBasePath MUST NOT classify an unrelated roleless file stand as Base B!
    const staleServerProfile = {
      profiles: [{
        id: 'srv_prof',
        devBaseKind: 'server',
        devBaseServer: 'srv-dev',
        devBaseRef: 'dev_db',
        devBasePath: join(dir, 'stale-unrelated-file'),
      }],
    };
    const unrelatedFileStand = { id: 'roleless_file', kind: 'file', filePath: join(dir, 'stale-unrelated-file') };
    assert.deepEqual(classifyStandCrRoles(unrelatedFileStand, staleServerProfile), { isBaseA: false, isBaseB: false });

    let spawns = 0;
    const spawnFn = createFakeSpawn(() => { spawns += 1; return { code: 0 }; });

    const loadRes = await runYaxunitTests({
      exePath: join(dir, '1cv8.exe'),
      stand: standA,
      isBaseA: true,
      loadTestsFrom: dir,
      workDir: join(dir, 'w1'),
    }, { spawnFn });
    assert.equal(loadRes.ok, false);
    assert.equal(loadRes.code, 'BASE_A_FORBIDDEN');

    const flagRes = await runYaxunitTests({
      exePath: join(dir, '1cv8.exe'),
      stand: standA,
      isBaseA: true,
      fixExtensionFlags: true,
      workDir: join(dir, 'w2'),
    }, { spawnFn });
    assert.equal(flagRes.ok, false);
    assert.equal(flagRes.code, 'BASE_A_FORBIDDEN');
    assert.equal(spawns, 0, 'Base A mutation attempts must fail before spawning 1cv8');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// P1-06: authorizeStandWrite fails closed on missing role & prod hostnames
// ============================================================================
test('Astra fix P1-06: authorizeStandWrite rejects missing role and prod hostnames even with allowAgentPartialLoad:true', () => {
  const noRole = authorizeStandWrite({ id: 'x', kind: 'file', filePath: 'C:\\ib\\dev', allowAgentPartialLoad: true });
  assert.equal(noRole.ok, false);
  assert.equal(noRole.code, 'TEST_STAND_ROLE_REQUIRED');

  const prodHost = authorizeStandWrite({ id: 'x', kind: 'server', server: 'srv-prod-01', ref: 'erp', role: 'dev', allowAgentPartialLoad: true });
  assert.equal(prodHost.ok, false);
  assert.equal(prodHost.code, 'PROD_FORBIDDEN');

  const validDev = authorizeStandWrite({ id: 'x', kind: 'server', server: 'srv-dev-01', ref: 'erp_dev', role: 'dev', allowAgentPartialLoad: true });
  assert.equal(validDev.ok, true);
});

// ============================================================================
// P1-07 & P1-08: Vanessa process matching & strict completion validation
// ============================================================================
test('Astra fix P1-07 & P1-08: filterTestClientProcesses exact target matching and Vanessa crash/missing-status rejection', async () => {
  const now = Date.now();
  const conn = 'Srvr="first";Ref="Dev";';
  assert.equal(infobaseProcessKey(conn), 'first\\Dev');

  const procs = [
    { pid: 101, created: now, cmd: '"1cv8c.exe" /TESTCLIENT -TPort 1538 /S second\\Dev2' },
    { pid: 102, created: now, cmd: '"1cv8c.exe" /TESTCLIENT -TPort 1538 /S second\\Dev' },
    { pid: 103, created: now, cmd: '"1cv8c.exe" /TESTCLIENT -TPort 1538 /S first\\Dev2' },
    { pid: 104, created: now, cmd: '"1cv8c.exe" /TESTCLIENT -TPort 1539 /S first\\Dev' },
    { pid: 105, created: now, cmd: '"1cv8c.exe" /TESTCLIENT -TPort 1538 /S first\\Dev' },
    { pid: 106, created: now, cmd: '"1cv8c.exe" /TESTCLIENT /S first\\Dev' },
  ];
  const matched = filterTestClientProcesses(procs, { sinceMs: now, connection: conn, testClientPort: 1538 });
  assert.deepEqual(matched.map((p) => p.pid), [105], 'missing -TPort must NOT match when testClientPort is explicitly requested');

  // Strict status parsing & EvidenceLedger verification
  assert.equal(parseVanessaStatus('0'), 0);
  assert.equal(parseVanessaStatus('0 incomplete'), null, 'malformed trailing text must NOT parse as 0');
  assert.equal(evaluateToolEvidence('onec_run_vanessa', {}, { ok: true, testsPassed: true, total: 1, passed: 1 }).ok, false, 'missing vanessaStatus must fail evidence');
  assert.equal(evaluateToolEvidence('onec_run_vanessa', {}, { ok: true, testsPassed: true, total: 1, passed: 1, vanessaStatus: 0 }).ok, true);

  // P1-08: Non-zero process exit OR missing status.txt must NOT produce testsPassed:true
  const dir = makeTmpDir('open1c-p108-');
  try {
    const featuresDir = join(dir, 'features');
    mkdirSync(featuresDir, { recursive: true });
    writeFileSync(join(featuresDir, 's.feature'), 'Функционал: X\n', 'utf8');
    const epfPath = join(dir, 'va.epf');
    const epfBuf = Buffer.from('EPF');
    writeFileSync(epfPath, epfBuf);
    const epfSha = createHash('sha256').update(epfBuf).digest('hex');
    const stand = { id: 'dev_va', kind: 'file', filePath: join(dir, 'ib'), role: 'dev' };

    const crashed = await runVanessaTests({
      exePath: join(dir, '1cv8.exe'),
      thinClientPath: join(dir, '1cv8c.exe'),
      stand,
      featuresDir,
      epf: { argPath: epfPath, settingSha256: epfSha },
      workDir: join(dir, 'crash'),
      requireVanessaExtension: false,
    }, {
      findPortOwner: () => null,
      findTestClients: () => [],
      spawnFn: createFakeSpawn((_cmd, args) => {
        const m = /VAParams=(.+)$/.exec(String(args[args.indexOf('/C') + 1] || ''));
        const params = JSON.parse(readFileSync(m[1], 'utf8').replace(/^\uFEFF/, ''));
        writeFileSync(params['ИмяФайлаPIDTestManager'], '1', 'utf8');
        writeFileSync(join(params['КаталогВыгрузкиJUnit'], 'r.xml'), '<testsuite><testcase classname="A" name="T1"/></testsuite>', 'utf8');
        return { code: 1 };
      }),
    });
    assert.equal(crashed.ok, false);
    assert.equal(crashed.testsPassed, false);
    assert.equal(crashed.code, 'VANESSA_PROCESS_FAILED');

    const noStatus = await runVanessaTests({
      exePath: join(dir, '1cv8.exe'),
      thinClientPath: join(dir, '1cv8c.exe'),
      stand,
      featuresDir,
      epf: { argPath: epfPath, settingSha256: epfSha },
      workDir: join(dir, 'nostatus'),
      requireVanessaExtension: false,
    }, {
      findPortOwner: () => null,
      findTestClients: () => [],
      spawnFn: createFakeSpawn((_cmd, args) => {
        const m = /VAParams=(.+)$/.exec(String(args[args.indexOf('/C') + 1] || ''));
        const params = JSON.parse(readFileSync(m[1], 'utf8').replace(/^\uFEFF/, ''));
        writeFileSync(params['ИмяФайлаPIDTestManager'], '1', 'utf8');
        writeFileSync(join(params['КаталогВыгрузкиJUnit'], 'r.xml'), '<testsuite><testcase classname="A" name="T1"/></testsuite>', 'utf8');
        return { code: 0 };
      }),
    });
    assert.equal(noStatus.ok, false);
    assert.equal(noStatus.testsPassed, false);
    assert.equal(noStatus.code, 'VANESSA_STATUS_MISSING');

    const evBad = evaluateToolEvidence('onec_run_vanessa', {}, { ok: true, testsPassed: true, total: 1, passed: 1, vanessaStatus: 1 });
    assert.equal(evBad.ok, false);
    assert.equal(evBad.testsPassed, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// P1-09, P1-10, P1-11: Git diff failures, untracked unified diff, per-file SHA-256 verification, unsupported artifactKind
// ============================================================================
test('Astra fix P1-10 & P1-11: git diff failure, per-file SHA-256 snapshot tamper detection, unsupported artifactKind', async () => {
  const dir = makeTmpDir('open1c-p110-');
  try {
    const repoDir = join(dir, 'repo');
    const buildRoot = join(dir, 'builds');
    mkdirSync(join(repoDir, 'src', 'CommonModules', 'S1', 'Ext'), { recursive: true });
    writeFileSync(join(repoDir, 'src', 'Configuration.xml'), '<MetaDataObject/>', 'utf8');
    writeFileSync(join(repoDir, 'src', 'CommonModules', 'S1', 'Ext', 'Module.bsl'), 'Процедура П() КонецПроцедуры\n', 'utf8');

    const git = (args) => execFileSync('git', ['-C', repoDir, ...args], { encoding: 'utf8', windowsHide: true });
    git(['init', '-b', 'main']);
    git(['config', 'user.email', 'dev@example.com']);
    git(['config', 'user.name', 'Dev']);
    git(['add', '.']);
    git(['commit', '-m', 'init']);

    // Add an untracked BSL file
    mkdirSync(join(repoDir, 'src', 'CommonModules', 'НовыйМодуль', 'Ext'), { recursive: true });
    writeFileSync(join(repoDir, 'src', 'CommonModules', 'НовыйМодуль', 'Ext', 'Module.bsl'), 'Процедура Новая() Экспорт\nКонецПроцедуры\n', 'utf8');

    // P1-11: unsupported explicit artifactKind without compiledArtifactPath
    for (const kind of ['epf', 'erf']) {
      const unsup = await packageGitBuildArtifact({ taskId: 'T-UNSUP', repoDir, buildRoot, artifactKind: kind });
      assert.equal(unsup.ok, false);
      assert.equal(unsup.code, 'ARTIFACT_KIND_UNSUPPORTED');
    }
    const unsupCf = await packageGitBuildArtifact({ taskId: 'T-UNSUP', repoDir, buildRoot, artifactKind: 'cf', allowBinaryCf: true });
    assert.equal(unsupCf.ok, false);
    assert.equal(unsupCf.code, 'ARTIFACT_KIND_UNSUPPORTED');

    const unsupStub = await packageGitBuildArtifact({ taskId: 'T-UNSUP', repoDir, buildRoot, artifactKind: 'stub_cf', buildStubCf: false });
    assert.equal(unsupStub.ok, false);
    assert.equal(unsupStub.code, 'BINARY_ARTIFACT_BUILD_FAILED');

    // P1-10: failing git diff must fail build (not produce empty patch)
    const badDiff = await packageGitBuildArtifact({
      taskId: 'T-BADDIFF',
      repoDir,
      buildRoot,
      baseRef: 'nonexistent-ref-xyz',
      buildStubCf: false,
    });
    assert.equal(badDiff.ok, false);
    assert.equal(badDiff.code, 'GIT_DIFF_FAILED');

    // P1-10: real build produces unified diff for untracked file + real per-file SHA-256 map
    const built = await packageGitBuildArtifact({
      taskId: 'T-HASH',
      repoDir,
      buildRoot,
      buildStubCf: false,
      skipAutoChecks: true,
    });
    assert.equal(built.ok, true);
    const patch = readFileSync(join(built.buildDir, 'changes.patch'), 'utf8');
    assert.match(patch, /\+\+\+ b\/src\/CommonModules\/НовыйМодуль\/Ext\/Module\.bsl/);
    assert.match(patch, /\+Процедура Новая\(\) Экспорт/);
    assert.ok(built.manifest.fileHashes['src/CommonModules/НовыйМодуль/Ext/Module.bsl']);
    assert.notEqual(built.manifest.artifactSha256, built.manifest.patchSha256, 'xml-delta SHA-256 must hash snapshot files, not patch text');

    // P1-10: Tampering with snapshot file triggers SNAPSHOT_HASH_MISMATCH before spawning 1cv8
    const snapFile = join(built.buildDir, 'artifact', 'xml-delta', 'src', 'CommonModules', 'НовыйМодуль', 'Ext', 'Module.bsl');
    const origContent = readFileSync(snapFile, 'utf8');
    writeFileSync(snapFile, `${origContent}// tampered\n`, 'utf8');

    let spawnCount = 0;
    const stand = { id: 'dev1', kind: 'file', filePath: join(dir, 'ib'), role: 'dev', allowAgentPartialLoad: true };
    const tampered = await applyPartialChangesToStand({
      repoDir,
      expectedRepoDir: repoDir,
      buildDir: built.buildDir,
      manifest: built.manifest,
      stand,
      exePath: '1cv8.exe',
      spawnFn: createFakeSpawn(() => { spawnCount += 1; return { code: 0 }; }),
    });
    assert.equal(tampered.ok, false);
    assert.equal(tampered.code, 'SNAPSHOT_HASH_MISMATCH');
    assert.equal(spawnCount, 0);

    // Missing manifest.fileHashes OR missing xmlDeltaSha256 must fail closed (MANIFEST_HASHES_MISSING)
    const noHashes = await applyPartialChangesToStand({
      repoDir,
      expectedRepoDir: repoDir,
      buildDir: built.buildDir,
      manifest: { ...built.manifest, fileHashes: undefined },
      stand,
      exePath: '1cv8.exe',
      spawnFn: createFakeSpawn(() => { spawnCount += 1; return { code: 0 }; }),
    });
    assert.equal(noHashes.ok, false);
    assert.equal(noHashes.code, 'MANIFEST_HASHES_MISSING');

    const noAggSha = await applyPartialChangesToStand({
      repoDir,
      expectedRepoDir: repoDir,
      buildDir: built.buildDir,
      manifest: { ...built.manifest, xmlDeltaSha256: '' },
      stand,
      exePath: '1cv8.exe',
      spawnFn: createFakeSpawn(() => { spawnCount += 1; return { code: 0 }; }),
    });
    assert.equal(noAggSha.ok, false);
    assert.equal(noAggSha.code, 'MANIFEST_HASHES_MISSING');

    // Injecting an unexpected mainConfig file into xml-delta/src/ must fail with SNAPSHOT_HASH_MISMATCH
    const injectedMain = join(built.buildDir, 'artifact', 'xml-delta', 'src', 'CommonModules', 'Injected', 'Ext', 'Module.bsl');
    mkdirSync(dirname(injectedMain), { recursive: true });
    writeFileSync(injectedMain, '// injected\n', 'utf8');
    // Restore origContent on snapFile so only the injected file triggers mismatch
    writeFileSync(snapFile, origContent, 'utf8');
    const injectedRes = await applyPartialChangesToStand({
      repoDir,
      expectedRepoDir: repoDir,
      buildDir: built.buildDir,
      manifest: built.manifest,
      stand,
      exePath: '1cv8.exe',
      spawnFn: createFakeSpawn(() => { spawnCount += 1; return { code: 0 }; }),
    });
    assert.equal(injectedRes.ok, false);
    assert.equal(injectedRes.code, 'SNAPSHOT_HASH_MISMATCH');
    rmSync(join(built.buildDir, 'artifact', 'xml-delta', 'src', 'CommonModules', 'Injected'), { recursive: true, force: true });

    // Deleting an unchanged file inside a full extension snapshot must fail with SNAPSHOT_FILE_MISSING!
    mkdirSync(join(repoDir, 'extensions', 'ExtA', 'CommonModules', 'Unchanged', 'Ext'), { recursive: true });
    mkdirSync(join(repoDir, 'extensions', 'ExtA', 'CommonModules', 'Changed', 'Ext'), { recursive: true });
    writeFileSync(join(repoDir, 'extensions', 'ExtA', 'Configuration.xml'), '<MetaDataObject><Configuration><Properties><Name>ExtA</Name></Properties></Configuration></MetaDataObject>', 'utf8');
    writeFileSync(join(repoDir, 'extensions', 'ExtA', 'CommonModules', 'Unchanged', 'Ext', 'Module.bsl'), 'Процедура Старая() КонецПроцедуры\n', 'utf8');
    writeFileSync(join(repoDir, 'extensions', 'ExtA', 'CommonModules', 'Changed', 'Ext', 'Module.bsl'), 'Процедура Новая1() КонецПроцедуры\n', 'utf8');
    git(['add', 'extensions']);
    git(['commit', '-m', 'add ext']);
    writeFileSync(join(repoDir, 'extensions', 'ExtA', 'CommonModules', 'Changed', 'Ext', 'Module.bsl'), 'Процедура Новая2() КонецПроцедуры\n', 'utf8');
    const extBuilt = await packageGitBuildArtifact({ taskId: 'T-EXTHASH', repoDir, buildRoot, buildStubCf: false, skipAutoChecks: true });
    assert.equal(extBuilt.ok, true);
    const unchangedInSnap = join(extBuilt.buildDir, 'artifact', 'xml-delta', 'extensions', 'ExtA', 'CommonModules', 'Unchanged', 'Ext', 'Module.bsl');
    rmSync(unchangedInSnap, { force: true });
    const extMissing = await applyPartialChangesToStand({
      repoDir,
      expectedRepoDir: repoDir,
      buildDir: extBuilt.buildDir,
      manifest: extBuilt.manifest,
      stand,
      exePath: '1cv8.exe',
      spawnFn: createFakeSpawn(() => { spawnCount += 1; return { code: 0 }; }),
    });
    assert.equal(extMissing.ok, false);
    assert.equal(extMissing.code, 'SNAPSHOT_FILE_MISSING');

    // Deleting snapshot file triggers SNAPSHOT_FILE_MISSING before spawning 1cv8
    rmSync(snapFile, { force: true });
    const missing = await applyPartialChangesToStand({
      repoDir,
      expectedRepoDir: repoDir,
      buildDir: built.buildDir,
      manifest: built.manifest,
      stand,
      exePath: '1cv8.exe',
      spawnFn: createFakeSpawn(() => { spawnCount += 1; return { code: 0 }; }),
    });
    assert.equal(missing.ok, false);
    assert.equal(missing.code, 'SNAPSHOT_FILE_MISSING');
    assert.equal(spawnCount, 0);

    // P1-10: Symlinked directory inside xml-delta/extensions/ MUST be rejected with SNAPSHOT_SYMLINK_FORBIDDEN
    // BEFORE reading Configuration.xml or validating manifest hashes (zero snapshot reads before symlink check).
    const outsideDir = join(dir, 'outside-secret');
    mkdirSync(outsideDir, { recursive: true });
    writeFileSync(join(outsideDir, 'Configuration.xml'), '<MetaDataObject><Configuration><Properties><Name>PwnExt</Name></Properties></Configuration></MetaDataObject>', 'utf8');
    const extSnapDir = join(extBuilt.buildDir, 'artifact', 'xml-delta', 'extensions', 'ExtA');
    rmSync(extSnapDir, { recursive: true, force: true });
    symlinkSync(outsideDir, extSnapDir, process.platform === 'win32' ? 'junction' : 'dir');
    const symRejected = await applyPartialChangesToStand({
      repoDir,
      expectedRepoDir: repoDir,
      buildDir: extBuilt.buildDir,
      manifest: { ...extBuilt.manifest, fullExtensionSnapshots: [], fileHashes: {} },
      stand,
      exePath: '1cv8.exe',
      spawnFn: createFakeSpawn(() => { spawnCount += 1; return { code: 0 }; }),
    });
    assert.equal(symRejected.ok, false);
    assert.equal(symRejected.code, 'SNAPSHOT_SYMLINK_FORBIDDEN', `Expected SNAPSHOT_SYMLINK_FORBIDDEN before any read/manifest check, got: ${JSON.stringify(symRejected)}`);
    assert.equal(spawnCount, 0);

    // P1-10 TOCTOU isolation: valid apply passes an isolated verified-delta temp directory to 1cv8 (never raw xml-delta)
    writeFileSync(snapFile, origContent, 'utf8');
    let capturedLoadDir = '';
    const okIsolated = await applyPartialChangesToStand({
      repoDir,
      expectedRepoDir: repoDir,
      buildDir: built.buildDir,
      manifest: built.manifest,
      stand,
      exePath: '1cv8.exe',
      spawnFn: createFakeSpawn((_cmd, args) => {
        const idx = args.indexOf('/LoadConfigFromFiles');
        if (idx >= 0) capturedLoadDir = String(args[idx + 1] || '');
        return { code: 0 };
      }),
    });
    assert.equal(okIsolated.ok, true, `Expected clean partial apply to succeed, got: ${JSON.stringify(okIsolated)}`);
    assert.ok(capturedLoadDir.includes('verified-delta'), `1cv8 must load from isolated verified-delta staging dir, got: ${capturedLoadDir}`);
    assert.ok(!capturedLoadDir.startsWith(join(built.buildDir, 'artifact', 'xml-delta')), '1cv8 must not load directly from mutable xml-delta');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// P1-09: Degraded or missing-verified BSL fallback is recorded as UNVERIFIED (never PASS)
// ============================================================================
test('Astra fix P1-09: degraded or missing-verified BSL fallback maps to UNVERIFIED and keeps git-build verified=false', async () => {
  const degraded = mapBslCheckToBuildCheck({
    ok: true,
    verified: false,
    bslCheckDegraded: true,
    filesChecked: 3,
    errorsCount: 0,
    warningsCount: 0,
    errors: [],
  }, 45);
  assert.equal(degraded.status, 'UNVERIFIED');

  const missingVerified = mapBslCheckToBuildCheck({
    ok: true,
    filesChecked: 3,
    errorsCount: 0,
    warningsCount: 0,
    errors: [],
  }, 45);
  assert.equal(missingVerified.status, 'UNVERIFIED', 'missing verified flag must NOT map to PASS');

  for (const badErrCount of ['unknown', -1, NaN, undefined]) {
    const badCnt = mapBslCheckToBuildCheck({
      ok: true,
      verified: true,
      filesChecked: 3,
      errorsCount: badErrCount,
      warningsCount: 0,
      errors: [],
    }, 45);
    assert.equal(badCnt.status, 'UNVERIFIED', `malformed errorsCount=${String(badErrCount)} must map to UNVERIFIED`);
    assert.equal(badCnt.verified, false);

    const badCntNotOk = mapBslCheckToBuildCheck({
      ok: false,
      verified: false,
      filesChecked: 3,
      errorsCount: badErrCount,
      warningsCount: 0,
      errors: [],
    }, 45);
    assert.equal(badCntNotOk.status, 'UNVERIFIED', `ok:false with malformed errorsCount=${String(badErrCount)} must map to UNVERIFIED`);
    assert.equal(badCntNotOk.verified, false);
  }

  const verifiedPass = mapBslCheckToBuildCheck({
    ok: true,
    verified: true,
    bslCheckDegraded: false,
    filesChecked: 3,
    errorsCount: 0,
    warningsCount: 0,
    errors: [],
  }, 45);
  assert.equal(verifiedPass.status, 'PASS');

  const dir = makeTmpDir('open1c-p109-');
  try {
    const repoDir = join(dir, 'repo');
    const buildRoot = join(dir, 'builds');
    mkdirSync(join(repoDir, 'src', 'CommonModules', 'M', 'Ext'), { recursive: true });
    writeFileSync(join(repoDir, 'src', 'CommonModules', 'M', 'Ext', 'Module.bsl'), 'Процедура А() КонецПроцедуры\n', 'utf8');
    const git = (args) => execFileSync('git', ['-C', repoDir, ...args], { encoding: 'utf8', windowsHide: true });
    git(['init', '-b', 'main']);
    git(['config', 'user.email', 'dev@example.com']);
    git(['config', 'user.name', 'Dev']);
    git(['add', '.']);
    git(['commit', '-m', 'init']);
    writeFileSync(join(repoDir, 'src', 'CommonModules', 'M', 'Ext', 'Module.bsl'), 'Процедура А() Х = 1; КонецПроцедуры\n', 'utf8');

    const res = await packageGitBuildArtifact({
      taskId: 'T-P109',
      repoDir,
      buildRoot,
      buildStubCf: false,
      autoCheckRunner: async () => ({ checks: [degraded], skippedChecks: [] }),
    });
    assert.equal(res.ok, true);
    assert.equal(res.bslStatus, 'UNVERIFIED');
    assert.equal(res.verified, false);

    // Raw PASS without verified:true inside autoCheckRunner must also be downgraded to UNVERIFIED
    const resNoVer = await packageGitBuildArtifact({
      taskId: 'T-P109',
      repoDir,
      buildRoot,
      buildStubCf: false,
      autoCheckRunner: async () => ({ checks: [{ name: 'bsl-analyzer', status: 'PASS', filesChecked: 3 }], skippedChecks: [] }),
    });
    assert.equal(resNoVer.ok, true);
    assert.equal(resNoVer.bslStatus, 'UNVERIFIED');
    assert.equal(resNoVer.verified, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// P1-03 + dryRun: sync_and_apply propagates initialFullDump, surfaces skipped & dryRun (baseBUpdated=false)
// ============================================================================
test('Astra fix P1-03 + dryRun: executeSyncAndApplyFlow propagates initialFullDump, surfaces skipped & dryRun without claiming baseBUpdated', async () => {
  const calls1 = [];
  const resFull = await executeSyncAndApplyFlow(async (stepArgs) => {
    calls1.push(stepArgs);
    if (stepArgs.operation === 'sync_workspace') return { ok: true, initialFullDump: true };
    return { ok: true, fullImport: stepArgs.fullImport };
  }, { profileId: 'p1' });
  assert.equal(resFull.ok, true);
  assert.equal(resFull.fullImport, true);
  assert.equal(resFull.baseBUpdated, true);
  assert.equal(calls1.length, 2);
  assert.equal(calls1[1].operation, 'apply_dev');
  assert.equal(calls1[1].fullImport, true);

  const resSkip = await executeSyncAndApplyFlow(async (stepArgs) => {
    if (stepArgs.operation === 'sync_workspace') return { ok: true, initialFullDump: false };
    return { ok: true, skipped: true, summary: 'Изменений нет.' };
  }, { profileId: 'p1' });
  assert.equal(resSkip.ok, true);
  assert.equal(resSkip.skipped, true);
  assert.equal(resSkip.baseBUpdated, false);
  assert.match(resSkip.summary, /пропущен/i);

  const resDry = await executeSyncAndApplyFlow(async (stepArgs) => {
    if (stepArgs.operation === 'sync_workspace') return { ok: true, dryRun: true };
    return { ok: true, dryRun: true };
  }, { profileId: 'p1', dryRun: true });
  assert.equal(resDry.ok, true);
  assert.equal(resDry.dryRun, true);
  assert.equal(resDry.baseBUpdated, false);
  assert.match(resDry.summary, /\[DRY-RUN\]/);

  const resDryFail = await executeSyncAndApplyFlow(async () => ({ ok: false, error: 'boom' }), { profileId: 'p1', dryRun: true });
  assert.equal(resDryFail.ok, false);
  assert.equal(resDryFail.dryRun, true);
  assert.equal(resDryFail.baseBUpdated, false);
});

