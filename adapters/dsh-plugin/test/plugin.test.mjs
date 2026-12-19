import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Readable } from 'node:stream';

import { createKitManagerHandlers, apply, resolveToolPath, attachBslCheckMeta, PLUGIN_VERSION } from '../index.js';
import {
  AutoSyncScheduler,
  autoConnectPlatformHelp,
  buildAgentPreview,
  detectOnecLiteInstallations,
  discoverExtensions,
  exportTeamPreset,
  findMatchingStand,
  importTeamPreset,
  inspectBslServer,
  inspectConnectedState,
  inspectFtsStatuses,
  probeRemoteOnecLite,
  pruneOrphanFtsIndexes,
  readJsonSafe,
  readLocalGitHeadFast,
  readOnecLiteState,
  readStandsRegistry,
  readUiState,
  removeStand,
  resolveOnecLiteRuntime,
  resolveToolExecutable,
  scanIbasesV8i,
  serializedJsonUpdate,
  setDefaultStand,
  syncGlobalTeamRules,
  syncProjectRules,
  syncV8ProjectJson,
  updateUiState,
  upsertStand,
  upsertWorkspace,
} from '../kit-state.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PLUGIN_DIR = join(__dirname, '..');

function makeRes() {
  const out = { status: 0, headers: {}, body: '' };
  return {
    out,
    writeHead(status, headers) {
      out.status = status;
      out.headers = headers;
    },
    end(text) {
      out.body = text;
    },
  };
}

function makeReq(method, url, bodyObj = null) {
  const text = bodyObj === null ? '' : JSON.stringify(bodyObj);
  const stream = Readable.from(text ? [text] : []);
  stream.method = method;
  stream.url = url;
  return stream;
}

test('package.json and cordis.patch.yml are valid', async () => {
  const pkg = JSON.parse(await readFile(join(PLUGIN_DIR, 'package.json'), 'utf8'));
  assert.equal(pkg.name, '@open-1c-ai/dsh-kit-manager');
  assert.equal(pkg.version, PLUGIN_VERSION);
  assert.ok(pkg.files.includes('kit-state.js'));
  assert.ok(pkg.files.includes('cr-sandbox-sync.js'));
  assert.ok(pkg.files.includes('llm-stream-options.js'));
  assert.ok(pkg.files.includes('native-job.js'));
  assert.ok(pkg.files.includes('sandbox-hardening.js'));
  assert.equal(pkg.dsh.bundle.patch, './cordis.patch.yml');
  const patch = await readFile(join(PLUGIN_DIR, 'cordis.patch.yml'), 'utf8');
  assert.match(patch, /@open-1c-ai\/dsh-kit-manager/);
});

test('status, apply, update, 405 and 409 lock work cleanly in isolated sandbox', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'dsh-plugin-test-'));
  try {
    const liteStatePath = join(sandbox, 'onec-lite', 'config.json');
    const uiStatePath = join(sandbox, 'kit-ui-state.json');
    let releasePending;
    const calls = [];
    const handlers = createKitManagerHandlers({
      onecLiteStatePath: liteStatePath,
      kitUiStatePath: uiStatePath,
      programRoots: [join(sandbox, 'pf')],
      execRunner: async (cmd, args) => {
        calls.push({ cmd, args });
        if (args.includes('doctor')) {
          return {
            stdout: JSON.stringify({ tools: { uv: { ok: true } }, repositories: {}, clients: { dsh: {} } }),
            stderr: '',
          };
        }
        if (args.includes('mcp-setup')) {
          await new Promise((r) => {
            releasePending = r;
          });
          return { stdout: 'mcp-setup done', stderr: '' };
        }
        return { stdout: '{"ok":true}', stderr: '' };
      },
    });

    const rStatus = makeRes();
    await handlers['/open-1c-kit/status'](makeReq('GET', '/open-1c-kit/status'), rStatus);
    assert.equal(rStatus.out.status, 200);
    const statusData = JSON.parse(rStatus.out.body);
    assert.equal(statusData.ok, true);
    assert.ok(statusData.roles.developer);
    assert.equal(statusData.liteState.version, 2);

    const r405 = makeRes();
    await handlers['/open-1c-kit/apply'](makeReq('GET', '/open-1c-kit/apply'), r405);
    assert.equal(r405.out.status, 405);

    const rSetup1 = makeRes();
    const p1 = handlers['/open-1c-kit/mcp-setup'](makeReq('POST', '/open-1c-kit/mcp-setup'), rSetup1);
    await new Promise((r) => setTimeout(r, 10));
    const rSetup2 = makeRes();
    await handlers['/open-1c-kit/apply'](makeReq('POST', '/open-1c-kit/apply', { roles: ['developer'] }), rSetup2);
    assert.equal(rSetup2.out.status, 409);
    releasePending();
    await p1;
    assert.equal(rSetup1.out.status, 200);

    const rApply = makeRes();
    await handlers['/open-1c-kit/apply'](
      makeReq('POST', '/open-1c-kit/apply', {
        projectRoot: 'D:\\demo',
        roles: ['developer', 'reviewer'],
        oneCLiteMode: 'shared_http',
        oneCLiteUrl: 'http://127.0.0.1:8765/mcp',
        oneCLiteTokenEnv: 'ONEC_LITE_TOKEN',
        bslHeapMb: 4096,
      }),
      rApply,
    );
    assert.equal(rApply.out.status, 200);
    const applyData = JSON.parse(rApply.out.body);
    assert.equal(applyData.restartRecommended, true);
    const lastArgs = calls[calls.length - 1].args;
    assert.ok(lastArgs.includes('developer,reviewer'));
    assert.ok(lastArgs.includes('-OneCLiteMode'));
    assert.ok(lastArgs.includes('shared_http'));
    assert.ok(lastArgs.includes('-BslHeapMb'));
    assert.ok(lastArgs.includes('4096'));
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('workspace CRUD, FTS status, remote probe, preset export/import, and scheduler work', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'dsh-kit-state-'));
  try {
    const liteStatePath = join(sandbox, 'onec-lite', 'config.json');
    const uiStatePath = join(sandbox, 'ui.json');
    const ftsDir = join(sandbox, 'fts');
    const cfgRoot = join(sandbox, 'repo', 'cf');
    const cfeDir = join(sandbox, 'repo', 'cfe', 'MyExt');
    await mkdir(cfgRoot, { recursive: true });
    await mkdir(cfeDir, { recursive: true });
    await writeFile(join(cfeDir, 'Configuration.xml'), '<MetaDataObject/>', 'utf8');
    await mkdir(ftsDir, { recursive: true });
    await writeFile(join(ftsDir, 'ut_demo.db'), 'sqlite-dummy', 'utf8');

    const exts = await discoverExtensions(cfgRoot);
    assert.deepEqual(exts, [cfeDir]);

    await upsertWorkspace(liteStatePath, 'ut_demo', {
      root: cfgRoot,
      ext_roots: exts,
      ext_exclude_patterns: ['*_Test*'],
      repo: 'https://example.invalid/ut.git',
      branch: 'main',
      update_on_start: 'pull',
    });
    const state = await readOnecLiteState(liteStatePath);
    state.fts_dir = ftsDir;
    const fts = await inspectFtsStatuses(state, liteStatePath);
    assert.equal(fts.workspaces.ut_demo.exists, true);

    const probeOk = await probeRemoteOnecLite(
      'http://127.0.0.1:8765/mcp',
      'ONEC_LITE_TOKEN',
      async () => ({ ok: true, status: 200, json: async () => ({ active: 'ut_demo', workspaces: { ut_demo: {} } }) }),
    );
    assert.equal(probeOk.ok, true);
    assert.deepEqual(probeOk.workspaces, ['ut_demo']);

    const probeBadEnv = await probeRemoteOnecLite('http://127.0.0.1:8765/mcp', 'raw=secret-token');
    assert.equal(probeBadEnv.ok, false);

    const preset = exportTeamPreset(state, {
      roles: ['developer', 'qa'],
      oneCLiteMode: 'shared_http',
      oneCLiteUrl: 'http://127.0.0.1:8765/mcp',
      oneCLiteTokenEnv: 'ONEC_LITE_TOKEN',
      bslHeapMb: 2048,
      standUrl: 'http://localhost/dev/hs/stand_exec',
    });
    assert.equal(preset.onec_lite.token_env, 'ONEC_LITE_TOKEN');
    assert.equal(preset.workspaces?.ut_demo?.root, undefined);

    const liteState2 = join(sandbox, 'imported-lite.json');
    const imp = await importTeamPreset(preset, liteState2, uiStatePath);
    assert.equal(imp.ok, true);
    assert.equal(imp.uiState.oneCLiteMode, 'shared_http');

    let runs = 0;
    const sched = new AutoSyncScheduler({ intervalMinutes: 0, autoPullRepos: true }, async () => {
      runs += 1;
      return { ok: true };
    });
    await sched.runNow();
    assert.equal(runs, 1);
    assert.ok(sched.status().lastRunAt);
    sched.stop();
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('resolveToolExecutable, inspectConnectedState, and GET /open-1c-kit/op-status work', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'dsh-connected-'));
  try {
    const binDir = join(sandbox, 'bin');
    const profDir = join(sandbox, 'profile');
    const skillsDir = join(sandbox, 'skills');
    await mkdir(binDir, { recursive: true });
    await mkdir(profDir, { recursive: true });
    await mkdir(join(skillsDir, '1c-implement-feature'), { recursive: true });
    await writeFile(join(skillsDir, '1c-implement-feature', 'SKILL.md'), '# Skill', 'utf8');
    const dummyBin = join(binDir, process.platform === 'win32' ? 'dummy-bsl-tool.exe' : 'dummy-bsl-tool');
    await writeFile(dummyBin, 'bin', 'utf8');

    const resTool = resolveToolExecutable(process.platform === 'win32' ? 'dummy-bsl-tool.exe' : 'dummy-bsl-tool', [binDir]);
    assert.equal(resTool.found, true);
    assert.equal(resTool.path, dummyBin);

    await writeFile(
      join(profDir, 'cordis.patch.yml'),
      `- insert:\n    - id: mcp-onec-lite\n      name: '@deepseek-ai/dsh-mcp-client'\n      config:\n        serverName: onec_lite\n        transport: streamable-http\n        url: 'http://127.0.0.1:8765/mcp'\n        headers:\n          X-Workspace: 'ut_team'\n`,
      'utf8',
    );
    const conn = await inspectConnectedState({ dshProfileDir: profDir, globalSkillsDir: skillsDir });
    assert.equal(conn.installedSkillsCount, 1);
    const lite = conn.mcpServers.find((s) => s.name === 'onec_lite');
    assert.equal(lite.status, 'ready');
    assert.equal(lite.workspace, 'ut_team');

    const handlers = createKitManagerHandlers({
      dshProfileDir: profDir,
      globalSkillsDir: skillsDir,
      onecLiteStatePath: join(sandbox, 'lite.json'),
      kitUiStatePath: join(sandbox, 'ui.json'),
      execRunner: async () => ({ stdout: '{"ok":true}', stderr: '' }),
    });
    const rOp = makeRes();
    await handlers['/open-1c-kit/op-status'](makeReq('GET', '/open-1c-kit/op-status'), rOp);
    assert.equal(rOp.out.status, 200);
    assert.equal(JSON.parse(rOp.out.body).ok, true);
    assert.equal(typeof handlers['/open-1c-kit/install-missing'], 'function');

    const hBsl = createKitManagerHandlers({
      dshProfileDir: profDir,
      globalSkillsDir: skillsDir,
      onecLiteStatePath: join(sandbox, 'lite2.json'),
      kitUiStatePath: join(sandbox, 'ui2.json'),
      execRunner: async () => ({ stdout: JSON.stringify({ available: false, java_path: 'java.exe' }), stderr: '' }),
    });
    const rBsl = makeRes();
    await hBsl['/open-1c-kit/bsl/check'](makeReq('POST', '/open-1c-kit/bsl/check', {}), rBsl);
    assert.equal(rBsl.out.status, 200);
    const bslData = JSON.parse(rBsl.out.body);
    assert.equal(bslData.available, false);
    assert.equal(bslData.javaPath, 'java.exe');

    // Multi-stand CRUD + detect route
    const standsPath = join(sandbox, 'stands.json');
    await upsertStand(standsPath, 'ut_dev', { url: 'http://localhost/ut_dev', role: 'dev', workspace: 'demo_ut' }, { setDefault: true });
    await upsertStand(standsPath, 'buh_test', { url: 'http://localhost/buh_test', role: 'test', workspace: 'demo_buh' });
    const regDef = await setDefaultStand(standsPath, 'buh_test');
    assert.equal(regDef.default, 'buh_test');
    const regDel = await removeStand(standsPath, 'ut_dev');
    assert.equal(regDel.removed, true);

    const det = await detectOnecLiteInstallations({
      installBaseDir: sandbox,
      fetchFn: async () => ({ ok: false, status: 404 }),
      statePath: join(sandbox, 'lite2.json'),
    });
    assert.ok(Array.isArray(det.binaries));
    assert.equal(typeof handlers['/open-1c-kit/onec-lite/detect'], 'function');
    assert.equal(typeof handlers['/open-1c-kit/stand/save'], 'function');

    // Git-only workspace (repo without local root) + autoPullProjects schedule
    const gitOnlyRes = await upsertWorkspace(join(sandbox, 'lite2.json'), 'git_ut', {
      repo: 'https://git.example.org/1c/ut.git',
      branch: 'main',
      update_on_start: 'pull',
    });
    assert.equal(gitOnlyRes.state.workspaces.git_ut.repo, 'https://git.example.org/1c/ut.git');

    const schedRes = makeRes();
    await hBsl['/open-1c-kit/schedule'](makeReq('POST', '/open-1c-kit/schedule', {
      intervalMinutes: 60,
      autoPullProjects: true,
      autoPullRepos: false,
      autoReindexOnecLite: true,
    }), schedRes);
    assert.equal(schedRes.out.status, 200);
    const schedData = JSON.parse(schedRes.out.body);
    assert.equal(schedData.schedule.autoPullProjects, true);

    // File infobase stand + ping route
    const fileDbDir = join(sandbox, 'file_db_ut');
    await mkdir(fileDbDir, { recursive: true });
    await writeFile(join(fileDbDir, '1Cv8.1CD'), '', 'utf8');
    const fileStand = await upsertStand(standsPath, 'ut_file', {
      kind: 'file',
      file_path: fileDbDir,
      role: 'dev',
      workspace: 'demo_ut',
    });
    assert.equal(fileStand.registry.stands.ut_file.kind, 'file');
    assert.equal(fileStand.registry.stands.ut_file.file_path, fileDbDir);

    const pingRes = makeRes();
    await hBsl['/open-1c-kit/stand/ping'](makeReq('POST', '/open-1c-kit/stand/ping', {
      kind: 'file',
      file_path: fileDbDir,
    }), pingRes);
    assert.equal(pingRes.out.status, 200);
    const pingData = JSON.parse(pingRes.out.body);
    assert.equal(pingData.ok, true);
    assert.equal(pingData.has1cd, true);

    // In-place rename of stand and workspace (must NOT leave duplicate)
    const renamedStand = await upsertStand(standsPath, 'ut_file_renamed', {
      kind: 'file',
      file_path: fileDbDir,
      role: 'dev',
      workspace: 'demo_ut',
    }, { previousId: 'ut_file' });
    assert.equal(Object.hasOwn(renamedStand.registry.stands, 'ut_file'), false);
    assert.equal(Object.hasOwn(renamedStand.registry.stands, 'ut_file_renamed'), true);

    const renamedWs = await upsertWorkspace(join(sandbox, 'lite2.json'), 'git_ut_renamed', {
      repo: 'https://git.example.org/1c/ut.git',
      branch: 'main',
    }, { previousName: 'git_ut' });
    assert.equal(Object.hasOwn(renamedWs.state.workspaces, 'git_ut'), false);
    assert.equal(Object.hasOwn(renamedWs.state.workspaces, 'git_ut_renamed'), true);

    // Stage 1: syncV8ProjectJson + syncProjectRules + platform-help + autoPullProjectRules
    const projDir = join(sandbox, 'proj_1c');
    await mkdir(join(projDir, '.git'), { recursive: true });
    await mkdir(join(projDir, 'cf'), { recursive: true });
    await writeFile(join(projDir, '.v8-project.json'), JSON.stringify({
      databases: [{ id: 'ut_file_renamed', aliases: ['ut'], repository: { path: '\\\\srv\\repo', user: 'Rep', password: '' } }],
    }), 'utf8');
    const stRegNow = await upsertStand(standsPath, 'ut_file_renamed', {
      kind: 'file',
      file_path: fileDbDir,
      role: 'dev',
      user: 'Admin',
      password_env: 'UT_PWD',
      allow_write: true,
    });
    const v8Sync = await syncV8ProjectJson({
      projectRoot: projDir,
      standsRegistry: stRegNow.registry,
      liteState: renamedWs.state,
      platforms: [{ version: '8.5.4.2056', path: 'C:\\Program Files\\1cv8\\8.5.4.2056\\bin', hbkCount: 80 }],
      projectRules: { devPrefix: 'ДОР_, ПР_' },
    });
    assert.equal(v8Sync.skipped, false);
    assert.equal(v8Sync.gitignoreUpdated, true);
    const v8Parsed = JSON.parse(await readFile(join(projDir, '.v8-project.json'), 'utf8'));
    assert.deepEqual(v8Parsed.devPrefix, ['ДОР_', 'ПР_']);
    const utDb = v8Parsed.databases.find((d) => d.id === 'ut_file_renamed');
    assert.equal(utDb.type, 'file');
    assert.equal(utDb.password, '');
    assert.deepEqual(utDb.aliases, ['ut']);
    assert.equal(utDb.repository.path, '\\\\srv\\repo');

    const extRulesSrc = join(sandbox, 'ext_rules');
    await mkdir(extRulesSrc, { recursive: true });
    await writeFile(join(extRulesSrc, 'custom.md'), '# Custom rule\n', 'utf8');
    const rulesSync = await syncProjectRules({
      projectRoot: projDir,
      projectRules: { devPrefix: 'ДОР_', cfeOnly: true, sourceDir: extRulesSrc, notes: 'Не трогать типовые' },
    });
    assert.equal(rulesSync.ok, true);
    assert.equal(rulesSync.externalFilesCopied, 1);

    const helpRes = makeRes();
    await hBsl['/open-1c-kit/onec-lite/platform-help'](makeReq('POST', '/open-1c-kit/onec-lite/platform-help', {
      version: '8.5.4.2056',
      path: 'C:\\Program Files\\1cv8\\8.5.4.2056\\bin',
      action: 'add',
    }), helpRes);
    assert.equal(helpRes.out.status, 200);
    const helpData = JSON.parse(helpRes.out.body);
    assert.equal(helpData.liteState.platform_help.length, 1);

    // autoConnectPlatformHelp propagates .hbk into both root and all workspaces
    const autoHelpPath = join(sandbox, 'lite_auto_help.json');
    await upsertWorkspace(autoHelpPath, 'ws_help', { root: join(projDir, 'cf') });
    const autoState = await autoConnectPlatformHelp(autoHelpPath, [
      { version: '8.3.27.1500', path: 'C:\\Program Files\\1cv8\\8.3.27.1500\\bin', hbkCount: 78 },
    ]);
    assert.equal(autoState.platform_help.length, 1);
    assert.equal(autoState.workspaces.ws_help.platform_help.length, 1);
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('Phase 1: bsl-analyzer, 2-level rules, ibases.v8i, FTS orphans, preview, v2 preset, and routes', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-phase1-'));
  try {
    const fakeHome = join(sandbox, 'home');
    const kitDir = join(sandbox, 'kit');
    const dshConfigDir = join(sandbox, 'dsh');
    const projDir = join(sandbox, 'proj_xml');
    const ftsDir = join(sandbox, 'fts');
    await mkdir(join(kitDir, 'tools', 'bsl-analyzer'), { recursive: true });
    await mkdir(join(kitDir, 'tools', 'bsl-ls'), { recursive: true });
    await mkdir(join(kitDir, 'kit', 'rules', 'project'), { recursive: true });
    await mkdir(join(projDir, 'cf', 'CommonModules', 'Demo'), { recursive: true });
    await writeFile(join(projDir, 'cf', 'Configuration.xml'), '<MetaDataObject/>', 'utf8');
    await writeFile(
      join(kitDir, 'tools', 'bsl-analyzer', 'bsl-analyzer-app-windows-amd64.exe'),
      'stub-exe',
      'utf8',
    );
    await writeFile(join(kitDir, 'tools', 'bsl-ls', 'bsl-language-server.jar'), 'stub-jar', 'utf8');

    // 1. inspectBslServer prefers native Rust bsl-analyzer by default and supports bsl-ls fallback
    const bslNative = await inspectBslServer('', kitDir);
    assert.equal(bslNative.engine, 'bsl-analyzer');
    assert.equal(bslNative.installed, true);
    assert.equal(bslNative.requiresJava, false);
    const bslJava = await inspectBslServer('', kitDir, 'bsl-ls');
    assert.equal(bslJava.engine, 'bsl-ls');
    assert.equal(bslJava.requiresJava, true);

    // 2. Two-level rules: syncGlobalTeamRules + syncProjectRules (XML format + cleans external/)
    const agentsFile = join(fakeHome, '.agents', 'AGENTS.md');
    const globalRes = await syncGlobalTeamRules({
      installBaseDir: kitDir,
      agentsMdPath: agentsFile,
      globalRules: { standards: 'Всегда пиши комментарии к экспортным методам.' },
    });
    assert.ok(globalRes.readmePath.endsWith('README.md'));
    const agentsText = await readFile(globalRes.agentsMdPath, 'utf8');
    assert.match(agentsText, /OPEN-1C-AI-KIT-TEAM-RULES-BEGIN/);

    await mkdir(join(projDir, 'rules', 'project', 'external'), { recursive: true });
    await writeFile(join(projDir, 'rules', 'project', 'external', 'stale.md'), 'old', 'utf8');
    const projRulesRes = await syncProjectRules({
      projectRoot: projDir,
      workspaceFormat: 'xml',
      projectRules: { devPrefix: 'tst_', cfeOnly: true },
    });
    assert.equal(projRulesRes.ok, true);
    await assert.rejects(() => readFile(join(projDir, 'rules', 'project', 'external', 'stale.md'), 'utf8'));
    const projConventions = await readFile(join(projDir, 'rules', 'project', 'team-conventions.md'), 'utf8');
    assert.match(projConventions, /tst_/);

    // 3. scanIbasesV8i detects prod flags cleanly
    const fakeAppData = join(sandbox, 'appdata');
    await mkdir(join(fakeAppData, '1C', '1CEStart'), { recursive: true });
    const ibasesFile = join(fakeAppData, '1C', '1CEStart', 'ibases.v8i');
    await writeFile(
      ibasesFile,
      [
        '[Demo Dev]',
        'Connect=Srvr="app-dev";Ref="demo_dev";',
        '[Demo Prod]',
        'Connect=Srvr="app-prod";Ref="demo_prod";',
      ].join('\r\n'),
      'utf8',
    );
    const scanned = await scanIbasesV8i({ appDataDir: fakeAppData });
    assert.equal(scanned.items.length, 2);
    assert.equal(scanned.items[0].isProd, false);
    assert.equal(scanned.items[1].isProd, true);

    // 4. Orphan FTS pruning
    const statePath = join(sandbox, 'onec_lite.json');
    const stateFtsDir = join(sandbox, 'fts');
    await mkdir(stateFtsDir, { recursive: true });
    await writeFile(join(stateFtsDir, 'orphan_123.db'), 'sqlite-stub', 'utf8');
    await upsertWorkspace(statePath, 'demo_xml', { root: join(projDir, 'cf') });
    const stateForFts = await readOnecLiteState(statePath);
    const ftsBefore = await inspectFtsStatuses(stateForFts, statePath);
    assert.equal(ftsBefore.orphans.count, 1);
    const pruned = await pruneOrphanFtsIndexes(stateForFts, statePath);
    assert.equal(pruned.removedCount, 1);
    const ftsAfter = await inspectFtsStatuses(stateForFts, statePath);
    assert.equal(ftsAfter.orphans.count, 0);

    // 5. buildAgentPreview
    const preview = await buildAgentPreview({
      installBaseDir: kitDir,
      agentsMdPath: agentsFile,
      workspaceName: 'demo_xml',
      projectRoot: projDir,
    });
    assert.equal(preview.workspaceName, 'demo_xml');
    assert.ok(preview.files.some((s) => /team-rules/i.test(s.path) && s.exists));
    assert.ok(preview.files.some((s) => /rules[\\/]+project/i.test(s.path) && s.exists));

    // 6. syncV8ProjectJson cleans removed _kitManagedStands
    await syncV8ProjectJson({
      projectRoot: projDir,
      standsRegistry: {
        default: 'dev_1',
        stands: {
          dev_1: { kind: 'server', server: 'srv1', ref: 'db1' },
          dev_2: { kind: 'server', server: 'srv2', ref: 'db2' },
        },
      },
    });
    await syncV8ProjectJson({
      projectRoot: projDir,
      standsRegistry: {
        default: 'dev_1',
        stands: { dev_1: { kind: 'server', server: 'srv1', ref: 'db1' } },
      },
      removedStandIds: ['dev_2'],
    });
    const v8Parsed = JSON.parse(await readFile(join(projDir, '.v8-project.json'), 'utf8'));
    const dbIds = (v8Parsed.databases || []).map((d) => d.id);
    assert.ok(dbIds.includes('dev_1'));
    assert.ok(!dbIds.includes('dev_2'));

    // 7. Team preset v2 resets allow_write only on imported stands
    const standsPath = join(sandbox, 'stands.json');
    const targetStandsPath = join(sandbox, 'stands_target.json');
    const targetUiPath = join(sandbox, 'ui_target.json');
    const targetStatePath = join(sandbox, 'onec_lite_target.json');
    await upsertStand(standsPath, 'dev_local', {
      kind: 'http',
      url: 'http://localhost/dev',
      allow_write: true,
    });
    const curState = await readOnecLiteState(statePath);
    const curStands = await readStandsRegistry(standsPath);
    const presetV2 = exportTeamPreset(curState, { roles: ['developer'] }, curStands);
    assert.equal(presetV2.version, 2);
    await upsertStand(targetStandsPath, 'existing_stand', {
      kind: 'http',
      url: 'http://localhost/existing',
      allow_write: true,
    });
    await importTeamPreset(presetV2, targetStatePath, targetUiPath, targetStandsPath);
    const importedStands = await readStandsRegistry(targetStandsPath);
    assert.equal(importedStands.stands.existing_stand.allow_write, true);
    assert.equal(importedStands.stands.dev_local.allow_write, false);

    // 8. HTTP routes: global-rules/save, agent-preview, ibases/scan, fts/prune
    const handlers = createKitManagerHandlers({
      installBaseDir: kitDir,
      globalSkillsDir: join(fakeHome, '.agents', 'skills'),
      dshProfileDir: dshConfigDir,
      onecLiteStatePath: statePath,
      kitUiStatePath: join(sandbox, 'kit-ui-state.json'),
      standsPath,
      sandboxMode: true,
    });
    try {
      const callRoute = async (method, urlPath, body = null) => {
        const routePath = urlPath.split('?')[0];
        const res = makeRes();
        const req = {
          method,
          url: urlPath,
          [Symbol.asyncIterator]: async function* () {
            if (body !== null) yield Buffer.from(JSON.stringify(body), 'utf8');
          },
        };
        await handlers[routePath](req, res);
        return { status: res.out.status, json: JSON.parse(res.out.body) };
      };

      const gSave = await callRoute('POST', '/open-1c-kit/global-rules/save', {
        standards: 'Новое правило команды.',
      });
      assert.equal(gSave.status, 200);
      assert.equal(gSave.json.ok, true);

      const prevRes = await callRoute('GET', '/open-1c-kit/agent-preview?workspace=demo_xml');
      assert.equal(prevRes.status, 200);
      assert.equal(prevRes.json.ok, true);

      const ibRes = await callRoute('POST', '/open-1c-kit/ibases/scan', { appDataDir: fakeAppData });
      assert.equal(ibRes.status, 200);
      assert.equal(ibRes.json.items.length, 2);

      const ftsRes = await callRoute('POST', '/open-1c-kit/fts/prune', {});
      assert.equal(ftsRes.status, 200);
      assert.equal(ftsRes.json.ok, true);
    } finally {
      handlers._stopScheduler();
    }
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

function createMockCordisCtx({ defaultPresetId = '' } = {}) {
  const routes = new Map();
  const tools = new Map();
  const commands = new Map();
  const presets = new Map();
  const listeners = new Map();
  const promptProviders = [];
  const cleanups = [];

  const services = {
    webServer: {
      register({ path, handler }) {
        routes.set(path, handler);
        return () => routes.delete(path);
      },
    },
    tools: {
      register(spec) {
        tools.set(spec.name, spec);
        return () => {
          if (tools.get(spec.name) === spec) tools.delete(spec.name);
        };
      },
    },
    commands: {
      register(def) {
        commands.set(def.name, def);
        return () => commands.delete(def.name);
      },
    },
    agentPresets: {
      defaultId: defaultPresetId,
      getDefaultId: () => defaultPresetId,
      register(def) {
        if (presets.has(def.id)) {
          throw new Error(`Duplicate preset id: ${def.id}`);
        }
        presets.set(def.id, def);
        return () => {
          if (presets.get(def.id) === def) presets.delete(def.id);
        };
      },
    },
    systemPrompt: {
      context(fn) {
        promptProviders.push(fn);
        return () => {
          const idx = promptProviders.indexOf(fn);
          if (idx >= 0) promptProviders.splice(idx, 1);
        };
      },
    },
    fs: null,
    jobs: null,
    agents: null,
  };

  const makeScoped = (allowedSet) => {
    const base = {
      on(eventName, handler) {
        if (!listeners.has(eventName)) listeners.set(eventName, []);
        listeners.get(eventName).push(handler);
        return () => {
          const arr = listeners.get(eventName) || [];
          const idx = arr.indexOf(handler);
          if (idx >= 0) arr.splice(idx, 1);
        };
      },
      effect(fn) {
        const dispose = fn();
        if (typeof dispose === 'function') cleanups.push(dispose);
      },
      inject(deps, cb) {
        const nextAllowed = new Set([...allowedSet, ...(Array.isArray(deps) ? deps : [deps])]);
        cb(makeScoped(nextAllowed));
      },
      get(serviceName) {
        return Object.hasOwn(services, serviceName) ? services[serviceName] : null;
      },
      dispose() {
        while (cleanups.length > 0) {
          const fn = cleanups.pop();
          try { fn(); } catch { /* ignore */ }
        }
      },
      _routes: routes,
      _tools: tools,
      _commands: commands,
      _presets: presets,
      _listeners: listeners,
      _promptProviders: promptProviders,
    };
    return new Proxy(base, {
      get(target, prop, receiver) {
        if (typeof prop === 'string' && Object.hasOwn(services, prop)) {
          if (!allowedSet.has(prop)) {
            throw new Error(`cannot get property "${prop}" without inject`);
          }
          return services[prop];
        }
        return Reflect.get(target, prop, receiver);
      },
    });
  };

  return makeScoped(new Set(['webServer']));
}

async function callRoute(routesMapOrObj, method, urlPath, body = null) {
  const routePath = urlPath.split('?')[0];
  const handler = routesMapOrObj instanceof Map ? routesMapOrObj.get(routePath) : routesMapOrObj[routePath];
  assert.equal(typeof handler, 'function', `Expected handler for ${routePath}`);
  const res = makeRes();
  const req = makeReq(method, urlPath, body);
  await handler(req, res);
  return { status: res.out.status, json: JSON.parse(res.out.body) };
}

test('v0.5 P0.3 JSON resilience (.corrupt backup + serialized partial merge) and P1.1 stand auto-dedup', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-resilience-'));
  try {
    // 1. Corrupt JSON backup instead of silent reset
    const brokenPath = join(sandbox, 'broken-ui.json');
    await writeFile(brokenPath, '{not valid json!!!', 'utf8');
    const warnings = [];
    const safeVal = await readJsonSafe(brokenPath, { ok: true }, { onWarn: (m) => warnings.push(m) });
    assert.deepEqual(safeVal, { ok: true });
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /\.corrupt-/);

    // 2. Concurrent serialized partial updates preserve sibling branches
    const uiPath = join(sandbox, 'ui-state.json');
    await Promise.all([
      updateUiState(uiPath, { guards: { rejectInvalidBsl: true } }),
      updateUiState(uiPath, { scope: { onecContextMode: 'always' } }),
      updateUiState(uiPath, { projectRulesByWorkspace: { ws1: { devPrefix: 'PR_' } } }),
      updateUiState(uiPath, { cr: { profiles: [{ id: 'p1', name: 'Main', repoUrl: 'tcp://cr.local:1542/MyRepo' }], activeProfileId: 'p1' } }),
    ]);
    const merged = await readUiState(uiPath);
    assert.equal(merged.guards.rejectInvalidBsl, true);
    assert.equal(merged.scope.onecContextMode, 'always');
    assert.equal(merged.projectRulesByWorkspace.ws1.devPrefix, 'PR_');
    assert.equal(merged.cr.profiles.length, 1);
    assert.equal(merged.cr.profiles[0].repoHost, 'cr.local');
    assert.equal(merged.cr.profiles[0].repoPort, 1542);
    assert.equal(merged.cr.profiles[0].repoName, 'MyRepo');

    // 3. serializedJsonUpdate concurrent increments
    const counterPath = join(sandbox, 'counter.json');
    await Promise.all(
      Array.from({ length: 8 }, () =>
        serializedJsonUpdate(counterPath, (cur) => ({ count: Number(cur.count || 0) + 1 })),
      ),
    );
    const counterFinal = await readJsonSafe(counterPath, {});
    assert.equal(counterFinal.count, 8);

    // 4. findMatchingStand + upsertStand auto-dedup
    const standsPath = join(sandbox, 'stands.json');
    const s1 = await upsertStand(standsPath, 'srv_fqdn', {
      kind: 'server',
      server: 'app-dev.example.local',
      ref: 'demo_ut',
      role: 'dev',
    });
    assert.equal(s1.stand, 'srv_fqdn');
    const s2 = await upsertStand(standsPath, 'srv_short_dup', {
      kind: 'server',
      server: 'app-dev',
      ref: 'DEMO_UT',
      role: 'dev',
    });
    assert.equal(s2.stand, 'srv_fqdn');
    assert.equal(s2.deduplicated, true);
    assert.equal(Object.keys(s2.registry.stands).length, 1);

    const fileDbDir = join(sandbox, 'file_ib');
    await mkdir(fileDbDir, { recursive: true });
    await upsertStand(standsPath, 'file_one', { kind: 'file', file_path: fileDbDir, role: 'dev' });
    const fDup = await upsertStand(standsPath, 'file_two', { kind: 'file', file_path: `${fileDbDir}\\`, role: 'dev' });
    assert.equal(fDup.stand, 'file_one');
    assert.equal(fDup.deduplicated, true);
    assert.equal(findMatchingStand(fDup.registry.stands, { kind: 'file', file_path: fileDbDir }), 'file_one');
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('v0.5 P1.5 helpers: bsl-analyzer-meta.json, resolveOnecLiteRuntime, readLocalGitHeadFast', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-p15-'));
  try {
    // 1. bsl-analyzer-meta.json
    const bslDir = join(sandbox, 'tools', 'bsl-analyzer');
    await mkdir(bslDir, { recursive: true });
    const fakeExe = join(bslDir, process.platform === 'win32' ? 'bsl-analyzer-app-windows-amd64.exe' : 'bsl-analyzer');
    await writeFile(fakeExe, 'stub', 'utf8');
    await writeFile(join(bslDir, 'bsl-analyzer-meta.json'), JSON.stringify({
      version: '0.4.2',
      sha256: 'abc123',
      source: 'github',
      installedAt: '2026-12-09T00:00:00Z',
    }), 'utf8');
    const bslInfo = await inspectBslServer('', sandbox);
    assert.equal(bslInfo.installed, true);
    assert.equal(bslInfo.version, '0.4.2');
    assert.equal(bslInfo.sha256, 'abc123');

    // 2. resolveOnecLiteRuntime with .venv & .cmd
    const venvScripts = join(sandbox, '.venv', process.platform === 'win32' ? 'Scripts' : 'bin');
    await mkdir(venvScripts, { recursive: true });
    const fakeLite = join(venvScripts, process.platform === 'win32' ? 'onec-lite.exe' : 'onec-lite');
    await writeFile(fakeLite, 'bin', 'utf8');
    const rtVenv = resolveOnecLiteRuntime({ installBaseDir: sandbox });
    assert.equal(rtVenv.found, true);
    assert.equal(rtVenv.source, 'venv_bin');
    assert.equal(rtVenv.command, fakeLite);

    if (process.platform === 'win32') {
      const fakeCmd = join(sandbox, 'onec-lite.cmd');
      await writeFile(fakeCmd, '@echo off', 'utf8');
      const rtCmd = resolveOnecLiteRuntime({ explicitPath: fakeCmd });
      assert.equal(rtCmd.found, true);
      assert.equal(rtCmd.wrappedCmd, true);
      assert.match(rtCmd.command, /cmd\.exe$/i);
      assert.deepEqual(rtCmd.args.slice(0, 3), ['/d', '/s', '/c']);
    }

    // 3. readLocalGitHeadFast (loose ref + packed-refs)
    const gitRepo = join(sandbox, 'git_demo');
    await mkdir(join(gitRepo, '.git', 'refs', 'heads'), { recursive: true });
    await writeFile(join(gitRepo, '.git', 'HEAD'), 'ref: refs/heads/main\n', 'utf8');
    await writeFile(join(gitRepo, '.git', 'refs', 'heads', 'main'), '0123456789abcdef0123456789abcdef01234567\n', 'utf8');
    const headLoose = readLocalGitHeadFast(gitRepo);
    assert.equal(headLoose.ok, true);
    assert.equal(headLoose.branch, 'main');
    assert.equal(headLoose.shortHead, '0123456');

    await writeFile(join(gitRepo, '.git', 'HEAD'), 'ref: refs/heads/feature/packed\n', 'utf8');
    await writeFile(join(gitRepo, '.git', 'packed-refs'), '# pack-refs\nfedcba9876543210fedcba9876543210fedcba98 refs/heads/feature/packed\n', 'utf8');
    const headPacked = readLocalGitHeadFast(gitRepo);
    assert.equal(headPacked.ok, true);
    assert.equal(headPacked.branch, 'feature/packed');
    assert.equal(headPacked.shortHead, 'fedcba9');
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('v0.5 sessionToggles reboot lifecycle, scope isolation, HTTP routes, slash commands, and tools', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-v05-runtime-'));
  try {
    const litePath = join(sandbox, 'onec-lite', 'config.json');
    const uiPath = join(sandbox, 'kit-ui-state.json');
    const standsPath = join(sandbox, 'stands.json');
    const onecWsDir = join(sandbox, 'onec_cfg');
    const nonOnecDir = join(sandbox, 'python_app');
    await mkdir(onecWsDir, { recursive: true });
    await mkdir(nonOnecDir, { recursive: true });
    await writeFile(join(onecWsDir, 'Configuration.xml'), '<MetaDataObject/>', 'utf8');
    await writeFile(join(onecWsDir, 'Sample.bsl'), 'Процедура Тест() Экспорт\nКонецПроцедуры\n', 'utf8');
    await writeFile(join(nonOnecDir, 'app.py'), 'print("hello")\n', 'utf8');

    let doctorCalls = 0;
    const bootCfg = {
      sandboxMode: true,
      installBaseDir: sandbox,
      onecLiteStatePath: litePath,
      kitUiStatePath: uiPath,
      standsPath,
      programRoots: [join(sandbox, 'pf')],
      execRunner: async (_cmd, args) => {
        if (args.includes('doctor')) {
          doctorCalls += 1;
          return { stdout: JSON.stringify({ tools: { uv: { ok: true } }, repositories: {}, clients: { dsh: {} } }), stderr: '' };
        }
        return { stdout: '{"ok":true}', stderr: '' };
      },
    };

    const ctx1 = createMockCordisCtx();
    apply(ctx1, bootCfg);

    // 1. GET /open-1c-kit/status fields + doctor 60s TTL cache + ?force=1
    const st1 = await callRoute(ctx1._routes, 'GET', '/open-1c-kit/status');
    assert.equal(st1.status, 200);
    assert.equal(st1.json.pluginVersion, PLUGIN_VERSION);
    assert.deepEqual(st1.json.sessionToggles, { rustBslEnabled: true, externalLintEnabled: true });
    assert.equal(st1.json.scope.onecContextMode, 'auto');
    assert.ok(st1.json.dynamicRulesCatalog);
    assert.ok(Array.isArray(st1.json.cr.profiles));
    assert.ok(st1.json.unsafeActionProtection);
    assert.equal(doctorCalls, 1);

    await callRoute(ctx1._routes, 'GET', '/open-1c-kit/status');
    assert.equal(doctorCalls, 1, 'doctor should be cached within 60s TTL');
    await callRoute(ctx1._routes, 'GET', '/open-1c-kit/status?force=1');
    assert.equal(doctorCalls, 2, '?force=1 should bypass doctor TTL cache');

    // 2. sessionToggles: disable -> onec_check_bsl skips -> reboot resets to true
    const togOff = await callRoute(ctx1._routes, 'POST', '/open-1c-kit/session-toggles', { rustBslEnabled: false });
    assert.equal(togOff.status, 200);
    assert.equal(togOff.json.sessionToggles.rustBslEnabled, false);

    const checkBslTool = ctx1._tools.get('onec_check_bsl');
    assert.ok(checkBslTool, 'onec_check_bsl must be registered');
    const skippedRes = await checkBslTool.execute({ code: 'Процедура А() КонецПроцедуры' });
    assert.equal(skippedRes.ok, true);
    assert.equal(skippedRes.skipped, true);
    assert.equal(skippedRes.reason, 'disabled_for_session');

    // Re-enable and test snippet + path resolution + attachBslCheckMeta
    await callRoute(ctx1._routes, 'POST', '/open-1c-kit/session-toggles', { rustBslEnabled: true });
    const badSnippet = await checkBslTool.execute({ code: 'Если Истина Тогда\n  А = 1;' });
    assert.equal(badSnippet.ok, false);
    assert.ok(['syntax_only', 'full', 'degraded'].includes(badSnippet.checkLevel));
    assert.equal(typeof badSnippet.bslCheckDegraded, 'boolean');

    const relPathRes = await checkBslTool.execute({ path: 'Sample.bsl' }, { cwd: onecWsDir });
    assert.equal(relPathRes.ok, true);
    assert.ok(resolveToolPath('Sample.bsl', { execCtx: { cwd: onecWsDir }, mustExist: true }).ok);
    assert.equal(attachBslCheckMeta({ blocked: true }).checkLevel, 'blocked_full_config');

    // 3. Scope isolation & systemPrompt.context & syncManagedTools
    assert.equal(ctx1._promptProviders.length, 1);
    const promptIn1c = ctx1._promptProviders[0]({ sessionId: 's1', cwd: onecWsDir });
    assert.match(promptIn1c, /ОписаниеОповещения/);
    const promptInPy = ctx1._promptProviders[0]({ sessionId: 's2', cwd: nonOnecDir });
    assert.equal(promptInPy, '');

    const scOff = await callRoute(ctx1._routes, 'POST', '/open-1c-kit/scope', { onecContextMode: 'off' });
    assert.equal(scOff.status, 200);
    assert.equal(scOff.json.scope.onecContextMode, 'off');
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(ctx1._tools.has('onec_check_bsl'), false, 'managed 1C tools must unregister when mode=off');
    assert.equal(ctx1._tools.has('onec_kit_help'), true, 'base tools must remain registered');
    assert.equal(ctx1._tools.has('onec_kit_configure'), true);
    assert.equal(ctx1._tools.has('onec_read_document'), true);

    await callRoute(ctx1._routes, 'POST', '/open-1c-kit/scope', { onecContextMode: 'auto' });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(ctx1._tools.has('onec_check_bsl'), true, 'managed 1C tools must re-register when mode=auto');

    // 4. CR profile, CR op, CR jobs, and conf-cfg routes
    const crAdd = await callRoute(ctx1._routes, 'POST', '/open-1c-kit/cr/profile', {
      action: 'upsert',
      profile: { id: 'demo_cr', name: 'Demo CR', repoUrl: 'tcp://cr-srv.local:1542/DemoRepo', workspaceDir: onecWsDir },
    });
    assert.equal(crAdd.status, 200);
    assert.equal(crAdd.json.cr.activeProfileId, 'demo_cr');

    const crJobs = await callRoute(ctx1._routes, 'GET', '/open-1c-kit/cr/jobs');
    assert.equal(crJobs.status, 200);
    assert.ok(Array.isArray(crJobs.json.jobs));

    const crOpList = await callRoute(ctx1._routes, 'POST', '/open-1c-kit/cr/op', { operation: 'list_jobs' });
    assert.equal(crOpList.status, 200);
    assert.ok(Array.isArray(crOpList.json.jobs));

    const confBad = await callRoute(ctx1._routes, 'POST', '/open-1c-kit/conf-cfg', { enabled: true, regex: '.*' });
    assert.equal(confBad.status, 400);
    const confPath = join(sandbox, 'conf', 'conf.cfg');
    const confOk = await callRoute(ctx1._routes, 'POST', '/open-1c-kit/conf-cfg', {
      enabled: true,
      regex: '.*(dev|test).*',
      confPath,
    });
    assert.equal(confOk.status, 200);
    assert.equal(confOk.json.unsafeActionProtection.hasDirective, true);

    // 5. onec_kit_configure (zero-secret check + dryRun + actions) & onec_kit_help summary <= 4 KB
    const cfgTool = ctx1._tools.get('onec_kit_configure');
    const secretRej = await cfgTool.execute({ action: 'add_or_update_stand', stand: { id: 's1', password: 'raw-password' } });
    assert.equal(secretRej.ok, false);
    assert.match(secretRej.error, /секрет|парол/i);

    const dryRes = await cfgTool.execute({ action: 'set_guards', guards: { piiFilterEnabled: true }, dryRun: true });
    assert.equal(dryRes.ok, true);
    assert.equal(dryRes.dryRun, true);

    const helpTool = ctx1._tools.get('onec_kit_help');
    const helpSummary = await helpTool.execute({ section: 'summary' });
    assert.equal(helpSummary.ok, true);
    assert.ok(JSON.stringify(helpSummary).length <= 4096, 'summary payload should be <= 4 KB');

    // 6. All 7 slash commands
    const runCmd = async (cmdName, argsText = '', cwd = onecWsDir) => {
      const def = ctx1._commands.get(cmdName);
      assert.ok(def, `Command /${cmdName} must be registered`);
      assert.equal(typeof def.handler, 'function');
      return def.handler({ args: argsText, agent: { cwd, session: { id: 'cmd-sess' } } });
    };

    const rHelp = await runCmd('help-1c');
    assert.notEqual(rHelp.kind, 'error');
    assert.match(rHelp.text, new RegExp(`1C AI Kit v${PLUGIN_VERSION.replace(/\./g, '\\.')}`));

    const rPiiOn = await runCmd('pii', 'on');
    assert.equal(rPiiOn.kind, 'success');
    const rPiiSt = await runCmd('pii', 'status');
    assert.match(rPiiSt.text, /\*\*ON\*\*/);
    await runCmd('pii', 'off');

    const rBslOn = await runCmd('bsl-guard', 'on');
    assert.equal(rBslOn.kind, 'success');
    const rBslSt = await runCmd('bsl-guard', 'status');
    assert.match(rBslSt.text, /\*\*ON\*\*/);
    await runCmd('bsl-guard', 'off');

    const rMode = await runCmd('1c-mode', 'session off');
    assert.equal(rMode.kind, 'success');
    const rModeSt = await runCmd('1c-mode', 'status');
    assert.match(rModeSt.text, /ВЫКЛЮЧЕН/);
    await runCmd('1c-mode', 'session auto');

    const rCrList = await runCmd('cr-profile', 'list');
    assert.notEqual(rCrList.kind, 'error');
    assert.match(rCrList.text, /demo_cr/);

    const rOpsx = await runCmd('opsx-propose', 'TASK-42 Контроль остатков', sandbox);
    assert.equal(rOpsx.kind, 'success');
    const opsxProposal = await readFile(join(sandbox, 'openspec', 'changes', 'TASK-42-kontrol-ostatkov', 'proposal.md'), 'utf8');
    assert.match(opsxProposal, /TASK-42/);

    const junitFile = join(sandbox, 'junit.xml');
    await writeFile(junitFile, '<testsuite name="Demo"><testcase name="OkTest" time="0.1"/></testsuite>', 'utf8');
    const rReceipt = await runCmd('receipt', `html ${junitFile}`);
    assert.equal(rReceipt.kind, 'success');
    assert.match(rReceipt.text, /VERIFIED/);

    // 7. Reboot test: disable sessionToggles -> dispose -> second apply -> resets to true!
    await callRoute(ctx1._routes, 'POST', '/open-1c-kit/session-toggles', { rustBslEnabled: false, externalLintEnabled: false });
    ctx1.dispose();

    const ctx2 = createMockCordisCtx();
    apply(ctx2, bootCfg);
    const stAfterReboot = await callRoute(ctx2._routes, 'GET', '/open-1c-kit/status');
    assert.deepEqual(stAfterReboot.json.sessionToggles, { rustBslEnabled: true, externalLintEnabled: true });
    ctx2.dispose();
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('v0.5.1 agentPresets registration (6 roles, strict Cordis Proxy, scope off neutral fallback) and systemPrompt tool map', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-v051-presets-'));
  try {
    const litePath = join(sandbox, 'onec-lite', 'config.json');
    const uiPath = join(sandbox, 'kit-ui-state.json');
    const standsPath = join(sandbox, 'stands.json');
    const onecWsDir = join(sandbox, 'onec_cfg');
    await mkdir(onecWsDir, { recursive: true });
    await writeFile(join(onecWsDir, 'Configuration.xml'), '<MetaDataObject/>', 'utf8');
    await updateUiState(uiPath, { roles: ['architect', 'developer'] });

    const ctx = createMockCordisCtx({ defaultPresetId: 'open-1c-developer' });
    // Strict Cordis Proxy self-check: direct ctx.agentPresets without inject must throw
    assert.throws(() => ctx.agentPresets, /cannot get property "agentPresets" without inject/);

    apply(ctx, {
      sandboxMode: true,
      installBaseDir: sandbox,
      onecLiteStatePath: litePath,
      kitUiStatePath: uiPath,
      standsPath,
      programRoots: [join(sandbox, 'pf')],
      execRunner: async () => ({ stdout: '{"tools":{}}', stderr: '' }),
    });

    // 1. All 6 role presets registered
    const expectedIds = [
      'open-1c-business-analyst',
      'open-1c-system-analyst',
      'open-1c-architect',
      'open-1c-developer',
      'open-1c-reviewer',
      'open-1c-qa',
    ];
    assert.equal(ctx._presets.size, 6);
    for (const id of expectedIds) {
      const p = ctx._presets.get(id);
      assert.ok(p, `Preset ${id} must be registered`);
      assert.match(p.name, /^1С · /);
      assert.ok(Array.isArray(p.plugins));
      const persona = p.plugins.find((pl) => pl.name === '@deepseek-ai/dsh-persona');
      assert.ok(persona && typeof persona.config?.prefix === 'string');
      assert.match(persona.config.prefix, /ОписаниеОповещения/);
      assert.match(persona.config.prefix, /onec_lite/);
      assert.ok(p.plugins.some((pl) => pl.name === '@deepseek-ai/dsh-agent-instructions'));
      assert.ok(p.plugins.some((pl) => pl.name === '@deepseek-ai/dsh-time-context'));
      assert.ok(p.plugins.some((pl) => pl.name === 'cordis:group' && pl.isolate?.compaction));
    }

    // Developer preset includes shell + jobs tools
    const devPreset = ctx._presets.get('open-1c-developer');
    assert.ok(devPreset.plugins.some((pl) => pl.name === '@deepseek-ai/dsh-tool-jobs'));
    assert.ok(devPreset.plugins.some((pl) => pl.name === '@deepseek-ai/dsh-tool-pwsh' || pl.name === '@deepseek-ai/dsh-tool-bash'));

    // 2. Enhanced systemPrompt.context contains all 9 onec_* tools, MCP servers, commands, and active roles
    await new Promise((r) => setTimeout(r, 30));
    const spText = ctx._promptProviders[0]({ sessionId: 'sp-1', cwd: onecWsDir });
    for (const toolName of [
      'onec_check_bsl',
      'onec_check_xml_integrity',
      'onec_parse_check_log',
      'onec_build_artifact',
      'onec_cr_sandbox_sync',
      'onec_cr_repo_ops',
      'onec_read_document',
      'onec_kit_help',
      'onec_kit_configure',
    ]) {
      assert.ok(spText.includes(toolName), `systemPrompt.context must mention ${toolName}`);
    }
    assert.match(spText, /onec_lite/);
    assert.match(spText, /onec_bsl/);
    assert.match(spText, /onec_stand/);
    assert.match(spText, /\/help-1c/);
    assert.match(spText, /\/receipt/);
    assert.match(spText, /\/1c-mode/);
    assert.match(spText, /Архитектор/);
    assert.match(spText, /Разработчик 1С/);

    // 3. onecContextMode: 'off' removes all 1C presets except selected defaultPresetId (neutralized)
    await callRoute(ctx._routes, 'POST', '/open-1c-kit/scope', { onecContextMode: 'off' });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(ctx._presets.size, 1);
    assert.ok(ctx._presets.has('open-1c-developer'));
    const neutralDev = ctx._presets.get('open-1c-developer');
    const neutralPersona = neutralDev.plugins.find((pl) => pl.name === '@deepseek-ai/dsh-persona');
    assert.match(neutralPersona.config.prefix, /выключен/i);

    // Switching back to 'auto' restores all 6 presets
    await callRoute(ctx._routes, 'POST', '/open-1c-kit/scope', { onecContextMode: 'auto' });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(ctx._presets.size, 6);

    // 4. dispose() removes all registered presets
    ctx.dispose();
    assert.equal(ctx._presets.size, 0);
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});
