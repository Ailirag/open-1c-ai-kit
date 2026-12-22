// Regression & boundary tests for open-1c-ai-kit v0.6.1 fresh backport:
// - async git cat-file --batch reader (git-head-reader.js)
// - sparse worktree Stub-CF & CFE builder + Enum stub XML sanitization + --data= + timeoutMs
// - full form bundles across git-build, partial-apply & cr-sandbox-sync (Windows slash/case dedup)
// - ConfigDumpInfo.xml filtering, parseJsonStripBom, validateGitBuildManifest, /DisableStartupMessages, HTTPS-only resolveAuthEnv
// - infobase write-lock auto-recovery (including corrupt .lock with grace & stale .recover cleanup)
// - build-output-check anti-false-PASS, compile_cfe useTempInfobase, native-job failure detail
// - MCP secret redactor (1C flags, argv, JSON, image preservation, isError empty-content fallback)
// - DSH session task titler (prefix replacement, summary upgrade, transient failure retry)
// - YAxUnit failure diagnostics & arg masking, SQL_PERMISSION_DENIED login errors, tool readOnlyHint annotations, developer role rule
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { existsSync, mkdirSync, readFileSync, utimesSync, writeFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';

import { extractGitHeadFiles, openGitHeadReader } from '../git-head-reader.js';
import { describeBuildFailure, inspectBuildOutput, snapshotBuildOutput } from '../build-output-check.js';
import {
  installMcpSecretRedactor,
  isRedactableMcpTool,
  redactOnecSecrets,
  redactOnecSecretsInText,
  redactPostDecision,
} from '../mcp-secret-redactor.js';
import {
  buildTaskSessionTitle,
  createSessionTaskTitler,
  extractTaskFromToolCall,
} from '../session-task-title.js';
import {
  buildBinaryArtifactsForGitBuild,
  buildExtensionCfe,
  buildStubCf,
  detectChangedScopes,
  materializeGitPrefixToDir,
  materializeTreeOverlay,
  resolveFallbackRepoDir,
  sanitizeVerbatimStubXml,
} from '../stub-cf-builder.js';
import {
  cloneOrSyncGitBuildRepo,
  expandFormBundleRelPaths,
  isServiceDumpFile,
  packageGitBuildArtifact,
  parseJsonStripBom,
  pullGitBuildSource,
  validateGitBuildManifest,
} from '../git-build-manager.js';
import { applyPartialChangesToStand } from '../partial-apply-manager.js';
import { expandBindingGroupForms, routeWorkspaceFilesByBinding } from '../cr-sandbox-sync.js';
import { staleIbLockReason, withInfobaseWriteLock } from '../infobase-lock.js';
import { buildConnectionArgs, describe1cStepFailure, mask1cArgsForLog } from '../yaxunit-runner.js';
import { classify1cOperationError } from '../sandbox-hardening.js';
import { build1cExternalArtifact } from '../platform-tools.js';
import { startNativeDshJob } from '../native-job.js';
import { atomicWriteJson } from '../kit-state.js';
import { apply, PLUGIN_VERSION } from '../index.js';

function git(cwd, args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', windowsHide: true });
}

function initTempGitRepo(dir, files = {}) {
  mkdirSync(dir, { recursive: true });
  git(dir, ['init']);
  git(dir, ['config', 'user.email', 'test@example.com']);
  git(dir, ['config', 'user.name', 'Test User']);
  git(dir, ['config', 'core.quotepath', 'false']);
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(dir, ...rel.split('/'));
    mkdirSync(join(abs, '..'), { recursive: true });
    writeFileSync(abs, content);
  }
  git(dir, ['add', '-A']);
  git(dir, ['commit', '-m', 'init']);
}

const MINIMAL_CFG_XML = `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.18">
  <Configuration uuid="11111111-1111-1111-1111-111111111111">
    <InternalInfo/>
    <Properties><Name>TestConf</Name><DefaultLanguage>Language.Русский</DefaultLanguage></Properties>
    <ChildObjects>
      <Language>Русский</Language>
      <Catalog>Номенклатура</Catalog>
      <Enum>Статусы</Enum>
    </ChildObjects>
  </Configuration>
</MetaDataObject>`;

const MINIMAL_LANG_XML = `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.18">
  <Language uuid="22222222-2222-2222-2222-222222222222">
    <Properties><Name>Русский</Name><LanguageCode>ru</LanguageCode></Properties>
  </Language>
</MetaDataObject>`;

const MINIMAL_ENUM_XML = `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.18">
  <Enum uuid="33333333-3333-3333-3333-333333333333">
    <Properties><Name>Статусы</Name></Properties>
    <ChildObjects>
      <EnumValue uuid="33333333-3333-3333-3333-333333333334"><Properties><Name>Новый</Name></Properties></EnumValue>
      <Form>ФормаСписка</Form>
      <Form/>
      <Template>МакетПечати</Template>
      <Command>КомандаСтатуса</Command>
    </ChildObjects>
  </Enum>
</MetaDataObject>`;

const MINIMAL_CATALOG_XML = `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.18">
  <Catalog uuid="44444444-4444-4444-4444-444444444444">
    <Properties><Name>Номенклатура</Name></Properties>
    <ChildObjects>
      <Attribute uuid="44444444-4444-4444-4444-444444444445">
        <Properties>
          <Name>Статус</Name>
          <Type><v8:Type xmlns:v8="http://v8.1c.ru/8.1/data/core">cfg:EnumRef.Статусы</v8:Type></Type>
        </Properties>
      </Attribute>
      <Form>ФормаЭлемента</Form>
    </ChildObjects>
  </Catalog>
</MetaDataObject>`;

const MINIMAL_EXT_CFG_XML = `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.18">
  <Configuration uuid="55555555-5555-5555-5555-555555555555">
    <Properties>
      <Name>МоеРасширение</Name>
      <ConfigurationExtensionPurpose>Customization</ConfigurationExtensionPurpose>
      <NamePrefix>МР_</NamePrefix>
    </Properties>
    <ChildObjects/>
  </Configuration>
</MetaDataObject>`;

test('v0.6.1 git-head-reader: streams real HEAD blobs (Cyrillic, 0-byte, missing) and fails fast on stall', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'open1c-ghr-'));
  try {
    const repoDir = join(dir, 'repo');
    initTempGitRepo(repoDir, {
      'src/CommonModules/МойМодуль/Ext/Module.bsl': Buffer.from('\uFEFFПроцедура Тест() Экспорт\r\nКонецПроцедуры\r\n', 'utf8'),
      'src/empty.txt': Buffer.alloc(0),
      'src/bin.dat': Buffer.from([0x00, 0x01, 0x0a, 0x0d, 0xff]),
    });

    const reader = openGitHeadReader(repoDir);
    try {
      const bsl = await reader.read('src/CommonModules/МойМодуль/Ext/Module.bsl');
      assert.ok(Buffer.isBuffer(bsl));
      assert.match(bsl.toString('utf8'), /Процедура Тест/);

      const empty = await reader.read('src/empty.txt');
      assert.ok(Buffer.isBuffer(empty));
      assert.equal(empty.length, 0);

      const bin = await reader.read('src/bin.dat');
      assert.deepEqual(bin, Buffer.from([0x00, 0x01, 0x0a, 0x0d, 0xff]));

      const missing = await reader.read('src/does-not-exist.xml');
      assert.equal(missing, null);

      const badPath = await reader.read('src/bad\npath.xml');
      assert.equal(badPath, null);
    } finally {
      reader.close();
    }

    const outDir = join(dir, 'extracted');
    const written = await extractGitHeadFiles(repoDir, [
      { gitPath: 'src/CommonModules/МойМодуль/Ext/Module.bsl', dst: join(outDir, 'Module.bsl') },
      { gitPath: 'src/empty.txt', dst: join(outDir, 'empty.txt') },
      { gitPath: 'src/missing.xml', dst: join(outDir, 'missing.xml') },
    ]);
    assert.equal(written, 2);
    assert.equal(existsSync(join(outDir, 'Module.bsl')), true);
    assert.equal(readFileSync(join(outDir, 'empty.txt')).length, 0);
    assert.equal(existsSync(join(outDir, 'missing.xml')), false);

    // Stall timeout guard with hanging fake child
    const fakeSpawn = () => {
      const child = new EventEmitter();
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      child.stderr = new PassThrough();
      child.killed = false;
      child.kill = () => { child.killed = true; setImmediate(() => child.emit('close', 1)); };
      return child;
    };
    const stalled = openGitHeadReader(repoDir, { stallTimeoutMs: 40, spawnFn: fakeSpawn });
    await assert.rejects(() => stalled.read('src/empty.txt'), /не отвечает/i);
    await stalled.close();
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('v0.6.1 stub-cf-builder: Enum XML sanitization, sparse worktree HEAD backfill, --data=, timeoutMs & warnings', async () => {
  // 1. sanitizeVerbatimStubXml strips paired & self-closing Form/Template/Command from Enum stub while preserving EnumValue
  const cleanEnum = sanitizeVerbatimStubXml(MINIMAL_ENUM_XML);
  assert.match(cleanEnum, /<EnumValue/);
  assert.match(cleanEnum, /Новый/);
  assert.doesNotMatch(cleanEnum, /<Form\b|<Template\b|<Command\b/);

  const dir = await mkdtemp(join(tmpdir(), 'open1c-sparse-'));
  try {
    const mainRepo = join(dir, 'main-repo');
    initTempGitRepo(mainRepo, {
      'src/Configuration.xml': MINIMAL_CFG_XML,
      'src/Languages/Русский.xml': MINIMAL_LANG_XML,
      'src/Enums/Статусы.xml': MINIMAL_ENUM_XML,
      'src/Catalogs/Номенклатура.xml': MINIMAL_CATALOG_XML,
      'src/Catalogs/Номенклатура/Forms/ФормаЭлемента.xml': '<MetaDataObject><Form><Properties><Name>ФормаЭлемента</Name></Properties></Form></MetaDataObject>',
      'src/Catalogs/Номенклатура/Forms/ФормаЭлемента/Ext/Form.xml': '<Form><AutoCommandBar/></Form>',
      'src/Catalogs/Номенклатура/Forms/ФормаЭлемента/Ext/Form/Module.bsl': '// original\r\n',
      'extensions/MyExt/Configuration.xml': MINIMAL_EXT_CFG_XML,
      'extensions/MyExt/CommonModules/Модуль/Ext/Module.bsl': '// ext\r\n',
    });

    // Create a sparse worktree containing ONLY the edited form module (no Configuration.xml, no Enums/Статусы.xml)
    const wtDir = join(dir, 'sparse-wt');
    git(mainRepo, ['worktree', 'add', '--no-checkout', '-b', 'task-101', wtDir, 'HEAD']);
    git(wtDir, ['sparse-checkout', 'set', '--no-cone', 'src/Catalogs/Номенклатура/Forms/ФормаЭлемента/Ext/Form/Module.bsl']);
    git(wtDir, ['checkout']);
    assert.equal(existsSync(join(wtDir, 'src', 'Configuration.xml')), false);
    assert.equal(existsSync(join(wtDir, 'src', 'Enums', 'Статусы.xml')), false);

    // resolveFallbackRepoDir discovers the main repo from linked worktree .git commondir
    const detectedFallback = resolveFallbackRepoDir(wtDir);
    assert.equal(detectedFallback.toLowerCase(), mainRepo.toLowerCase());

    // detectChangedScopes works purely via git HEAD even without fallbackRepoDir
    const scopes = detectChangedScopes(wtDir, ['src/Catalogs/Номенклатура/Forms/ФормаЭлемента/Ext/Form/Module.bsl']);
    assert.ok(scopes.mainConfig);
    assert.deepEqual(scopes.mainConfig.objects, ['Catalog.Номенклатура']);

    // materializeTreeOverlay combines HEAD + sparse edits + deletions
    const overlayDir = join(dir, 'overlay-ext');
    const ov = await materializeTreeOverlay({
      repoDir: wtDir,
      relPrefix: 'extensions/MyExt',
      dstDir: overlayDir,
    });
    assert.equal(ov.ok, true);
    assert.equal(existsSync(join(overlayDir, 'Configuration.xml')), true);

    // Dirty mainRepo so resolveFallbackRepoDir declines it, forcing pure git cat-file --batch HEAD backfill
    writeFileSync(join(mainRepo, 'src', 'Configuration.xml'), `${MINIMAL_CFG_XML}\n<!-- dirty -->`);
    assert.equal(resolveFallbackRepoDir(wtDir), '');

    // buildStubCf via git HEAD backfill (without fallbackSrcRoot) passes --data= and timeoutMs and discovers Enum.Статусы stub
    const recordedCalls = [];
    const fakeIbcmdRunner = async (_exe, args, opts) => {
      recordedCalls.push({ args, timeoutMs: opts?.timeoutMs });
      if (args[0] === 'config' && args[1] === 'save') {
        writeFileSync(args[args.length - 1], Buffer.from('FAKE-CF-BINARY'));
      }
      return { ok: true, code: 0, stdout: 'OK', stderr: '' };
    };

    const stubOut = join(dir, 'stub-out');
    const stubRes = await buildStubCf({
      srcRoot: join(wtDir, 'src'),
      gitRepoDir: wtDir,
      gitSrcPrefix: 'src',
      targetObjects: ['Catalog.Номенклатура'],
      outDir: stubOut,
      taskId: 'TASK-101',
      ibcmdExe: 'ibcmd.exe',
      ibcmdRunner: fakeIbcmdRunner,
      timeoutMs: 45_000,
    });
    assert.equal(stubRes.ok, true, stubRes.error);
    assert.ok(stubRes.stubs.includes('Enum.Статусы'), `expected Enum.Статусы stub, got ${JSON.stringify(stubRes.stubs)}`);
    assert.equal(recordedCalls.length, 3);
    assert.ok(recordedCalls.every((c) => c.args.some((a) => a.startsWith('--data='))));
    assert.ok(recordedCalls.every((c) => c.timeoutMs === 45_000));

    // buildExtensionCfe on sparse worktree passes --data= and custom timeoutMs
    recordedCalls.length = 0;
    const cfeOut = join(dir, 'cfe-out');
    const cfeRes = await buildExtensionCfe({
      extRoot: join(wtDir, 'extensions', 'MyExt'),
      gitRepoDir: wtDir,
      gitExtPrefix: 'extensions/MyExt',
      outDir: cfeOut,
      ibcmdExe: 'ibcmd.exe',
      ibcmdRunner: fakeIbcmdRunner,
      timeoutMs: 55_000,
    });
    assert.equal(cfeRes.ok, true, cfeRes.error);
    assert.equal(cfeRes.extensionName, 'МоеРасширение');
    assert.equal(recordedCalls.length, 4);
    assert.ok(recordedCalls.every((c) => c.args.some((a) => a.startsWith('--data='))));
    assert.ok(recordedCalls.every((c) => c.timeoutMs === 55_000));

    // Detailed warning when changed files have no 1C metadata targets
    const noTarget = await buildBinaryArtifactsForGitBuild({
      repoDir: mainRepo,
      changedFiles: ['README.md'],
      artifactDir: join(dir, 'no-target'),
      ibcmdRunner: fakeIbcmdRunner,
    });
    assert.equal(noTarget.attempted, false);
    assert.equal(noTarget.skippedReason, 'no_1c_metadata_targets');
    assert.match(noTarget.warnings[0], /изменённых файлов: 1/);
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('v0.6.1 form bundles, ConfigDumpInfo filter, manifest BOM/validation, /DisableStartupMessages & HTTPS-only auth', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'open1c-bundle-'));
  try {
    // 1. parseJsonStripBom & validateGitBuildManifest dirty inputs
    assert.deepEqual(parseJsonStripBom('\uFEFF{"schemaVersion":1}'), { schemaVersion: 1 });
    assert.equal(validateGitBuildManifest(null).ok, false);
    assert.equal(validateGitBuildManifest({ schemaVersion: 0, changedFiles: [] }).ok, false);
    assert.equal(validateGitBuildManifest({ schemaVersion: 1, changedFiles: 'not-array' }).ok, false);
    assert.equal(validateGitBuildManifest({ schemaVersion: 1, changedFiles: ['../escape.bsl'] }).ok, false);
    assert.equal(validateGitBuildManifest({ schemaVersion: 1, changedFiles: ['src/CommonModules/A/Ext/Module.bsl'] }).ok, true);
    assert.equal(isServiceDumpFile('src/ConfigDumpInfo.xml'), true);
    assert.equal(isServiceDumpFile('ConfigDumpInfo.xml'), true);
    assert.equal(isServiceDumpFile('src/CommonModules/A/Ext/Module.bsl'), false);

    // 2. Full form bundle expansion in git-build -> partial-apply
    const repoDir = join(dir, 'repo');
    initTempGitRepo(repoDir, {
      'src/Configuration.xml': MINIMAL_CFG_XML,
      'src/ConfigDumpInfo.xml': '<ConfigDumpInfo formatVersion="2.18"/>',
      'src/Catalogs/Номенклатура.xml': MINIMAL_CATALOG_XML,
      'src/Catalogs/Номенклатура/Forms/ФормаЭлемента.xml': '<MetaDataObject><Form><Properties><Name>ФормаЭлемента</Name></Properties></Form></MetaDataObject>',
      'src/Catalogs/Номенклатура/Forms/ФормаЭлемента/Ext/Form.xml': '<Form><Title>Old</Title></Form>',
      'src/Catalogs/Номенклатура/Forms/ФормаЭлемента/Ext/Form/Module.bsl': '// form module\r\n',
    });

    // Modify ONLY Ext/Form.xml + ConfigDumpInfo.xml (classic trap where partial load zeroes Module.bsl!)
    writeFileSync(join(repoDir, 'src', 'Catalogs', 'Номенклатура', 'Forms', 'ФормаЭлемента', 'Ext', 'Form.xml'), '<Form><Title>New</Title></Form>');
    writeFileSync(join(repoDir, 'src', 'ConfigDumpInfo.xml'), '<ConfigDumpInfo formatVersion="2.18" updated="1"/>');

    const expanded = expandFormBundleRelPaths(
      ['src/Catalogs/Номенклатура/Forms/ФормаЭлемента/Ext/Form.xml'],
      [repoDir],
    );
    assert.ok(expanded.includes('src/Catalogs/Номенклатура/Forms/ФормаЭлемента.xml'));
    assert.ok(expanded.includes('src/Catalogs/Номенклатура/Forms/ФормаЭлемента/Ext/Form.xml'));
    assert.ok(expanded.includes('src/Catalogs/Номенклатура/Forms/ФормаЭлемента/Ext/Form/Module.bsl'));

    const buildRoot = join(dir, 'builds');
    const pkg = await packageGitBuildArtifact({
      taskId: 'TASK-202',
      repoDir,
      buildRoot,
      skipAutoChecks: true,
      buildStubCf: false,
    });
    assert.equal(pkg.ok, true, pkg.error);
    // artifact/xml-delta must contain the companion Module.bsl AND manifest.fileHashes must cover it
    assert.equal(existsSync(join(pkg.buildDir, 'artifact', 'xml-delta', 'src', 'Catalogs', 'Номенклатура', 'Forms', 'ФормаЭлемента', 'Ext', 'Form', 'Module.bsl')), true);
    assert.ok(pkg.manifest.fileHashes['src/Catalogs/Номенклатура/Forms/ФормаЭлемента/Ext/Form/Module.bsl']);

    // Partial apply: verify /DisableStartupMessages, full form bundle in -listFile, and ConfigDumpInfo.xml excluded
    let capturedListFile = '';
    const designerCalls = [];
    const fakeSpawn = (exe, args) => {
      designerCalls.push({ exe, args });
      const listIdx = args.indexOf('-listFile');
      if (listIdx >= 0 && args[listIdx + 1]) {
        capturedListFile = readFileSync(args[listIdx + 1], 'utf8');
      }
      const outIdx = args.indexOf('/Out');
      if (outIdx >= 0 && args[outIdx + 1]) {
        writeFileSync(args[outIdx + 1], 'OK', 'utf8');
      }
      const child = new EventEmitter();
      child.stdout = new PassThrough();
      child.stderr = new PassThrough();
      setImmediate(() => child.emit('close', 0));
      return child;
    };

    const devStand = {
      id: 'dev-1',
      name: 'Dev Stand',
      kind: 'file',
      filePath: join(dir, 'dev-ib'),
      role: 'dev',
      allowAgentPartialLoad: true,
    };
    const applied = await applyPartialChangesToStand({
      repoDir,
      expectedRepoDir: repoDir,
      buildDir: pkg.buildDir,
      manifest: pkg.manifest,
      stand: devStand,
      exePath: '1cv8.exe',
      spawnFn: fakeSpawn,
      lockRoot: join(dir, 'locks'),
    });
    assert.equal(applied.ok, true, applied.error);
    assert.ok(designerCalls.length >= 1);
    assert.ok(designerCalls[0].args.includes('/DisableStartupMessages'));
    assert.match(capturedListFile, /Module\.bsl/);
    assert.match(capturedListFile, /ФормаЭлемента\.xml/);
    assert.doesNotMatch(capturedListFile, /ConfigDumpInfo\.xml/i);

    // ConfigDumpInfo.xml alone -> NOTHING_APPLIED (not treated as metadata load)
    const dumpOnlyApplied = await applyPartialChangesToStand({
      repoDir,
      expectedRepoDir: repoDir,
      buildDir: pkg.buildDir,
      manifest: {
        ...pkg.manifest,
        changedFiles: ['src/ConfigDumpInfo.xml'],
        fileHashes: { 'src/ConfigDumpInfo.xml': pkg.manifest.fileHashes['src/ConfigDumpInfo.xml'] },
      },
      stand: devStand,
      exePath: '1cv8.exe',
      spawnFn: fakeSpawn,
      lockRoot: join(dir, 'locks'),
    });
    assert.equal(dumpOnlyApplied.ok, false);
    assert.equal(dumpOnlyApplied.code, 'NOTHING_APPLIED');

    // 3. expandBindingGroupForms deduplicates Windows backslashes & casing and preserves wsPrefix
    const grp = {
      targetDir: join(repoDir, 'src'),
      files: ['src\\cf\\Catalogs\\Номенклатура\\Forms\\ФормаЭлемента\\Ext\\Form.xml'],
      bindingRelativeFiles: ['Catalogs\\Номенклатура\\Forms\\ФормаЭлемента\\Ext\\Form.xml'],
    };
    const expandedGrp = expandBindingGroupForms(grp);
    assert.equal(expandedGrp.bindingRelativeFiles.length, 3);
    assert.equal(expandedGrp.files.length, 3);
    assert.ok(expandedGrp.files.every((f) => f.replace(/\\/g, '/').startsWith('src/cf/')));
    // No duplicate Ext/Form.xml entry
    const formXmlMatches = expandedGrp.bindingRelativeFiles.filter((f) => /Ext[/\\]Form\.xml$/i.test(f));
    assert.equal(formXmlMatches.length, 1);

    // 4. HTTPS-only resolveAuthEnv in cloneOrSyncGitBuildRepo / pullGitBuildSource
    let authCalledForHttp = false;
    let authCalledForHttps = false;
    await cloneOrSyncGitBuildRepo({
      remoteUrl: 'http://example.invalid/repo.git',
      repoDir: join(dir, 'http-clone'),
      resolveAuthEnv: () => { authCalledForHttp = true; return { GIT_CONFIG_COUNT: '1' }; },
      gitRunner: async () => ({ ok: true, stdout: '', stderr: '' }),
    });
    assert.equal(authCalledForHttp, false);

    await cloneOrSyncGitBuildRepo({
      remoteUrl: 'https://example.invalid/repo.git',
      repoDir: join(dir, 'https-clone'),
      resolveAuthEnv: () => { authCalledForHttps = true; return { GIT_CONFIG_COUNT: '1' }; },
      gitRunner: async () => ({ ok: true, stdout: '', stderr: '' }),
    });
    assert.equal(authCalledForHttps, true);

    let pullAuthCalled = false;
    await pullGitBuildSource({
      repoDir,
      resolveAuthEnv: () => { pullAuthCalled = true; return { GIT_CONFIG_COUNT: '1' }; },
      gitRunner: async (_cwd, args) => {
        if (args[0] === 'remote' && args[1] === 'get-url') return { ok: true, stdout: 'http://insecure.invalid/repo.git\n', stderr: '' };
        if (args[0] === 'rev-parse') return { ok: true, stdout: 'main\n', stderr: '' };
        if (args[0] === 'status') return { ok: true, stdout: '', stderr: '' };
        return { ok: true, stdout: '', stderr: '' };
      },
    });
    assert.equal(pullAuthCalled, false, 'resolveAuthEnv must NOT run for plaintext http:// remote');
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('v0.6.1 infobase-lock: staleIbLockReason, live lockHolder, corrupt .lock grace recovery & stale .recover cleanup', async () => {
  // Unit checks for staleIbLockReason
  assert.equal(staleIbLockReason(null, { fileAgeMs: 1_000 }), '', 'fresh corrupt lock within 5s grace must wait');
  assert.equal(staleIbLockReason(null, { fileAgeMs: 10_000 }), 'unreadable', 'old corrupt lock must recover');
  assert.equal(staleIbLockReason({ pid: 999999 }, { pidAlive: () => false }), 'owner_dead');
  assert.equal(
    staleIbLockReason({ pid: process.pid, ownerToken: 'gone-token' }, { pidAlive: () => true, owners: new Map() }),
    'owner_finished',
  );
  // Same-thread demonstrably active lock must NEVER expire even if clock advances past maxMs;
  // external-PID lock past maxMs DOES expire.
  assert.equal(
    staleIbLockReason({ pid: process.pid, threadId: 0, ownerToken: 'alive', at: '2020-01-01T00:00:00Z', maxMs: 1000 }, {
      now: Date.now(),
      pidAlive: () => true,
      owners: new Map([['alive', {}]]),
      currentThreadId: 0,
    }),
    '',
  );
  assert.equal(
    staleIbLockReason({ pid: process.pid + 99999, ownerToken: 'ext', at: '2020-01-01T00:00:00Z', maxMs: 1000 }, {
      now: Date.now(),
      pidAlive: () => true,
      owners: new Map(),
    }),
    'expired',
  );

  const dir = await mkdtemp(join(tmpdir(), 'open1c-lock-'));
  try {
    const stand = { id: 'dev-lock', kind: 'file', filePath: join(dir, 'ib') };
    let innerLockFile = '';

    // 1. Live lock reports rich lockHolder metadata
    const liveRes = await withInfobaseWriteLock(stand, async () => {
      const blocked = await withInfobaseWriteLock(stand, async () => ({ ok: true }), { lockRoot: dir, op: 'second-op' });
      assert.equal(blocked.ok, false);
      assert.equal(blocked.code, 'IB_WRITE_LOCKED');
      assert.equal(blocked.lockHolder?.op, 'first-op');
      assert.equal(blocked.lockHolder?.pid, process.pid);
      assert.equal(blocked.lockHolder?.sameProcess, true);
      innerLockFile = blocked.lockFile;
      return { ok: true };
    }, { lockRoot: dir, op: 'first-op' });
    assert.equal(liveRes.ok, true);
    assert.ok(innerLockFile);

    // 2. Corrupt/truncated .lock file older than 5s auto-recovers instead of permanent deadlock
    writeFileSync(innerLockFile, '{truncated json', 'utf8');
    const oldTime = new Date(Date.now() - 20_000);
    utimesSync(innerLockFile, oldTime, oldTime);
    // Also plant a stale .recover guard (>60s old) to confirm automatic cleanup
    const recoverFile = `${innerLockFile}.recover`;
    writeFileSync(recoverFile, '999999', 'utf8');
    const ancient = new Date(Date.now() - 120_000);
    utimesSync(recoverFile, ancient, ancient);

    const recovered = await withInfobaseWriteLock(stand, async () => ({ ok: true, recoveredWork: true }), {
      lockRoot: dir,
      op: 'after-corrupt',
    });
    assert.equal(recovered.ok, true);
    assert.equal(recovered.recoveredWork, true);
    assert.equal(existsSync(recoverFile), false);
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('v0.6.1 build-output-check, anti-false-PASS platform-tools, native-job detail & compile_cfe useTempInfobase', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'open1c-buildchk-'));
  try {
    // 1. build-output-check unit checks
    const target = join(dir, 'out.epf');
    assert.equal(snapshotBuildOutput(target), null);
    assert.equal(inspectBuildOutput(target).ok, false);

    writeFileSync(target, Buffer.alloc(0));
    assert.match(inspectBuildOutput(target).error, /пуст/);

    writeFileSync(target, Buffer.from('V1'));
    const snap = snapshotBuildOutput(target);
    assert.equal(inspectBuildOutput(target, snap).ok, false);
    assert.match(inspectBuildOutput(target, snap).error, /не обновлён/);

    writeFileSync(target, Buffer.from('V2-NEW-CONTENT'));
    assert.equal(inspectBuildOutput(target, snap).ok, true);
    assert.match(describeBuildFailure('ibcmd', [{ command: 'config save', exitCode: 1, log: 'bad syntax' }]), /bad syntax/);

    // 2. build1cExternalArtifact rejects exit-0 without written output (no false PASS!)
    const fakeBin = join(dir, 'bin');
    mkdirSync(fakeBin, { recursive: true });
    writeFileSync(join(fakeBin, process.platform === 'win32' ? 'ibcmd.exe' : 'ibcmd'), '');
    const srcXml = join(dir, 'Proc.xml');
    writeFileSync(srcXml, '<MetaDataObject/>');
    const outEpf = join(dir, 'never-created.epf');
    const fakeNoWrite = await build1cExternalArtifact({
      action: 'compile_epf',
      sourcePath: srcXml,
      outputPath: outEpf,
      engine: 'ibcmd',
      platformPath: fakeBin,
      execRunner: async () => ({ stdout: '', stderr: '' }),
    });
    assert.equal(fakeNoWrite.ok, false);
    assert.match(fakeNoWrite.error || '', /не создан|не удалась/i);

    // 3. startNativeDshJob duplicates first line of failure into `detail` (max 300 chars)
    let jobHandle = null;
    startNativeDshJob({
      start(spec) {
        jobHandle = spec.run({ id: 'j2' });
        return 'j2';
      },
    }, {
      kind: 'build',
      label: 'Build',
      work: async () => `Ошибка: ${'X'.repeat(400)}\nsecond line`,
    });
    const outcome = await jobHandle.done;
    assert.equal(outcome.status, 'completed');
    assert.equal(outcome.exitCode, 1);
    assert.equal(outcome.detail.length, 300);
    assert.doesNotMatch(outcome.detail, /\n/);

    // 4. index.js integration: compile_cf + useTempInfobase rejected, compile_cfe + useTempInfobase works & guards EISDIR
    const registeredTools = new Map();
    const fakeCtx = {
      webServer: { register: () => () => {} },
      effect: () => {},
      inject: (deps, fn) => {
        if (deps.includes('tools')) {
          fn({
            tools: {
              register: (spec) => {
                registeredTools.set(spec.name, spec);
                return () => registeredTools.delete(spec.name);
              },
            },
            effect: () => {},
          });
        }
      },
    };
    const extSrc = join(dir, 'MyExt');
    mkdirSync(extSrc, { recursive: true });
    writeFileSync(join(extSrc, 'Configuration.xml'), MINIMAL_EXT_CFG_XML);
    const outCfe = join(dir, 'out', 'Result.cfe');
    let observedTimeout = 0;

    apply(fakeCtx, {
      kitUiStatePath: join(dir, 'ui.json'),
      onecLiteStatePath: join(dir, 'lite.json'),
      standsPath: join(dir, 'stands.json'),
      programRoots: [],
      buildIbcmdExe: 'ibcmd.exe',
      ibcmdRunner: async (_exe, args, opts) => {
        observedTimeout = opts?.timeoutMs || 0;
        if (args[0] === 'config' && args[1] === 'save') {
          writeFileSync(args[args.length - 1], Buffer.from('FAKE-CFE-BYTES'));
        }
        return { ok: true, code: 0, stdout: 'OK', stderr: '' };
      },
    });

    assert.equal(PLUGIN_VERSION, '0.6.1');
    const buildTool = registeredTools.get('onec_build_artifact');
    assert.ok(buildTool);

    // Reject compile_cf + useTempInfobase
    const cfRej = await buildTool.execute({ action: 'compile_cf', useTempInfobase: true });
    assert.equal(cfRej.ok, false);
    assert.match(cfRej.error, /compile_cf/);

    // Reject compile_cfe + useTempInfobase without sourcePath/outputPath
    const cfeMissingArgs = await buildTool.execute({ action: 'compile_cfe', useTempInfobase: true });
    assert.equal(cfeMissingArgs.ok, false);
    assert.match(cfeMissingArgs.error, /sourcePath.*outputPath/);

    // Happy path compile_cfe + useTempInfobase with custom timeoutSec
    const cfeOk = await buildTool.execute({
      action: 'compile_cfe',
      sourcePath: extSrc,
      outputPath: outCfe,
      useTempInfobase: true,
      skipBslCheck: true,
      timeoutSec: 42,
    });
    assert.equal(cfeOk.ok, true, cfeOk.error);
    assert.equal(cfeOk.usedTempInfobase, true);
    assert.equal(cfeOk.extensionName, 'МоеРасширение');
    assert.equal(observedTimeout, 42_000);
    assert.equal(existsSync(outCfe), true);

    // Guarded copyFileSync failure when outputPath is an existing directory
    const existingDir = join(dir, 'as-dir');
    mkdirSync(existingDir, { recursive: true });
    const cfeDirErr = await buildTool.execute({
      action: 'compile_cfe',
      sourcePath: extSrc,
      outputPath: existingDir,
      useTempInfobase: true,
      skipBslCheck: true,
    });
    assert.equal(cfeDirErr.ok, false);
    assert.equal(cfeDirErr.code, 'OUTPUT_WRITE_FAILED');

    // All 13 tools carry explicit boolean readOnlyHint + annotations.readOnlyHint
    assert.equal(registeredTools.size, 13);
    const readOnlyNames = [...registeredTools.values()].filter((t) => t.readOnlyHint === true).map((t) => t.name).sort();
    assert.deepEqual(readOnlyNames, [
      'onec_check_bsl',
      'onec_check_xml_integrity',
      'onec_kit_help',
      'onec_parse_check_log',
      'onec_read_document',
      'onec_source_snapshot',
    ]);
    for (const t of registeredTools.values()) {
      assert.equal(typeof t.readOnlyHint, 'boolean', `${t.name} missing readOnlyHint`);
      assert.equal(t.annotations?.readOnlyHint, t.readOnlyHint, `${t.name} annotations mismatch`);
    }
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('v0.6.1 mcp-secret-redactor: masks all 1C flags, argv, JSON, preserves images & isError fallback', async () => {
  // 1. Text & CLI flag redaction (including backslash unquoted passwords and newline safety)
  const rawCmd = '1cv8.exe DESIGNER /S srv\\db /N Admin /P my\\s3cr3t /UC lock123 /ConfigurationRepositoryP "repo pass" /Out log.txt';
  const cleanCmd = redactOnecSecretsInText(rawCmd);
  assert.doesNotMatch(cleanCmd, /s3cr3t|lock123|repo pass/);
  assert.match(cleanCmd, /\/P \*\*\*/);
  assert.match(cleanCmd, /\/UC \*\*\*/);
  assert.match(cleanCmd, /\/ConfigurationRepositoryP "\*\*\*"/);

  const ibcmdLine = 'ibcmd.exe infobase config import --db-server=srv --db-pwd=DbSecret1 --password "User Secret"';
  const cleanIbcmd = redactOnecSecretsInText(ibcmdLine);
  assert.doesNotMatch(cleanIbcmd, /DbSecret1|User Secret/);
  assert.match(cleanIbcmd, /--db-pwd=\*\*\*/);
  assert.match(cleanIbcmd, /--password "\*\*\*"/);

  const connStr = 'Srvr="s1";Ref="b1";Usr="Admin";Pwd=Top\\Secret;Password="AlsoSecret";';
  const cleanConn = redactOnecSecretsInText(connStr);
  assert.doesNotMatch(cleanConn, /Top\\Secret|AlsoSecret/);
  assert.match(cleanConn, /Pwd=\*\*\*;/);
  assert.match(cleanConn, /Password="\*\*\*";/);

  // Trailing /P at end of line must NOT swallow next line
  const multiline = '1cv8 DESIGNER /F C:\\db /P\nnextline stays intact';
  assert.equal(redactOnecSecretsInText(multiline), multiline);

  // Argv array redaction + JSON string redaction + base64 image preservation
  const argv = ['1cv8.exe', 'DESIGNER', '/P', 'SecretArg', '--db-pwd', 'SqlPass'];
  assert.deepEqual(redactOnecSecrets(argv), ['1cv8.exe', 'DESIGNER', '/P', '***', '--db-pwd', '***']);

  const jsonPayload = JSON.stringify({ cmd: '1cv8 ENTERPRISE /P "JsonPass"' });
  const cleanJson = redactOnecSecretsInText(jsonPayload);
  assert.doesNotMatch(cleanJson, /JsonPass/);

  const imgBlock = { type: 'image', data: 'Pwd=not-a-secret-base64-payload' };
  assert.equal(redactOnecSecrets(imgBlock), imgBlock);

  // Source-code MCP servers skipped; generic MCP servers redacted
  assert.equal(isRedactableMcpTool('mcp__onec_lite__search'), false);
  assert.equal(isRedactableMcpTool('mcp__onec-bsl__check'), false);
  assert.equal(isRedactableMcpTool('mcp__its__search'), false);
  assert.equal(isRedactableMcpTool('mcp__shell__exec'), true);
  assert.equal(isRedactableMcpTool('onec_git_build'), false);

  // isError with empty content & secret in result.error.message preserves redacted feedback
  const errDecision = redactPostDecision(
    { kind: 'accept' },
    { isError: true, content: [], error: { message: '1cv8 DESIGNER /P SuperSecret failed' } },
  );
  assert.equal(errDecision.kind, 'block');
  assert.equal(typeof errDecision.feedback, 'string');
  assert.match(errDecision.feedback, /\/P \*\*\*/);
  assert.doesNotMatch(errDecision.feedback, /SuperSecret/);

  // Middleware wiring via installMcpSecretRedactor
  let registeredHandler = null;
  const fakeCtx = {
    on(event, fn) {
      if (event === 'tools/post-execute') registeredHandler = fn;
      return () => { registeredHandler = null; };
    },
  };
  const logs = [];
  const handle = installMcpSecretRedactor(fakeCtx, { log: (m) => logs.push(m) });
  assert.equal(typeof registeredHandler, 'function');
  const out = await registeredHandler(
    { name: 'mcp__custom__run' },
    { content: [{ type: 'text', text: '1cv8 ENTERPRISE /P Leak123' }] },
    async () => ({ kind: 'accept' }),
  );
  assert.equal(out.kind, 'accept');
  assert.doesNotMatch(out.content[0].text, /Leak123/);
  assert.equal(logs.length, 1);
  handle.dispose();
  assert.equal(registeredHandler, null);
});

test('v0.6.1 session-task-title: prefix replacement, summary enrichment & retry after transient error', async () => {
  assert.deepEqual(
    extractTaskFromToolCall('onec_git_build', { operation: 'prepare_worktree', taskId: 'task-42', taskTitle: 'Fix tax' }, { ok: true }),
    { key: 'TASK-42', summary: 'Fix tax' },
  );
  assert.equal(extractTaskFromToolCall('onec_git_build', { operation: 'status', taskId: 'TASK-42' }, { ok: true }), null);
  assert.equal(extractTaskFromToolCall('onec_git_build', { operation: 'build', taskId: 'TASK-42' }, { ok: false }), null);

  // Prefix replacement & bare KEY enrichment
  assert.equal(buildTaskSessionTitle('TASK-2', 'TASK-1 · Old title', ''), 'TASK-2 · Old title');
  assert.equal(buildTaskSessionTitle('TASK-2', 'TASK-2', 'Added summary'), 'TASK-2 · Added summary');
  assert.equal(buildTaskSessionTitle('TASK-2', 'TASK-2 · Already', 'New'), '');

  // Retries after transient svc.rename failure (doesn't permanently block session!)
  let attempts = 0;
  let currentTitle = 'New chat';
  const titler = createSessionTaskTitler({
    getTitleService: () => ({
      async rename(_session, title) {
        attempts += 1;
        if (attempts === 1) throw new Error('transient network error');
        currentTitle = title;
      },
    }),
    getCurrentTitle: () => currentTitle,
  });

  const exec = { agent: { session: { id: 'sess-1' } } };
  const first = await titler('onec_git_build', { operation: 'prepare_worktree', taskId: 'TASK-7' }, { ok: true }, exec);
  assert.equal(first, null);
  assert.equal(attempts, 1);

  const second = await titler('onec_git_build', { operation: 'build', taskId: 'TASK-7' }, { ok: true }, exec);
  assert.deepEqual(second, { renamed: true, title: 'TASK-7 · New chat' });
  assert.equal(attempts, 2);
});

test('v0.6.1 yaxunit-runner, sandbox-hardening, kit-state atomicWriteJson & developer role rule', async () => {
  // mask1cArgsForLog masks separate, inline, and Pwd= secrets
  const masked = mask1cArgsForLog(['DESIGNER', '/N', 'Admin', '/P', 'Secret1', '/UCcode2', '/Pinline3', 'Pwd=ConnPass;Usr=A']);
  assert.doesNotMatch(masked, /Secret1|code2|inline3|ConnPass/);
  assert.match(masked, /\/P \*\*\*/);
  assert.match(masked, /\/UC\*\*\*/);
  assert.match(masked, /Pwd=\*\*\*/);

  // describe1cStepFailure distinguishes LoadCfg vs UpdateDBCfg
  const loadMsg = describe1cStepFailure({ exitCode: 1, log: 'Ошибка параметров командной строки', args: 'DESIGNER /P ***' }, 'YAXUNIT');
  assert.match(loadMsg, /\/LoadCfg -Extension YAXUNIT/);
  assert.match(loadMsg, /Конфигуратор не принял параметры/);
  const updMsg = describe1cStepFailure({ exitCode: 1, phaseDetail: 'UpdateDBCfg', log: 'Lock conflict' }, 'YAXUNIT');
  assert.match(updMsg, /\/UpdateDBCfg -Extension YAXUNIT/);

  // SQL_PERMISSION_DENIED matches MS SQL login failures
  assert.equal(classify1cOperationError('Login failed for user "sa_dev".').code, 'SQL_PERMISSION_DENIED');
  assert.equal(classify1cOperationError('Ошибка входа пользователя "svc_1c"').code, 'SQL_PERMISSION_DENIED');

  // atomicWriteJson round-trip
  const dir = await mkdtemp(join(tmpdir(), 'open1c-atomic-'));
  try {
    const file = join(dir, 'state.json');
    await atomicWriteJson(file, { ok: true, v: 1 });
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), { ok: true, v: 1 });
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }

  // kit/roles.json developer systemPrompt contains rule #4 against direct 1cv8/ibcmd shell calls
  const roles = JSON.parse(readFileSync(join(process.cwd(), 'kit', 'roles.json'), 'utf8'));
  const devRole = roles.roles?.developer;
  assert.ok(devRole);
  assert.match(devRole.systemPrompt, /1cv8|ibcmd/);
});

test('v0.6.1 Astra review fixes P0-01..P0-05: build output checks, Designer fallback, 35-ref composite type, ls-tree failure & check_config guard', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'open1c-astra-p0-'));
  try {
    // P0-01: buildStubCf & buildExtensionCfe reject 0-byte AND stale unchanged artifacts
    const repo = join(dir, 'repo');
    initTempGitRepo(repo, {
      'src/Configuration.xml': MINIMAL_CFG_XML,
      'src/Languages/Русский.xml': MINIMAL_LANG_XML,
      'src/Enums/Статусы.xml': MINIMAL_ENUM_XML,
      'src/Catalogs/Номенклатура.xml': MINIMAL_CATALOG_XML,
      'extensions/MyExt/Configuration.xml': MINIMAL_EXT_CFG_XML,
    });
    const outZero = join(dir, 'out-zero');
    const stubZero = await buildStubCf({
      srcRoot: join(repo, 'src'),
      targetObjects: ['Catalog.Номенклатура'],
      outDir: outZero,
      taskId: 'T0',
      ibcmdExe: 'ibcmd.exe',
      ibcmdRunner: async (_exe, args) => {
        if (args[0] === 'config' && args[1] === 'save') writeFileSync(args[args.length - 1], Buffer.alloc(0));
        return { ok: true, code: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(stubZero.ok, false);
    assert.equal(stubZero.code, 'IBCMD_SAVE_FAILED');

    const cfeZero = await buildExtensionCfe({
      extRoot: join(repo, 'extensions', 'MyExt'),
      outDir: outZero,
      ibcmdExe: 'ibcmd.exe',
      ibcmdRunner: async (_exe, args) => {
        if (args[0] === 'config' && args[1] === 'save') writeFileSync(args[args.length - 1], Buffer.alloc(0));
        return { ok: true, code: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(cfeZero.ok, false);
    assert.equal(cfeZero.code, 'IBCMD_EXT_SAVE_FAILED');

    // Stale unchanged leftover file rejected by both builders
    const outStale = join(dir, 'out-stale');
    mkdirSync(outStale, { recursive: true });
    writeFileSync(join(outStale, 'T1-delta.cf'), Buffer.from('OLD'));
    writeFileSync(join(outStale, 'МоеРасширение.cfe'), Buffer.from('OLD'));
    const noopRunner = async () => ({ ok: true, code: 0, stdout: '', stderr: '' });
    const stubStale = await buildStubCf({
      srcRoot: join(repo, 'src'),
      targetObjects: ['Catalog.Номенклатура'],
      outDir: outStale,
      taskId: 'T1',
      ibcmdExe: 'ibcmd.exe',
      ibcmdRunner: noopRunner,
    });
    assert.equal(stubStale.ok, false);
    const cfeStale = await buildExtensionCfe({
      extRoot: join(repo, 'extensions', 'MyExt'),
      outDir: outStale,
      ibcmdExe: 'ibcmd.exe',
      ibcmdRunner: noopRunner,
    });
    assert.equal(cfeStale.ok, false);

    // P0-02: Designer fallback rejects partial file left behind by failed ibcmd
    const fakeBin = join(dir, 'bin');
    mkdirSync(fakeBin, { recursive: true });
    writeFileSync(join(fakeBin, process.platform === 'win32' ? 'ibcmd.exe' : 'ibcmd'), '');
    writeFileSync(join(fakeBin, process.platform === 'win32' ? '1cv8.exe' : '1cv8'), '');
    const srcProc = join(dir, 'Proc.xml');
    writeFileSync(srcProc, '<MetaDataObject/>');
    const partialOut = join(dir, 'partial.epf');
    const fbRes = await build1cExternalArtifact({
      action: 'compile_epf',
      sourcePath: srcProc,
      outputPath: partialOut,
      engine: 'auto',
      platformPath: fakeBin,
      stand: { file_path: join(dir, 'ib') },
      execRunner: async (exe) => {
        if (exe.includes('ibcmd')) {
          writeFileSync(partialOut, Buffer.from('PARTIAL'));
          const err = new Error('ibcmd failed after partial write');
          err.code = 1;
          throw err;
        }
        // Designer exits 0 without touching partialOut
        return { stdout: '', stderr: '' };
      },
    });
    assert.equal(fbRes.ok, false);
    assert.equal(existsSync(partialOut), false, 'failed ibcmd partial output must be cleaned up');

    // P0-03: Composite DefinedType with 35 CatalogRef dependencies in sparse worktree preserves ALL 35 refs (no xs:string downgrade)
    const manyFiles = {
      'src/Languages/Русский.xml': MINIMAL_LANG_XML,
    };
    const catChildEntries = [];
    const compositeTypes = [];
    for (let i = 1; i <= 35; i += 1) {
      const cname = `Спр${String(i).padStart(2, '0')}`;
      catChildEntries.push(`<Catalog>${cname}</Catalog>`);
      compositeTypes.push(`<v8:Type xmlns:v8="http://v8.1c.ru/8.1/data/core">cfg:CatalogRef.${cname}</v8:Type>`);
      manyFiles[`src/Catalogs/${cname}.xml`] = `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.18">
  <Catalog uuid="44444444-4444-4444-4444-${String(i).padStart(12, '0')}"><Properties><Name>${cname}</Name></Properties><ChildObjects/></Catalog>
</MetaDataObject>`;
    }
    manyFiles['src/DefinedTypes/СоставнойТип.xml'] = `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.18">
  <DefinedType uuid="66666666-6666-6666-6666-666666666666">
    <Properties><Name>СоставнойТип</Name><Type>${compositeTypes.join('')}</Type></Properties>
  </DefinedType>
</MetaDataObject>`;
    manyFiles['src/Catalogs/Целевой.xml'] = `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.18">
  <Catalog uuid="77777777-7777-7777-7777-777777777777">
    <Properties><Name>Целевой</Name></Properties>
    <ChildObjects>
      <Attribute uuid="77777777-7777-7777-7777-777777777778">
        <Properties><Name>Контрагент</Name><Type><v8:TypeSet xmlns:v8="http://v8.1c.ru/8.1/data/core">cfg:DefinedType.СоставнойТип</v8:TypeSet></Type></Properties>
      </Attribute>
      <Form>ФормаЭлемента</Form>
    </ChildObjects>
  </Catalog>
</MetaDataObject>`;
    manyFiles['src/Catalogs/Целевой/Forms/ФормаЭлемента.xml'] = '<MetaDataObject><Form><Properties><Name>ФормаЭлемента</Name></Properties></Form></MetaDataObject>';
    manyFiles['src/Catalogs/Целевой/Forms/ФормаЭлемента/Ext/Form.xml'] = '<Form><Attributes><Attribute name="Объект"><Type><v8:Type>cfg:CatalogObject.Целевой</v8:Type></Type><MainAttribute>true</MainAttribute></Attribute></Attributes><ChildItems><InputField name="Поле"><DataPath>Объект.Контрагент.Наименование</DataPath></InputField></ChildItems></Form>';
    manyFiles['src/Configuration.xml'] = `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.18">
  <Configuration uuid="11111111-1111-1111-1111-111111111111">
    <InternalInfo/>
    <Properties><Name>BigConf</Name><DefaultLanguage>Language.Русский</DefaultLanguage></Properties>
    <ChildObjects><Language>Русский</Language><DefinedType>СоставнойТип</DefinedType><Catalog>Целевой</Catalog>${catChildEntries.join('')}</ChildObjects>
  </Configuration>
</MetaDataObject>`;

    const bigRepo = join(dir, 'big-repo');
    initTempGitRepo(bigRepo, manyFiles);
    const bigWt = join(dir, 'big-wt');
    git(bigRepo, ['worktree', 'add', '--no-checkout', '-b', 'big-task', bigWt, 'HEAD']);
    git(bigWt, ['sparse-checkout', 'set', '--no-cone', 'src/Catalogs/Целевой/Forms/ФормаЭлемента/Ext/Form.xml']);
    git(bigWt, ['checkout']);
    // Dirty bigRepo so fallbackRepoDir is skipped, forcing lazy HEAD backfill via withHeadObjects
    writeFileSync(join(bigRepo, 'src', 'Configuration.xml'), `${manyFiles['src/Configuration.xml']}\n<!-- dirty -->`);

    let capturedDefinedTypeXml = '';
    const bigRes = await buildStubCf({
      srcRoot: join(bigWt, 'src'),
      gitRepoDir: bigWt,
      gitSrcPrefix: 'src',
      targetObjects: ['Catalog.Целевой'],
      outDir: join(dir, 'big-out'),
      taskId: 'BIG35',
      ibcmdExe: 'ibcmd.exe',
      ibcmdRunner: async (_exe, args) => {
        if (args[0] === 'config' && args[1] === 'import') {
          const dtFile = join(args[args.length - 1], 'DefinedTypes', 'СоставнойТип.xml');
          if (existsSync(dtFile)) capturedDefinedTypeXml = readFileSync(dtFile, 'utf8');
        }
        if (args[0] === 'config' && args[1] === 'save') writeFileSync(args[args.length - 1], Buffer.from('BIG-CF'));
        return { ok: true, code: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(bigRes.ok, true, bigRes.error);
    assert.match(capturedDefinedTypeXml, /CatalogRef\.Спр35/);
    assert.doesNotMatch(capturedDefinedTypeXml, /xs:string/);

    // P0-04: materializeGitPrefixToDir throws on git enumeration failure (non-git dir)
    const nonGitDir = join(dir, 'not-a-git-repo');
    mkdirSync(nonGitDir, { recursive: true });
    await assert.rejects(() => materializeGitPrefixToDir(nonGitDir, 'extensions/MyExt', join(dir, 'dst')), /Не удалось перечислить/);

    // P0-05: check_config rejects useTempInfobase in both index.js and platform-tools.js
    await assert.rejects(
      () => build1cExternalArtifact({ action: 'check_config', stand: null, platformPath: fakeBin }),
      /requires a configured target infobase/i,
    );
    const tools = new Map();
    apply({
      webServer: { register: () => () => {} },
      effect: () => {},
      inject: (deps, fn) => {
        if (deps.includes('tools')) {
          fn({ tools: { register: (spec) => { tools.set(spec.name, spec); return () => {}; } }, effect: () => {} });
        }
      },
    }, { kitUiStatePath: join(dir, 'ui.json'), onecLiteStatePath: join(dir, 'lite.json'), standsPath: join(dir, 'stands.json'), programRoots: [] });
    const chkRej = await tools.get('onec_build_artifact').execute({ action: 'check_config', useTempInfobase: true });
    assert.equal(chkRej.ok, false);
    assert.match(chkRej.error, /useTempInfobase/);
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('v0.6.1 Astra review fixes P1-01..P1-08 & P2-01..P2-03', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'open1c-astra-p1-'));
  try {
    // P1-01: CRLF body delimiter split across 1-byte chunks returns ["", "B", "C"] cleanly
    const crlfSpawn = () => {
      const child = new EventEmitter();
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      child.stderr = new PassThrough();
      child.kill = () => { setImmediate(() => child.emit('close', 0)); };
      const payload = Buffer.from(
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa blob 0\r\n\r\n'
        + 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb blob 1\r\nB\r\n'
        + 'cccccccccccccccccccccccccccccccccccccccc blob 1\r\nC\r\n',
      );
      let reqCount = 0;
      child.stdin.on('data', (d) => {
        reqCount += String(d).split('\n').filter(Boolean).length;
        if (reqCount === 3) {
          for (let i = 0; i < payload.length; i += 1) {
            child.stdout.write(payload.subarray(i, i + 1));
          }
        }
      });
      return child;
    };
    const crlfReader = openGitHeadReader(dir, { spawnFn: crlfSpawn });
    const [b1, b2, b3] = await Promise.all([crlfReader.read('a'), crlfReader.read('b'), crlfReader.read('c')]);
    assert.deepEqual([b1?.toString(), b2?.toString(), b3?.toString()], ['', 'B', 'C']);
    await crlfReader.close();

    // P1-02: close() waits for actual exit and rejects explicitly on closeTimeoutMs expiry
    let childClosedAt = 0;
    const slowCloseSpawn = () => {
      const child = new EventEmitter();
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      child.stderr = new PassThrough();
      child.kill = () => {
        setTimeout(() => { childClosedAt = Date.now(); child.emit('close', 0); }, 80);
      };
      child.stdin.on('data', () => {
        child.stdout.write('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa blob 1\nX\n');
      });
      return child;
    };
    const slowReader = openGitHeadReader(dir, { spawnFn: slowCloseSpawn });
    assert.equal((await slowReader.read('x')).toString(), 'X');
    const slowCloseRes = await slowReader.close();
    assert.deepEqual(slowCloseRes, { closed: true, timedOut: false });
    assert.ok(childClosedAt > 0, 'close() must wait for actual child close event');

    const hungSpawn = () => {
      const child = new EventEmitter();
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      child.stderr = new PassThrough();
      child.kill = () => {};
      child.stdin.on('data', () => {
        child.stdout.write('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa blob 1\nY\n');
      });
      return child;
    };
    const hungReader = openGitHeadReader(dir, { spawnFn: hungSpawn });
    assert.equal((await hungReader.read('y')).toString(), 'Y');
    assert.deepEqual(await hungReader.close({ closeTimeoutMs: 40 }), { closed: false, timedOut: true });

    // P1-03: extractGitHeadFiles settles all workers before rejecting (no writes after rejection)
    const failOnSecondSpawn = () => {
      const child = new EventEmitter();
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      child.stderr = new PassThrough();
      child.kill = () => { setImmediate(() => child.emit('close', 1)); };
      let seen = 0;
      child.stdin.on('data', (d) => {
        const lines = String(d).split('\n').filter(Boolean);
        for (const _l of lines) {
          seen += 1;
          if (seen === 1) {
            child.stdout.write('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa blob 3\nONE\n');
          } else if (seen === 2) {
            setTimeout(() => child.emit('close', 128), 25);
          }
        }
      });
      return child;
    };
    const outSettled = join(dir, 'settled');
    await assert.rejects(() => extractGitHeadFiles(dir, [
      { gitPath: 'a.txt', dst: join(outSettled, 'a.txt') },
      { gitPath: 'b.txt', dst: join(outSettled, 'b.txt') },
      { gitPath: 'c.txt', dst: join(outSettled, 'c.txt') },
    ], { windowSize: 2, spawnFn: failOnSecondSpawn }));
    const existsImmediately = existsSync(join(outSettled, 'b.txt'));
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(existsSync(join(outSettled, 'b.txt')), existsImmediately);

    // P1-04: sparse compile_cfe succeeds even when extensions/MyExt dir is absent on disk AND when Configuration.xml exists locally while modules are sparse
    const extRepo = join(dir, 'ext-repo');
    initTempGitRepo(extRepo, {
      'src/Configuration.xml': MINIMAL_CFG_XML,
      'extensions/MyExt/Configuration.xml': MINIMAL_EXT_CFG_XML,
      'extensions/MyExt/CommonModules/Модуль/Ext/Module.bsl': '// sparse module in HEAD\r\n',
    });
    const sparseWt = join(dir, 'ext-sparse-wt');
    git(extRepo, ['worktree', 'add', '--no-checkout', '-b', 'ext-sparse', sparseWt, 'HEAD']);
    git(sparseWt, ['sparse-checkout', 'set', '--no-cone', 'src/Configuration.xml']);
    git(sparseWt, ['checkout']);
    assert.equal(existsSync(join(sparseWt, 'extensions', 'MyExt')), false);

    const regTools = new Map();
    let importedHadHeadModule = false;
    apply({
      webServer: { register: () => () => {} },
      effect: () => {},
      inject: (deps, fn) => {
        if (deps.includes('tools')) {
          fn({ tools: { register: (spec) => { regTools.set(spec.name, spec); return () => {}; } }, effect: () => {} });
        }
      },
    }, {
      kitUiStatePath: join(dir, 'ui2.json'),
      onecLiteStatePath: join(dir, 'lite2.json'),
      standsPath: join(dir, 'stands2.json'),
      programRoots: [],
      buildIbcmdExe: 'ibcmd.exe',
      ibcmdRunner: async (_exe, args) => {
        if (args[0] === 'config' && args[1] === 'import') {
          importedHadHeadModule = existsSync(join(args[args.length - 1], 'CommonModules', 'Модуль', 'Ext', 'Module.bsl'));
        }
        if (args[0] === 'config' && args[1] === 'save') writeFileSync(args[args.length - 1], Buffer.from('SPARSE-CFE'));
        return { ok: true, code: 0, stdout: '', stderr: '' };
      },
    });
    const cfeAbsentDirRes = await regTools.get('onec_build_artifact').execute({
      action: 'compile_cfe',
      sourcePath: join(sparseWt, 'extensions', 'MyExt'),
      outputPath: join(dir, 'sparse-absent.cfe'),
      useTempInfobase: true,
      skipBslCheck: true,
    });
    assert.equal(cfeAbsentDirRes.ok, true, cfeAbsentDirRes.error);
    assert.equal(importedHadHeadModule, true);

    // Also when Configuration.xml exists locally in sparse worktree while CommonModules/Модуль is sparse
    mkdirSync(join(sparseWt, 'extensions', 'MyExt'), { recursive: true });
    writeFileSync(join(sparseWt, 'extensions', 'MyExt', 'Configuration.xml'), MINIMAL_EXT_CFG_XML);
    importedHadHeadModule = false;
    const cfePartialDirRes = await regTools.get('onec_build_artifact').execute({
      action: 'compile_cfe',
      sourcePath: join(sparseWt, 'extensions', 'MyExt'),
      outputPath: join(dir, 'sparse-partial.cfe'),
      useTempInfobase: true,
      skipBslCheck: true,
    });
    assert.equal(cfePartialDirRes.ok, true, cfePartialDirRes.error);
    assert.equal(importedHadHeadModule, true);

    // P1-05: extension-only deletion creates fullExtensionSnapshots + manifest.deletedFiles and passes applyPartialChangesToStand
    const delRepo = join(dir, 'del-repo');
    initTempGitRepo(delRepo, {
      'extensions/MyExt/Configuration.xml': MINIMAL_EXT_CFG_XML,
      'extensions/MyExt/CommonModules/ToDelete/Ext/Module.bsl': '// delete me\r\n',
      'extensions/MyExt/CommonModules/KeepMe/Ext/Module.bsl': '// keep me\r\n',
    });
    await rm(join(delRepo, 'extensions', 'MyExt', 'CommonModules', 'ToDelete', 'Ext', 'Module.bsl'));
    const delPkg = await packageGitBuildArtifact({
      taskId: 'DEL-1',
      repoDir: delRepo,
      buildRoot: join(dir, 'del-builds'),
      skipAutoChecks: true,
      buildStubCf: false,
    });
    assert.equal(delPkg.ok, true, delPkg.error);
    assert.ok(delPkg.manifest.fullExtensionSnapshots.includes('MyExt'));
    assert.ok(delPkg.manifest.deletedFiles.includes('extensions/MyExt/CommonModules/ToDelete/Ext/Module.bsl'));

    const fakeDesignerSpawn = (_exe, args) => {
      const outIdx = args.indexOf('/Out');
      if (outIdx >= 0 && args[outIdx + 1]) writeFileSync(args[outIdx + 1], 'OK', 'utf8');
      const child = new EventEmitter();
      child.stdout = new PassThrough();
      child.stderr = new PassThrough();
      setImmediate(() => child.emit('close', 0));
      return child;
    };
    const delApplied = await applyPartialChangesToStand({
      repoDir: delRepo,
      expectedRepoDir: delRepo,
      buildDir: delPkg.buildDir,
      manifest: delPkg.manifest,
      stand: { id: 'dev-del', name: 'Dev', kind: 'file', filePath: join(dir, 'del-ib'), role: 'dev', allowAgentPartialLoad: true },
      exePath: '1cv8.exe',
      spawnFn: fakeDesignerSpawn,
      lockRoot: join(dir, 'del-locks'),
    });
    assert.equal(delApplied.ok, true, delApplied.error);

    // P1-06: worker thread sharing PID with main thread must NOT falsely reclaim active main-thread lock
    assert.equal(
      staleIbLockReason(
        { pid: process.pid, threadId: 0, ownerToken: 'main-active', at: new Date().toISOString() },
        { pidAlive: () => true, owners: new Map(), currentThreadId: 1 },
      ),
      '',
    );
    assert.equal(
      staleIbLockReason(
        { pid: process.pid, threadId: 1, ownerToken: 'worker-gone', at: new Date().toISOString() },
        { pidAlive: () => true, owners: new Map(), currentThreadId: 1 },
      ),
      'owner_finished',
    );

    // P1-07: multi-root src/cf/ConfigDumpInfo.xml is filtered out and empty groups are omitted
    const routedDumpOnly = routeWorkspaceFilesByBinding(
      ['src/cf/ConfigDumpInfo.xml'],
      { workspaceLayout: 'multi_root', bindings: [{ id: 'cf', kind: 'cf', subdir: 'src/cf', enabled: true }] },
      dir,
    );
    assert.equal(routedDumpOnly.groups.length, 0);
    const strippedGrp = expandBindingGroupForms({
      targetDir: dir,
      files: ['src/cf/ConfigDumpInfo.xml', 'src/cf/CommonModules/A/Ext/Module.bsl'],
      bindingRelativeFiles: ['ConfigDumpInfo.xml', 'CommonModules/A/Ext/Module.bsl'],
    });
    assert.deepEqual(strippedGrp.bindingRelativeFiles, ['CommonModules/A/Ext/Module.bsl']);

    // P1-08: ordinary Unix paths are never altered by mcp-secret-redactor, while real 1C secrets ARE masked
    const prose = 'Read /src/Orders/Forms/Picker and /projects/release/build.cf';
    assert.equal(redactOnecSecretsInText(prose), prose);
    const posix1c = '1cv8 DESIGNER /F /projects/ib /P TopSecret99';
    const cleanedPosix1c = redactOnecSecretsInText(posix1c);
    assert.match(cleanedPosix1c, /\/F \/projects\/ib/);
    assert.match(cleanedPosix1c, /\/P \*\*\*/);
    assert.doesNotMatch(cleanedPosix1c, /TopSecret99/);

    // P2-01: switching from bare TASK-1 to TASK-2 does not stack keys
    assert.equal(buildTaskSessionTitle('TASK-2', 'TASK-1', 'Second task'), 'TASK-2 · Second task');
    assert.equal(buildTaskSessionTitle('TASK-2', 'TASK-1', ''), 'TASK-2');

    // P2-02: describe1cStepFailure reports actual /LoadConfigFromFiles command
    const xmlLoadMsg = describe1cStepFailure(
      { exitCode: 1, phaseDetail: 'UpdateDBCfg', loadCommand: '/LoadConfigFromFiles', log: 'err' },
      'tests',
    );
    assert.match(xmlLoadMsg, /\/LoadConfigFromFiles/);
    assert.doesNotMatch(xmlLoadMsg, /\/LoadCfg\b/);

    // Round 2 P1-02: child 'error' on failed kill() must NOT falsely mark process as closed
    const failedKillSpawn = () => {
      const child = new EventEmitter();
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      child.stderr = new PassThrough();
      child.kill = () => {
        setImmediate(() => child.emit('error', Object.assign(new Error('EPERM'), { code: 'EPERM', syscall: 'kill' })));
      };
      child.stdin.on('data', () => {
        child.stdout.write('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa blob 1\nZ\n');
      });
      return child;
    };
    const fkReader = openGitHeadReader(dir, { spawnFn: failedKillSpawn });
    assert.equal((await fkReader.read('z')).toString(), 'Z');
    assert.deepEqual(await fkReader.close({ closeTimeoutMs: 50 }), { closed: false, timedOut: true });

    // Round 2/3 P1-08: buildConnectionArgs() arrays & slash-prefixed credentials ARE redacted while POSIX paths stay intact
    const connArgv = buildConnectionArgs(
      { kind: 'server', server: 'srv1', ref: 'dev_db', user: 'Admin', unlockCode: '/UC99' },
      { password: '/ConnSecret42' },
    );
    const cleanConnArgv = redactOnecSecrets(connArgv);
    assert.ok(!cleanConnArgv.includes('/ConnSecret42'));
    assert.ok(!cleanConnArgv.includes('/UC99'));
    assert.doesNotMatch(redactOnecSecretsInText(connArgv.join(' ')), /ConnSecret42|UC99/);
    assert.doesNotMatch(redactOnecSecretsInText(JSON.stringify({ argv: connArgv, cmd: connArgv.join(' ') })), /ConnSecret42|UC99/);
    assert.equal(redactOnecSecretsInText('/S srv1\\db /N Admin /P /UC /Unlock99'), '/S srv1\\db /N Admin /P /UC ***');
    assert.equal(redactOnecSecretsInText('1cv8 DESIGNER /p/SlashPwd'), '1cv8 DESIGNER /p***');
    assert.equal(redactOnecSecretsInText('1cv8 DESIGNER /F /p/ib /P /LoadTest123 /UC /DumpCode99'), '1cv8 DESIGNER /F /p/ib /P *** /UC ***');
    const wildcardPwdArgv = buildConnectionArgs(
      { kind: 'server', server: 'srv1', ref: 'dev_db', user: 'Admin', unlockCode: '/DumpCode99' },
      { password: '/LoadTest123' },
    );
    assert.ok(!redactOnecSecrets(wildcardPwdArgv).includes('/LoadTest123'));
    assert.ok(!redactOnecSecrets(wildcardPwdArgv).includes('/DumpCode99'));
    assert.deepEqual(
      redactOnecSecrets(['/F', '/Projects/MyIb', '/P', '/Secret55']),
      ['/F', '/Projects/MyIb', '/P', '***'],
    );
    assert.deepEqual(
      redactOnecSecrets(['Read', '/src/Orders/Forms/Picker', 'and', '/projects/release/build.cf']),
      ['Read', '/src/Orders/Forms/Picker', 'and', '/projects/release/build.cf'],
    );

    // Round 2 NEW-01: sparse fallback repo is rejected by resolveFallbackRepoDir AND backfilled from HEAD in buildExtensionCfe
    const sparseBase = join(dir, 'sparse-base');
    initTempGitRepo(sparseBase, {
      'src/Configuration.xml': MINIMAL_CFG_XML,
      'extensions/MyExt/Configuration.xml': MINIMAL_EXT_CFG_XML,
      'extensions/MyExt/CommonModules/HeadOnly/Ext/Module.bsl': '// from HEAD\r\n',
    });
    git(sparseBase, ['sparse-checkout', 'set', '--no-cone', 'extensions/MyExt/Configuration.xml']);
    const linkedWt = join(dir, 'linked-wt');
    git(sparseBase, ['worktree', 'add', '--no-checkout', '-b', 'wt-sparse-fb', linkedWt, 'HEAD']);
    git(linkedWt, ['sparse-checkout', 'set', '--no-cone', 'extensions/MyExt/Configuration.xml']);
    git(linkedWt, ['checkout']);
    assert.equal(resolveFallbackRepoDir(linkedWt, sparseBase), '', 'sparse fallback repo must be rejected');

    let cfeImportHadHeadOnly = false;
    const cfeWithSparseFb = await buildExtensionCfe({
      extRoot: join(linkedWt, 'extensions', 'MyExt'),
      fallbackExtRoot: join(sparseBase, 'extensions', 'MyExt'),
      gitRepoDir: linkedWt,
      gitExtPrefix: 'extensions/MyExt',
      outDir: join(dir, 'sparse-fb-out'),
      ibcmdExe: 'ibcmd.exe',
      ibcmdRunner: async (_exe, args) => {
        if (args[0] === 'config' && args[1] === 'import') {
          cfeImportHadHeadOnly = existsSync(join(args[args.length - 1], 'CommonModules', 'HeadOnly', 'Ext', 'Module.bsl'));
        }
        if (args[0] === 'config' && args[1] === 'save') writeFileSync(args[args.length - 1], Buffer.from('COMPLETE-CFE'));
        return { ok: true, code: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(cfeWithSparseFb.ok, true, cfeWithSparseFb.error);
    assert.equal(cfeImportHadHeadOnly, true, 'missing HEAD module must be backfilled even if fallbackExtRoot is sparse');

    // Round 2 NEW-02: expandFormBundleRelPaths throws when git HEAD enumeration fails instead of silently dropping companions
    const nonGitFormDir = join(dir, 'non-git-form');
    mkdirSync(nonGitFormDir, { recursive: true });
    assert.throws(
      () => expandFormBundleRelPaths(['src/Catalogs/A/Forms/F1/Ext/Form.xml'], [], { gitRepoDir: nonGitFormDir }),
      /Не удалось получить состав формы/,
    );
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});
