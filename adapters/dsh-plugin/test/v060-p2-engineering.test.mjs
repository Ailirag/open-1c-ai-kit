import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateRawSync } from 'node:zlib';

import {
  CODE_LINKS_PROMPT,
  CODE_LINKS_SECTION_NAME,
  CODE_LINKS_SECTION_ORDER,
  cleanupSnapshotCache,
  localCopyRelPath,
  normalizeRelPath,
  snapshotOnecSource,
  toFsSegment,
} from '../onec-source-cache.js';
import {
  buildBinaryArtifactsForGitBuild,
  buildExtensionCfe,
  buildMergeSettingsXml,
  buildStubCf,
  detectChangedScopes,
  extractRefsFromXml,
  resolveFormDataPaths,
} from '../stub-cf-builder.js';
import {
  checkGitBuildCrGuard,
  detectIncompleteClone,
  getGitBuildStatus,
  isGitWorktreeOfRepo,
  listGitBuilds,
  packageGitBuildArtifact,
  prepareGitBuildWorktree,
  pruneOldGitBuilds,
  scanLocalGitRepos,
} from '../git-build-manager.js';
import { applyPartialChangesToStand, inspectPartialApplySafety } from '../partial-apply-manager.js';
import {
  buildYaxunitConfig,
  canAgentInstallYaxunit,
  isProdTestTarget,
  parseExtensionFlags,
  parseJUnitReport,
  resolveYaxunitCfe,
  runYaxunitTests,
} from '../yaxunit-runner.js';
import * as vanessaRunner from '../vanessa-runner.js';
import { VANESSA_DEFAULTS, normalizeVanessaConfig } from '../vanessa-defaults.js';
import { EvidenceLedger, evaluateToolEvidence } from '../evidence-receipt.js';
import { ENGINEERING_CYCLE_POLICY, PLUGIN_VERSION, apply } from '../index.js';

function makeTmpDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function createFakeSpawn(handler) {
  return (cmd, args = [], opts = {}) => {
    const child = new EventEmitter();
    child.pid = 42424;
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

/** Build a minimal valid single-file ZIP buffer in memory (method 8 deflate or 0 store). */
function makeSingleFileZip(fileName, contentBuf, deflate = true) {
  const nameBuf = Buffer.from(fileName, 'utf8');
  const dataBuf = deflate ? deflateRawSync(contentBuf) : Buffer.from(contentBuf);
  const method = deflate ? 8 : 0;

  const localHeader = Buffer.alloc(30);
  localHeader.writeUInt32LE(0x04034b50, 0);
  localHeader.writeUInt16LE(20, 4);
  localHeader.writeUInt16LE(method, 8);
  localHeader.writeUInt32LE(dataBuf.length, 18);
  localHeader.writeUInt32LE(contentBuf.length, 22);
  localHeader.writeUInt16LE(nameBuf.length, 26);

  const cdOffset = localHeader.length + nameBuf.length + dataBuf.length;
  const cdHeader = Buffer.alloc(46);
  cdHeader.writeUInt32LE(0x02014b50, 0);
  cdHeader.writeUInt16LE(20, 4);
  cdHeader.writeUInt16LE(20, 6);
  cdHeader.writeUInt16LE(method, 10);
  cdHeader.writeUInt32LE(dataBuf.length, 20);
  cdHeader.writeUInt32LE(contentBuf.length, 24);
  cdHeader.writeUInt16LE(nameBuf.length, 28);
  cdHeader.writeUInt32LE(0, 42);

  const cdSize = cdHeader.length + nameBuf.length;
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(cdOffset, 16);

  return Buffer.concat([localHeader, nameBuf, dataBuf, cdHeader, nameBuf, eocd]);
}

// ============================================================================
// 1. onec-source-cache.js + 1C code links
// ============================================================================
test('v0.6.0 onec-source-cache: path validation, NTFS escaping, localRoot, paginated remote cache & cleanup', async () => {
  const dir = makeTmpDir('open1c-cache-');
  try {
    assert.equal(CODE_LINKS_SECTION_NAME, 'open-1c:1c-code-links');
    assert.equal(CODE_LINKS_SECTION_ORDER, 9050);
    assert.match(CODE_LINKS_PROMPT, /onec_source_snapshot/);
    assert.match(CODE_LINKS_PROMPT, /#L24-L30/);

    assert.equal(normalizeRelPath('../secret.bsl').ok, false);
    assert.equal(normalizeRelPath('C:\\evil\\a.bsl').ok, false);
    assert.equal(normalizeRelPath('bin/tool.exe').ok, false);
    assert.deepEqual(normalizeRelPath('src\\CommonModules\\ОбменДанными\\Ext\\Module.bsl'), {
      ok: true,
      relPath: 'src/CommonModules/ОбменДанными/Ext/Module.bsl',
    });

    assert.equal(toFsSegment('CON'), 'CON_');
    assert.equal(toFsSegment('aux.bsl'), 'aux_.bsl');
    assert.equal(toFsSegment('trail.'), 'trail._');

    // localRoot mode resolves locally without calling remote callTool
    const localRoot = join(dir, 'local-export');
    const localFile = join(localRoot, 'src', 'CommonModules', 'Тест', 'Ext', 'Module.bsl');
    mkdirSync(join(localRoot, 'src', 'CommonModules', 'Тест', 'Ext'), { recursive: true });
    writeFileSync(localFile, 'Процедура Тест() КонецПроцедуры\n', 'utf8');
    let remoteCalls = 0;
    const localRes = await snapshotOnecSource(
      { workspace: 'main', path: 'src/CommonModules/Тест/Ext/Module.bsl' },
      { cacheDir: join(dir, 'cache'), localRoot, callTool: async () => { remoteCalls += 1; } },
    );
    assert.equal(localRes.ok, true);
    assert.equal(localRes.local, true);
    assert.equal(remoteCalls, 0);

    // Remote paginated download + cache hit + refresh
    const cacheDir = join(dir, 'cache');
    const callTool = async (_toolName, args) => {
      remoteCalls += 1;
      if (args.start_line === 1) {
        return { structuredContent: { text: 'Строка1\nСтрока2', end_line: 2, total_lines: 4, path: 'src/CommonModules/Модуль/Ext/Module.bsl', source: 'main' } };
      }
      return { structuredContent: { text: 'Строка3\nСтрока4', end_line: 4, total_lines: 4, path: 'src/CommonModules/Модуль/Ext/Module.bsl', source: 'main' } };
    };
    const r1 = await snapshotOnecSource(
      { workspace: 'proj', path: 'src/CommonModules/Модуль/Ext/Module.bsl' },
      { cacheDir, callTool, options: { pageLines: 2 } },
    );
    assert.equal(r1.ok, true);
    assert.equal(r1.fromCache, false);
    assert.equal(r1.totalLines, 4);
    assert.equal(remoteCalls, 2);
    assert.ok(readFileSync(r1.path, 'utf8').startsWith('\uFEFFСтрока1\nСтрока2\nСтрока3\nСтрока4'));

    const r2 = await snapshotOnecSource(
      { workspace: 'proj', path: 'src/CommonModules/Модуль/Ext/Module.bsl' },
      { cacheDir, callTool, options: { pageLines: 2 } },
    );
    assert.equal(r2.ok, true);
    assert.equal(r2.fromCache, true);
    assert.equal(remoteCalls, 2);

    // Cleanup evicts expired entries
    const idx = JSON.parse(readFileSync(join(cacheDir, 'index.json'), 'utf8'));
    const removed = await cleanupSnapshotCache(cacheDir, idx, { maxAgeMs: 10 }, Date.now() + 1000);
    assert.equal(removed, 1);
    assert.equal(existsSync(r1.path), false);
    assert.ok(localCopyRelPath(cacheDir, 'v', 'a/b/c.bsl', 240));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 2. stub-cf-builder.js
// ============================================================================
test('v0.6.0 stub-cf-builder: scopes, Form DataPaths, merge-settings, Stub-CF & CFE ibcmd args', async () => {
  const dir = makeTmpDir('open1c-stub-');
  try {
    const srcRoot = join(dir, 'src');
    mkdirSync(join(srcRoot, 'Languages'), { recursive: true });
    mkdirSync(join(srcRoot, 'Catalogs', 'Контрагенты'), { recursive: true });
    mkdirSync(join(srcRoot, 'Documents', 'Заказ', 'Forms', 'ФормаДокумента', 'Ext'), { recursive: true });
    mkdirSync(join(dir, 'extensions', 'MyExt', 'CommonModules', 'МояЛогика', 'Ext'), { recursive: true });

    writeFileSync(join(srcRoot, 'Configuration.xml'), `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:v8="http://v8.1c.ru/8.1/data/core" xmlns:app="http://v8.1c.ru/8.2/managed-application/core" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" version="2.18">
  <Configuration uuid="11111111-1111-1111-1111-111111111111">
    <InternalInfo/>
    <Properties><Name>ТестКонф</Name><CompatibilityMode>Version8_3_27</CompatibilityMode></Properties>
    <ChildObjects/>
  </Configuration>
</MetaDataObject>`, 'utf8');
    writeFileSync(join(srcRoot, 'Languages', 'Русский.xml'), '<MetaDataObject><Language uuid="22222222-2222-2222-2222-222222222222"><Properties><Name>Русский</Name></Properties></Language></MetaDataObject>', 'utf8');
    writeFileSync(join(srcRoot, 'Catalogs', 'Контрагенты.xml'), `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:v8="http://v8.1c.ru/8.1/data/core" version="2.18">
  <Catalog uuid="33333333-3333-3333-3333-333333333333">
    <InternalInfo/>
    <Properties><Name>Контрагенты</Name></Properties>
    <ChildObjects>
      <Attribute uuid="33333333-3333-3333-3333-333333333334">
        <Properties><Name>ИНН</Name><Type><v8:Type>xs:string</v8:Type></Type></Properties>
      </Attribute>
    </ChildObjects>
  </Catalog>
</MetaDataObject>`, 'utf8');
    writeFileSync(join(srcRoot, 'Documents', 'Заказ.xml'), `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:v8="http://v8.1c.ru/8.1/data/core" xmlns:cfg="http://v8.1c.ru/8.1/data/enterprise/current-config" version="2.18">
  <Document uuid="44444444-4444-4444-4444-444444444444">
    <InternalInfo/>
    <Properties><Name>Заказ</Name></Properties>
    <ChildObjects>
      <Attribute uuid="44444444-4444-4444-4444-444444444445">
        <Properties><Name>Контрагент</Name><Type><v8:Type>cfg:CatalogRef.Контрагенты</v8:Type></Type></Properties>
      </Attribute>
    </ChildObjects>
  </Document>
</MetaDataObject>`, 'utf8');
    const formXml = `<Form>
      <Attributes>
        <Attribute name="Объект" id="1">
          <Type><v8:Type>cfg:DocumentObject.Заказ</v8:Type></Type>
          <MainAttribute>true</MainAttribute>
        </Attribute>
      </Attributes>
      <ChildItems>
        <InputField name="ИНН"><DataPath>Объект.Контрагент.ИНН</DataPath></InputField>
      </ChildItems>
    </Form>`;
    writeFileSync(join(srcRoot, 'Documents', 'Заказ', 'Forms', 'ФормаДокумента', 'Ext', 'Form.xml'), formXml, 'utf8');

    writeFileSync(join(dir, 'extensions', 'MyExt', 'Configuration.xml'), `<?xml version="1.0" encoding="UTF-8"?>
<MetaDataObject><Configuration uuid="55555555-5555-5555-5555-555555555555"><Properties><Name>МоеРасширение</Name><NamePrefix>МР_</NamePrefix><ConfigurationExtensionPurpose>Customization</ConfigurationExtensionPurpose></Properties></Configuration></MetaDataObject>`, 'utf8');
    writeFileSync(join(dir, 'extensions', 'MyExt', 'CommonModules', 'МояЛогика', 'Ext', 'Module.bsl'), 'Процедура А() КонецПроцедуры\n', 'utf8');

    const scopes = detectChangedScopes(dir, [
      'src/Documents/Заказ.xml',
      'extensions/MyExt/CommonModules/МояЛогика/Ext/Module.bsl',
    ]);
    assert.deepEqual(scopes.mainConfig?.objects, ['Document.Заказ']);
    assert.equal(scopes.extensions.length, 1);
    assert.equal(scopes.extensions[0].name, 'МоеРасширение');

    const dp = resolveFormDataPaths({ srcRoot, formXmlText: formXml, ownerObjectRef: 'Document.Заказ' });
    assert.ok(dp.refs.has('Catalog.Контрагенты'));
    assert.ok(dp.childReqs.get('Catalog.Контрагенты')?.Attribute.has('ИНН'));

    const extracted = extractRefsFromXml('<v8:Type>cfg:CatalogRef.Контрагенты</v8:Type>');
    assert.ok(extracted.refs.has('Catalog.Контрагенты'));

    const mergeXml = buildMergeSettingsXml({ targets: ['Document.Заказ'], stubs: ['Catalog.Контрагенты'], languages: ['Русский'] });
    assert.match(mergeXml, /fullName="Configuration"[\s\S]*?<MergeRule>DoNotMerge<\/MergeRule>/);
    assert.match(mergeXml, /fullName="Catalog\.Контрагенты"[\s\S]*?<MergeRule>DoNotMerge<\/MergeRule>/);
    assert.match(mergeXml, /fullName="Document\.Заказ"[\s\S]*?<MergeRule>GetFromSecondConfiguration<\/MergeRule>/);

    const seenArgs = [];
    let inspectedStubXml = '';
    const ibcmdRunner = async (_exe, args) => {
      seenArgs.push(args);
      assert.equal(args.some((a) => String(a).startsWith('--threads')), false, 'ibcmd must never receive --threads');
      if (args[0] === 'config' && args[1] === 'import' && !args.some((a) => a.startsWith('--extension='))) {
        const xmlDirArg = args[args.length - 1];
        inspectedStubXml = readFileSync(join(xmlDirArg, 'Catalogs', 'Контрагенты.xml'), 'utf8');
      }
      if (args[0] === 'config' && args[1] === 'save') {
        const outPath = args[args.length - 1];
        writeFileSync(outPath, 'FAKE_BINARY_1C', 'utf8');
      }
      return { ok: true, stdout: 'OK', stderr: '' };
    };

    const outDir = join(dir, 'out');
    const stubRes = await buildStubCf({
      srcRoot,
      targetObjects: ['Document.Заказ'],
      outDir,
      taskId: 'TASK-42',
      ibcmdRunner,
    });
    assert.equal(stubRes.ok, true);
    assert.ok(existsSync(stubRes.cfPath));
    assert.ok(existsSync(stubRes.mergeSettingsPath));
    assert.deepEqual(stubRes.stubs, ['Catalog.Контрагенты']);
    assert.match(inspectedStubXml, /\[ONEC_STUB_DO_NOT_MERGE\]/);
    assert.doesNotMatch(inspectedStubXml, /GT_STUB/);

    const cfeRes = await buildExtensionCfe({
      extRoot: join(dir, 'extensions', 'MyExt'),
      outDir,
      ibcmdRunner,
    });
    assert.equal(cfeRes.ok, true);
    assert.equal(cfeRes.extensionName, 'МоеРасширение');
    assert.ok(existsSync(cfeRes.cfePath));

    const orchRes = await buildBinaryArtifactsForGitBuild({
      repoDir: dir,
      changedFiles: ['src/Documents/Заказ.xml', 'extensions/MyExt/CommonModules/МояЛогика/Ext/Module.bsl'],
      artifactDir: join(dir, 'build-art'),
      buildDir: dir,
      taskId: 'TASK-42',
      ibcmdRunner,
    });
    assert.equal(orchRes.attempted, true);
    assert.equal(orchRes.artifacts.length, 2);
    assert.ok(seenArgs.length >= 6);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 3. git-build-manager.js + partial-apply-manager.js
// ============================================================================
test('v0.6.0 git-build-manager & partial-apply: real git repo, worktree, honest checks, prune, CR guard & partial apply', async () => {
  const dir = makeTmpDir('open1c-gb-');
  try {
    const reposRoot = join(dir, 'repos');
    const repoDir = join(reposRoot, 'demo_cfg');
    const buildRoot = join(dir, 'builds');
    mkdirSync(join(repoDir, 'src', 'CommonModules', 'Сервис', 'Ext'), { recursive: true });
    writeFileSync(join(repoDir, 'src', 'Configuration.xml'), '<MetaDataObject><Configuration><Properties><Name>ДемоКонф</Name></Properties></Configuration></MetaDataObject>', 'utf8');
    writeFileSync(join(repoDir, 'src', 'CommonModules', 'Сервис', 'Ext', 'Module.bsl'), 'Процедура Привет() Экспорт\nКонецПроцедуры\n', 'utf8');

    const git = (cwd, args) => execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8', windowsHide: true });
    git(repoDir, ['init', '-b', 'main']);
    git(repoDir, ['config', 'user.email', 'dev@example.com']);
    git(repoDir, ['config', 'user.name', 'Dev']);
    git(repoDir, ['add', '.']);
    git(repoDir, ['commit', '-m', 'init']);

    assert.equal(detectIncompleteClone(repoDir), '');
    const scanned = scanLocalGitRepos(reposRoot);
    assert.equal(scanned.ok, true);
    assert.equal(scanned.repos.length, 1);

    const status = await getGitBuildStatus({ repoDir, buildRoot });
    assert.equal(status.ok, true);
    assert.equal(status.branch, 'main');
    assert.equal(status.dirtyFilesCount, 0);

    const wt = await prepareGitBuildWorktree({
      repoDir,
      taskId: 'TASK-7',
      worktreesRoot: join(buildRoot, '_worktrees'),
    });
    assert.equal(wt.ok, true);
    assert.match(wt.branch, /^onec-task\/TASK-7-/);
    assert.equal(await isGitWorktreeOfRepo(wt.worktreeDir, repoDir), true);

    // Edit BSL inside isolated worktree
    writeFileSync(
      join(wt.worktreeDir, 'src', 'CommonModules', 'Сервис', 'Ext', 'Module.bsl'),
      'Процедура Привет() Экспорт\n\tА = 1;\nКонецПроцедуры\n',
      'utf8',
    );

    // Honest UNVERIFIED when skipAutoChecks=true on changed .bsl
    const bUnverified = await packageGitBuildArtifact({
      taskId: 'TASK-7',
      repoDir: wt.worktreeDir,
      buildRoot,
      skipAutoChecks: true,
      buildStubCf: false,
    });
    assert.equal(bUnverified.ok, true);
    assert.equal(bUnverified.bslStatus, 'UNVERIFIED');
    assert.equal(bUnverified.verified, false);

    // Verified PASS when autoCheckRunner checks >= 1 file cleanly
    const bPass = await packageGitBuildArtifact({
      taskId: 'TASK-7',
      repoDir: wt.worktreeDir,
      buildRoot,
      buildStubCf: false,
      autoCheckRunner: async () => ({
        checks: [{ name: 'bsl-analyzer', status: 'PASS', verified: true, filesChecked: 1, durationMs: 12, details: 'OK' }],
      }),
    });
    assert.equal(bPass.ok, true);
    assert.equal(bPass.sequence, 2);
    assert.equal(bPass.bslStatus, 'PASS');
    assert.equal(bPass.verified, true);
    assert.ok(existsSync(join(bPass.buildDir, 'changes.patch')));
    assert.ok(existsSync(join(bPass.buildDir, 'manifest.json')));
    assert.ok(existsSync(join(bPass.buildDir, 'README.md')));

    const listed = listGitBuilds({ buildRoot, taskId: 'TASK-7' });
    assert.equal(listed.length, 2);

    // Prune aged build
    const oldTime = new Date(Date.now() - 20 * 24 * 60 * 60 * 1000);
    utimesSync(bUnverified.buildDir, oldTime, oldTime);
    const pruned = pruneOldGitBuilds({ buildRoot, maxAgeDays: 14 });
    assert.equal(pruned.removed, 1);

    // Delivery mode CR guard
    const dk = { deliveryMode: 'git_build', gitBuild: { repos: [{ id: 'demo', repoDir }] } };
    const blocked = checkGitBuildCrGuard(dk, 'sandbox_sync', { operation: 'apply_dev' });
    assert.equal(blocked?.code, 'DELIVERY_MODE_GIT_BUILD');
    assert.equal(checkGitBuildCrGuard(dk, 'sandbox_sync', { operation: 'apply_dev', userRequestedCr: true }), null);

    // Partial apply safety preflight
    assert.equal(inspectPartialApplySafety({ changedFiles: ['src/Configuration.xml'] }).safe, false);
    assert.equal(inspectPartialApplySafety({ changedFiles: ['src/CommonModules/Сервис/Ext/Module.bsl'], changesPatch: '-\t<Attribute uuid="111">' }).safe, false);
    assert.equal(inspectPartialApplySafety({ changedFiles: ['src/CommonModules/Сервис/Ext/Module.bsl'], repoDir: wt.worktreeDir }).safe, true);

    // Partial apply authorization & execution
    const standNoPerm = { id: 'dev1', kind: 'file', filePath: join(dir, 'ib'), role: 'dev', allowAgentPartialLoad: false };
    const denied = await applyPartialChangesToStand({
      repoDir: wt.worktreeDir,
      buildDir: bPass.buildDir,
      manifest: bPass.manifest,
      stand: standNoPerm,
      exePath: '1cv8.exe',
      spawnFn: createFakeSpawn(() => ({ code: 0 })),
    });
    assert.equal(denied.ok, false);
    assert.equal(denied.code, 'PARTIAL_LOAD_DISABLED');

    let capturedDesignerArgs = null;
    const standOk = { id: 'dev1', kind: 'file', filePath: join(dir, 'ib'), role: 'dev', allowAgentPartialLoad: true };
    const applied = await applyPartialChangesToStand({
      repoDir: wt.worktreeDir,
      expectedRepoDir: wt.worktreeDir,
      buildDir: bPass.buildDir,
      manifest: bPass.manifest,
      stand: standOk,
      exePath: '1cv8.exe',
      lockRoot: join(dir, 'locks'),
      spawnFn: createFakeSpawn((_cmd, args) => {
        capturedDesignerArgs = args;
        return { code: 0 };
      }),
    });
    assert.equal(applied.ok, true);
    assert.equal(applied.loadedFilesCount, 1);
    assert.equal(applied.dbUpdated, true);
    assert.ok(capturedDesignerArgs.includes('/LoadConfigFromFiles'));
    assert.ok(capturedDesignerArgs.includes('-listFile'));
    assert.ok(capturedDesignerArgs.includes('/UpdateDBCfg'));

    // Cleanup worktree cleanly before removing temp dir
    git(repoDir, ['worktree', 'remove', '--force', wt.worktreeDir]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 4. yaxunit-runner.js & EvidenceLedger
// ============================================================================
test('v0.6.0 yaxunit-runner: prod guard, SHA-256 check, JUnit parsing, fake run -> EvidenceLedger', async () => {
  const dir = makeTmpDir('open1c-yax-');
  try {
    assert.equal(isProdTestTarget({ role: 'prod', server: 'srv1', ref: 'db1' }), true);
    assert.equal(isProdTestTarget({ role: 'dev', server: 'srv-prod', ref: 'db1' }), true);
    assert.equal(isProdTestTarget({ role: 'dev', server: 'srv-dev', ref: 'ut_dev' }), false);
    assert.equal(canAgentInstallYaxunit({ role: 'dev', server: 'srv-dev', ref: 'ut_dev' }), true);
    assert.equal(canAgentInstallYaxunit({ role: 'dev', server: 'srv-dev', ref: 'ut_dev' }, false, true), false);

    // SHA-256 verification on local .cfe
    const cfePath = join(dir, 'YAxUnit-25.12.cfe');
    const cfeBody = Buffer.from('FAKE_YAXUNIT_CFE_CONTENT');
    writeFileSync(cfePath, cfeBody);
    const actualSha = createHash('sha256').update(cfeBody).digest('hex');

    const badSha = await resolveYaxunitCfe({ cfePath });
    assert.equal(badSha.ok, false);
    assert.match(badSha.error, /SHA-256/);

    const goodSha = await resolveYaxunitCfe({ cfePath, settingSha256: actualSha });
    assert.equal(goodSha.ok, true);
    assert.equal(goodSha.sha256Verified, true);

    assert.deepEqual(parseExtensionFlags('safe-mode : yes\nunsafe-action-protection : no\n'), {
      safeMode: true,
      unsafeActionProtection: false,
    });

    const cfg = buildYaxunitConfig({ extensions: ['MyTests'], modules: ['ТестМодуль'], reportPath: 'r.xml', exitCodePath: 'e.txt' });
    assert.deepEqual(cfg.filter.extensions, ['MyTests']);
    assert.equal(cfg.reportFormat, 'jUnit');

    const parsed = parseJUnitReport('<testsuite name="S"><testcase classname="C" name="T1" time="0.2"/><testcase classname="C" name="T2" time="0.1"><failure message="boom">trace</failure></testcase></testsuite>');
    assert.equal(parsed.total, 2);
    assert.equal(parsed.passed, 1);
    assert.equal(parsed.failed, 1);

    // Full runYaxunitTests with fake spawn writing JUnit XML
    const stand = { id: 'dev_file', kind: 'file', filePath: join(dir, 'ib'), role: 'dev' };
    const runRes = await runYaxunitTests({
      exePath: join(dir, '1cv8.exe'),
      stand,
      extensions: ['tests'],
      workDir: join(dir, 'work'),
      keepArtifacts: true,
    }, {
      spawnFn: createFakeSpawn((_cmd, args) => {
        const outIdx = args.indexOf('/Out');
        const outFile = outIdx >= 0 ? args[outIdx + 1] : '';
        if (args.includes('/DumpDBCfgList')) {
          writeFileSync(outFile, 'YAXUNIT\ntests\n', 'utf8');
          return { code: 0 };
        }
        const cIdx = args.indexOf('/C');
        if (cIdx >= 0 && String(args[cIdx + 1]).startsWith('RunUnitTests=')) {
          const cfgPath = String(args[cIdx + 1]).slice('RunUnitTests='.length);
          const runCfg = JSON.parse(readFileSync(cfgPath, 'utf8'));
          writeFileSync(
            runCfg.reportPath,
            '<testsuite name="Unit"><testcase classname="M" name="T1" time="0.1"/><testcase classname="M" name="T2" time="0.2"/></testsuite>',
            'utf8',
          );
          writeFileSync(runCfg.exitCode, '0', 'utf8');
          return { code: 0 };
        }
        return { code: 0 };
      }),
    });
    assert.equal(runRes.ok, true);
    assert.equal(runRes.testsPassed, true);
    assert.equal(runRes.total, 2);
    assert.equal(runRes.passed, 2);

    const ledger = new EvidenceLedger();
    const ev = evaluateToolEvidence('onec_run_tests', { extensions: ['tests'] }, runRes);
    assert.equal(ev.ok, true);
    assert.equal(ev.testsPassed, true);
    ledger.recordCheck('s1', ev);
    const snap = ledger.buildSnapshot('s1');
    assert.equal(snap.overallStatus, 'VERIFIED');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 5. vanessa-defaults.js & vanessa-runner.js (NO auto-clicker!)
// ============================================================================
test('v0.6.0 vanessa-runner: zero OS auto-clicker, ZIP extraction, conf.cfg check, happy path & startup watchdog', async () => {
  const dir = makeTmpDir('open1c-va-');
  try {
    // Assert NO UI Automation auto-clicker exists in OSS build
    assert.equal('startSecurityPromptConfirmer' in vanessaRunner, false);
    assert.equal('VANESSA_CONFIRM_SCRIPT' in vanessaRunner, false);
    assert.equal('vanessaAutoConfirmSecurityPrompt' in VANESSA_DEFAULTS, false);
    assert.equal(normalizeVanessaConfig({ vanessaTestClientPort: 49000 }).vanessaTestClientPort, 49000);

    // ZIP extraction
    const payload = Buffer.from('FAKE_VANESSA_EPF_PAYLOAD');
    const zipBuf = makeSingleFileZip('nested/vanessa-automation-single.epf', payload, true);
    const extracted = vanessaRunner.extractZipEntry(zipBuf, 'vanessa-automation-single.epf');
    assert.deepEqual(extracted, payload);

    // SHA-256 check
    const epfPath = join(dir, 'vanessa-automation-single.1.2.043.54.epf');
    writeFileSync(epfPath, payload);
    const epfSha = createHash('sha256').update(payload).digest('hex');
    const badRes = await vanessaRunner.resolveVanessaFile('epf', { argPath: epfPath });
    assert.equal(badRes.ok, false);
    const goodRes = await vanessaRunner.resolveVanessaFile('epf', { argPath: epfPath, settingSha256: epfSha });
    assert.equal(goodRes.ok, true);

    // conf.cfg unsafe action protection check
    const stand = { id: 'dev_va', kind: 'file', filePath: join(dir, 'ib'), role: 'dev' };
    const cov = vanessaRunner.checkUnsafeActionProtection(
      { hasDirective: true, currentRegex: '.*open1c-va.*', confPath: 'conf.cfg' },
      stand,
    );
    assert.equal(cov.known, true);
    assert.equal(cov.covered, true);

    // Features dir
    const featuresDir = join(dir, 'features');
    mkdirSync(featuresDir, { recursive: true });
    writeFileSync(join(featuresDir, 'smoke.feature'), 'Функционал: Тест\n', 'utf8');
    assert.equal(vanessaRunner.countFeatureFiles(featuresDir), 1);

    // Happy path
    const happy = await vanessaRunner.runVanessaTests({
      exePath: join(dir, '1cv8.exe'),
      thinClientPath: join(dir, '1cv8c.exe'),
      stand,
      featuresDir,
      epf: { argPath: epfPath, settingSha256: epfSha },
      workDir: join(dir, 'run-ok'),
      requireVanessaExtension: false,
      unsafeActionConf: { hasDirective: true, currentRegex: '.*open1c-va.*', confPath: 'conf.cfg' },
    }, {
      findPortOwner: () => null,
      findTestClients: () => [],
      spawnFn: createFakeSpawn((_cmd, args) => {
        const cIdx = args.indexOf('/C');
        const cVal = cIdx >= 0 ? String(args[cIdx + 1]) : '';
        const m = /VAParams=(.+)$/.exec(cVal);
        if (m) {
          const params = JSON.parse(readFileSync(m[1], 'utf8').replace(/^\uFEFF/, ''));
          writeFileSync(params['ИмяФайлаPIDTestManager'], '1234', 'utf8');
          writeFileSync(params['ПутьКФайлуДляВыгрузкиСтатусаВыполненияСценариев'], '0', 'utf8');
          writeFileSync(
            join(params['КаталогВыгрузкиJUnit'], 'smoke.xml'),
            '<testsuite name="BDD"><testcase classname="Smoke" name="S1" time="0.5"/></testsuite>',
            'utf8',
          );
        }
        return { code: 0 };
      }),
    });
    assert.equal(happy.ok, true);
    assert.equal(happy.testsPassed, true);
    assert.equal(happy.total, 1);

    // Startup watchdog blocks hung modal window cleanly
    const hung = await vanessaRunner.runVanessaTests({
      exePath: join(dir, '1cv8.exe'),
      thinClientPath: join(dir, '1cv8c.exe'),
      stand,
      featuresDir,
      epf: { argPath: epfPath, settingSha256: epfSha },
      workDir: join(dir, 'run-hung'),
      requireVanessaExtension: false,
      startupTimeoutSec: 1,
    }, {
      findPortOwner: () => null,
      findTestClients: () => [],
      startupPollMs: 30,
      spawnFn: createFakeSpawn(() => ({ hang: true })),
    });
    assert.equal(hung.ok, false);
    assert.equal(hung.code, 'VANESSA_START_BLOCKED');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 6. index.js integration: 13 tools, code-links section, opt-in engineeringCycle, Vanessa opt-in, CR guard
// ============================================================================
test('v0.6.0 index.js integration: version 0.6.x, 13 tools, code-links section, opt-in engineeringCycle & CR guard', async () => {
  assert.match(PLUGIN_VERSION, /^0\.6\.\d+$/);
  const dir = makeTmpDir('open1c-idx-');
  const cleanups = [];
  const tools = new Map();
  const systemPrompts = [];
  const sections = [];
  const services = {
    webServer: { register() { return () => {}; } },
    tools: { register(spec) { tools.set(spec.name, spec); return () => tools.delete(spec.name); } },
    systemPrompt: {
      context(fn) { systemPrompts.push(fn); return () => {}; },
      section(def) { sections.push(def); return () => {}; },
    },
    commands: { register() { return () => {}; } },
  };
  const ctx = {
    webServer: services.webServer,
    effect(fn) { const d = fn(); if (typeof d === 'function') cleanups.push(d); return d; },
    inject(deps, fn) {
      const list = Array.isArray(deps) ? deps : [];
      if (list.every((k) => Boolean(services[k]))) {
        const sub = { ...ctx };
        for (const k of list) sub[k] = services[k];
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

    assert.equal(tools.size, 13, `Expected 13 tools, got ${[...tools.keys()].join(', ')}`);
    assert.ok(sections.some((s) => s.name === CODE_LINKS_SECTION_NAME && s.order === 9050));

    // engineeringCycleEnabled defaults to false -> not in systemPrompt
    const renderSp = async () => (await Promise.all(systemPrompts.map((fn) => fn({ sessionId: 's1', cwd: dir })))).join('\n');
    const spBefore = await renderSp();
    assert.equal(spBefore.includes(ENGINEERING_CYCLE_POLICY), false);

    // Enable engineeringCycleEnabled -> appears in systemPrompt
    const gRes = await configure.execute({ action: 'set_guards', engineeringCycleEnabled: true });
    assert.equal(gRes.ok, true);
    assert.equal(gRes.guards.engineeringCycleEnabled, true);
    await new Promise((r) => setTimeout(r, 30));
    const spAfter = await renderSp();
    assert.equal(spAfter.includes(ENGINEERING_CYCLE_POLICY), true);

    // Vanessa tool is opt-in (disabled by default)
    const vaTool = tools.get('onec_run_vanessa');
    const vaBlocked = await vaTool.execute({});
    assert.equal(vaBlocked.ok, false);
    assert.equal(vaBlocked.code, 'VANESSA_DISABLED');

    // Configure git_build delivery mode -> mutating CR op blocked without userRequestedCr
    const fakeRepo = join(dir, 'repo1');
    mkdirSync(fakeRepo, { recursive: true });
    const dmRes = await configure.execute({
      action: 'set_delivery_mode',
      deliveryMode: 'git_build',
      gitBuild: { repos: [{ id: 'r1', name: 'r1', repoDir: fakeRepo }] },
    });
    assert.equal(dmRes.ok, true);
    await new Promise((r) => setTimeout(r, 30));

    const crSandbox = tools.get('onec_cr_sandbox_sync');
    const crBlocked = await crSandbox.execute({ operation: 'apply_dev' });
    assert.equal(crBlocked.ok, false);
    assert.equal(crBlocked.code, 'DELIVERY_MODE_GIT_BUILD');
  } finally {
    while (cleanups.length > 0) {
      try { cleanups.pop()?.(); } catch { /* ignore */ }
    }
    rmSync(dir, { recursive: true, force: true });
  }
});
