import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  computeBslChangeScope,
  filterDiagnosticsByScope,
  isSyntaxFatalDiagnostic,
  parseBslMethods,
  parseExplicitLines,
  reconstructProspectiveBslContent as reconstructPure,
} from '../bsl-change-scope.js';
import {
  buildNetworkWorkspaceAdvice,
  extractUncPath,
  installNetworkWorkspaceAclGuard,
  isContradictoryAclSkip,
  isSandboxGrantFailure,
  isUncPath,
  parseAclDiagnosisCommand,
} from '../network-workspace-acl.js';
import {
  needsMessageId,
  repairJsonlText,
  repairSessionHistories,
  repairSessionLogFile,
} from '../session-history-repair.js';
import {
  authorizeStandWrite,
  getPhysicalInfobaseKey,
  withInfobaseWriteLock,
} from '../infobase-lock.js';
import {
  DEFAULT_GUARDS_CONFIG,
  StreamRulesEngine,
  ToolLoopTracker,
  buildSessionRoleSyncReminder,
  checkBslPathWithRustAnalyzer,
  classifyGuardedMetadataFile,
  execBslAnalyzerWithCorpus,
  findLocal1cHbkBinDir,
  hashNormalizedText,
  installOnecGuards,
  isValueOnlyMetadataEdit,
  normalizeGuardsConfig,
  reconstructProspectiveBslContent,
  resolveBslPlatformHelpContext,
  runPreWriteBslCheck,
  validateBslSyntaxFast,
} from '../onec-guards.js';
import {
  PLUGIN_VERSION,
  STAND_DATA_ACCESS_POLICY,
  apply as applyPlugin,
  loadRolesCatalog,
} from '../index.js';
import { isBaseBWriteBlocked, recordDeliveryState, resetBaseBIntegrityLock } from '../sandbox-hardening.js';

function makeMockCordis() {
  const listeners = new Map();
  return {
    on(eventName, fn, opts) {
      if (!listeners.has(eventName)) listeners.set(eventName, []);
      const arr = listeners.get(eventName);
      if (opts?.prepend) arr.unshift(fn);
      else arr.push(fn);
      return () => {
        const list = listeners.get(eventName) || [];
        const i = list.indexOf(fn);
        if (i >= 0) list.splice(i, 1);
      };
    },
    emit(eventName, ...args) {
      for (const fn of (listeners.get(eventName) || [])) fn(...args);
    },
    get() { return null; },
    async runWaterfall(eventName, ...args) {
      const fns = [...(listeners.get(eventName) || [])];
      const base = args.pop();
      let idx = 0;
      const dispatch = async () => {
        if (idx >= fns.length) return typeof base === 'function' ? base() : base;
        return fns[idx++](...args, dispatch);
      };
      return dispatch();
    },
  };
}

test('P1 bsl-change-scope: literal $& edit reconstruction, method parsing, scope filtering & syntax-fatal priority', () => {
  // 1. Literal replacement must NOT corrupt $&, $1, $' tokens
  const orig = 'Процедура Тест()\n\tСтр = "OLD";\nКонецПроцедуры\n';
  const rec = reconstructPure(orig, 'edit', { old_string: '"OLD"', new_string: '"$& $1 $\' $$"' });
  assert.equal(rec.ok, true);
  assert.ok(rec.content.includes('"$& $1 $\' $$"'), 'literal replacement must preserve $& / $1 / $\' / $$ verbatim');

  // 2. Method parsing with Russian/English & Async prefix
  const bsl = [
    'Асинх Процедура Первая()',
    '\tА = 1;',
    'КонецПроцедуры',
    '',
    '&НаСервере',
    'Функция Вторая(Х)',
    '\tВозврат Х + 1;',
    'КонецФункции',
  ].join('\n');
  const methods = parseBslMethods(bsl);
  assert.equal(methods.length, 2);
  assert.equal(methods[0].name, 'Первая');
  assert.equal(methods[0].startLine, 1);
  assert.equal(methods[0].endLine, 3);
  assert.equal(methods[1].name, 'Вторая');
  assert.equal(methods[1].startLine, 5, 'directive &НаСервере must be included in method startLine');
  assert.equal(methods[1].headerLine, 6);
  assert.equal(methods[1].endLine, 8);

  // 3. Explicit lines parsing
  const lineSet = parseExplicitLines('2, 6-8, invalid');
  assert.deepEqual([...lineSet].sort((a, b) => a - b), [2, 6, 7, 8]);

  // 4. Diff-scope filtering keeps in-scope warnings AND always keeps syntax-fatal ParseError even outside scope
  const updated = bsl.replace('Возврат Х + 1;', 'Возврат Х + 2;');
  const scope = computeBslChangeScope(bsl, updated, { mode: 'method' });
  assert.deepEqual(scope.touchedMethodNames, ['Вторая']);
  const diags = [
    { line: 2, code: 'UnusedLocalVariable', severity: 'Warning', message: 'out of scope warning' },
    { line: 2, code: 'ParseError', severity: 'Error', message: 'syntax fatal outside scope' },
    { line: 7, code: 'MagicNumber', severity: 'Warning', message: 'in touched method' },
  ];
  const filtered = filterDiagnosticsByScope(diags, scope, { mode: 'method' });
  assert.equal(filtered.inScope.length, 2);
  assert.equal(filtered.outOfScopeCount, 1);
  assert.ok(filtered.inScope.some((d) => d.code === 'ParseError'));
  assert.ok(filtered.inScope.some((d) => d.code === 'MagicNumber'));
  assert.equal(isSyntaxFatalDiagnostic({ code: 'ParseError' }), true);
  assert.equal(isSyntaxFatalDiagnostic({ code: 'MagicNumber' }), false);
});

test('P1 network-workspace-acl: UNC detection, ACL diagnosis, contradictory skip & Cordis hook', async () => {
  assert.equal(isUncPath('\\\\fileserver\\share\\repo'), true);
  assert.equal(isUncPath('C:\\Projects\\repo'), false);
  assert.equal(extractUncPath('dir "\\\\srv01\\1c-src\\cf\\Configuration.xml"'), '\\\\srv01\\1c-src\\cf\\Configuration.xml');
  assert.deepEqual(parseAclDiagnosisCommand('pwsh diagnose-windows-sandbox-acl -Path "Z:\\repo"'), { path: 'Z:\\repo', allowRoot: '' });
  assert.equal(parseAclDiagnosisCommand('git status'), null);
  assert.equal(isSandboxGrantFailure('SetNamedSecurityInfoW failed: Win32 error 5 (ERROR_ACCESS_DENIED)'), true);
  assert.equal(isContradictoryAclSkip('writeOwner=false; no missing WRITE_DAC or WRITE_OWNER was observed'), true);
  assert.match(buildNetworkWorkspaceAdvice({ path: '\\\\srv\\share', reason: 'grant' }), /SMB|WRITE_OWNER|сетев/i);

  const ctx = makeMockCordis();
  const guard = installNetworkWorkspaceAclGuard(ctx, {
    platform: 'win32',
    resolveWorkspaceRoot: () => '\\\\fileserver\\share\\1c',
    driveTypeProbe: () => 'Network',
  });
  try {
    const denyPre = await ctx.runWaterfall(
      'tools/pre-execute',
      { name: 'pwsh', arguments: { command: 'diagnose-windows-sandbox-acl -Path "\\\\fileserver\\share\\1c"' } },
      () => ({ kind: 'allow' }),
    );
    assert.equal(denyPre.kind, 'deny');
    assert.match(denyPre.reason, /WRITE_OWNER|сетевая папка/i);

    const postRes = await ctx.runWaterfall(
      'tools/post-execute',
      { name: 'pwsh', arguments: { command: 'dir' } },
      { isError: true, content: [{ text: 'grantWrite failed on \\\\fileserver\\share\\1c: Access is denied (5)' }] },
      () => ({ kind: 'accept', additionalContexts: [] }),
    );
    assert.equal(postRes.kind, 'accept');
    assert.ok(postRes.additionalContexts.length >= 1, 'should attach UNC/SMB remediation advice');
  } finally {
    guard.dispose();
  }
});

test('P1 session-history-repair: dryRun default is non-destructive, opt-in repair adds message ids & creates backup', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-sess-repair-'));
  try {
    assert.equal(needsMessageId('user/message', { role: 'user', content: 'hi' }), true);
    assert.equal(needsMessageId('user/message', { id: 'abc', role: 'user', content: 'hi' }), false);
    assert.equal(needsMessageId('assistant/message', { message: { role: 'assistant', content: 'ok' } }), true);
    assert.equal(needsMessageId('assistant/message', { message: { id: 'm1', role: 'assistant', content: 'ok' } }), false);

    const sessionsDir = join(sandbox, 'sessions');
    const sessSubDir = join(sessionsDir, 'sess-1');
    const backupDir = join(sandbox, 'backups');
    await mkdir(sessSubDir, { recursive: true });
    const logPath = join(sessSubDir, 'session.v1.jsonl');
    const rawJsonl = [
      JSON.stringify({ seq: 1, type: 'user/message', data: { role: 'user', content: 'Привет' } }),
      JSON.stringify({ seq: 2, type: 'assistant/message', data: { message: { id: 'keep-me', role: 'assistant', content: 'Ок' } } }),
      JSON.stringify({ seq: 3, type: 'assistant/message', data: { message: { role: 'assistant', content: 'Без id' } } }),
    ].join('\n') + '\n';
    await writeFile(logPath, rawJsonl, 'utf8');

    // Pure repairJsonlText
    const pureRes = repairJsonlText(rawJsonl);
    assert.equal(pureRes.repaired.length, 2);

    // Dry-run by default: reports needed repairs WITHOUT touching disk
    const dryRes = await repairSessionHistories({ root: sessionsDir });
    assert.equal(dryRes.ok, true);
    assert.equal(dryRes.dryRun, true);
    assert.equal(dryRes.needsRepair.length, 1);
    assert.equal(await readFile(logPath, 'utf8'), rawJsonl);

    // Explicit repair with backupDir
    const applied = await repairSessionLogFile(logPath, { dryRun: false, backupDir });
    assert.equal(applied.status, 'repaired');
    assert.equal(applied.repaired.length, 2);
    assert.ok(applied.backup && existsSync(applied.backup));
    assert.equal(await readFile(applied.backup, 'utf8'), rawJsonl);

    const repairedLines = (await readFile(logPath, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(repairedLines.length, 3);
    assert.ok(typeof repairedLines[0].data.id === 'string' && repairedLines[0].data.id.startsWith('onec-repaired-'));
    assert.equal(repairedLines[1].data.message.id, 'keep-me');
    assert.ok(typeof repairedLines[2].data.message.id === 'string' && repairedLines[2].data.message.id.startsWith('onec-repaired-'));

    // Second pass is idempotent
    const second = await repairSessionHistories({ root: sessionsDir, dryRun: false, backupDir });
    assert.equal(second.repaired.length, 0);
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('P1 infobase-lock: physical key normalization, mutual exclusion, stale lock recovery & strict stand write auth', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-ib-lock-'));
  try {
    const lockRoot = join(sandbox, 'locks');
    const k1 = getPhysicalInfobaseKey({ kind: 'file', filePath: join(sandbox, 'IB_One') + '\\' });
    const k2 = getPhysicalInfobaseKey({ kind: 'file', filePath: join(sandbox, 'ib_one') });
    assert.equal(k1, k2);

    const ks1 = getPhysicalInfobaseKey({ kind: 'server', server: 'SRV01:1541', ref: 'DevBase' });
    const ks2 = getPhysicalInfobaseKey({ kind: 'server', server: 'srv01:1541', ref: 'devbase' });
    assert.equal(ks1, ks2);

    // Mutual exclusion: second concurrent caller receives { ok: false, code: 'IB_WRITE_LOCKED' }
    const target = { kind: 'file', filePath: join(sandbox, 'SharedIB') };
    let releaseFirst;
    const held = new Promise((r) => { releaseFirst = r; });
    let enteredFirst;
    const firstEntered = new Promise((r) => { enteredFirst = r; });

    const p1 = withInfobaseWriteLock(target, async () => {
      enteredFirst();
      await held;
      return 'done1';
    }, { lockRoot });
    await firstEntered;

    const blocked = await withInfobaseWriteLock(target, async () => 'done2', { lockRoot });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.code, 'IB_WRITE_LOCKED');

    releaseFirst();
    assert.equal(await p1, 'done1');

    // After release, lock can be acquired again cleanly
    const r3 = await withInfobaseWriteLock(target, async () => 'done3', { lockRoot });
    assert.equal(r3, 'done3');

    // authorizeStandWrite: allowAgentPartialLoad is strictly separate from allow_write & prod is always denied
    assert.equal(authorizeStandWrite({ id: 'prod1', role: 'prod', allow_write: true, allowAgentPartialLoad: true }, { action: 'partial_load' }).ok, false);
    assert.equal(authorizeStandWrite({ id: 'dev1', role: 'dev', allow_write: true }, { action: 'partial_load' }).ok, false, 'allow_write alone must NOT grant partial_load');
    assert.equal(authorizeStandWrite({ id: 'dev1', role: 'dev', allow_write: false, allowAgentPartialLoad: true }, { action: 'partial_load' }).ok, true);
    assert.equal(authorizeStandWrite({ id: 'dev1', role: 'dev', allow_write: 'true' }, { action: 'http_write' }).ok, false, 'string "true" must NOT pass strict boolean check');
    assert.equal(authorizeStandWrite({ id: 'dev1', role: 'dev', allow_write: true }, { action: 'http_write' }).ok, true);
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('P1 onec-guards: metadataXmlGuard, FileRevertGuard, ToolRepeatGuard, Async/inline BSL, runPreWriteBslCheck, scoped BSL & role sync', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-p1-guards-'));
  try {
    // 1. normalizeGuardsConfig preserves metadataXmlGuard enum safely
    assert.equal(DEFAULT_GUARDS_CONFIG.metadataXmlGuard, 'warn');
    assert.equal(normalizeGuardsConfig({ metadataXmlGuard: 'off' }).metadataXmlGuard, 'off');
    assert.equal(normalizeGuardsConfig({ metadataXmlGuard: 'deny' }).metadataXmlGuard, 'deny');
    assert.equal(normalizeGuardsConfig({ metadataXmlGuard: 'invalid' }).metadataXmlGuard, 'warn');

    // 2. classifyGuardedMetadataFile + NTFS ADS stripping + isValueOnlyMetadataEdit
    const clsFormAds = classifyGuardedMetadataFile('Documents/Order/Forms/Item/Ext/Form.xml::$DATA');
    assert.equal(clsFormAds?.category, 'form');
    const clsRights = classifyGuardedMetadataFile('Roles/Admin/Ext/Rights.xml');
    assert.equal(clsRights?.category, 'rights');

    const formXml = '<Form><Title><v8:item><v8:content>Старый заголовок</v8:content></v8:item></Title><Attribute uuid="11111111-2222-3333-4444-555555555555"/></Form>';
    assert.equal(
      isValueOnlyMetadataEdit('edit', { old_string: 'Старый заголовок', new_string: 'Новый заголовок' }, { mode: 'warn', filePath: 'Ext/Form.xml', fileText: formXml }),
      true,
    );
    assert.equal(
      isValueOnlyMetadataEdit('edit', { old_string: 'Старый заголовок', new_string: 'Новый заголовок' }, { mode: 'deny', filePath: 'Ext/Form.xml', fileText: formXml }),
      false,
    );
    assert.equal(
      isValueOnlyMetadataEdit('edit', { old_string: '11111111-2222-3333-4444-555555555555', new_string: '22222222-2222-3333-4444-555555555555' }, { mode: 'warn', filePath: 'Ext/Form.xml', fileText: formXml }),
      false,
    );

    const eng = new StreamRulesEngine();
    // form-info does NOT unlock deny mode; form-edit DOES
    eng.markSkillUsed('s-meta', 'form-info');
    assert.equal(eng.evaluateMetadataXmlGuard('s-meta', 'edit', {}, 'Forms/Main/Ext/Form.xml', { mode: 'deny' })?.blocked, true);
    eng.markSkillUsed('s-meta', 'form-edit');
    assert.equal(eng.evaluateMetadataXmlGuard('s-meta', 'edit', {}, 'Forms/Main/Ext/Form.xml', { mode: 'deny' }), null);

    // 3. ToolLoopTracker: FileRevertGuard (3 reverts blocked, brand-new content C allowed), ToolRepeatGuard (A->B->A->B), active BG polling lenient mode
    const loop = new ToolLoopTracker();
    const fPath = join(sandbox, 'Mod.bsl');
    const shaA = hashNormalizedText('A');
    const shaB = hashNormalizedText('B');
    const shaC = hashNormalizedText('C');
    loop.recordFileWriteHash('s-rev', fPath, shaA);
    loop.recordFileWriteHash('s-rev', fPath, shaB);
    loop.recordFileWriteHash('s-rev', fPath, shaA); // revert 1
    loop.recordFileWriteHash('s-rev', fPath, shaB); // revert 2
    loop.recordFileWriteHash('s-rev', fPath, shaA); // revert 3
    assert.equal(loop.checkBeforeCall('s-rev', 'write', { path: fPath, content: 'B' }, { targetPath: fPath })?.blocked, true);
    assert.equal(loop.checkBeforeCall('s-rev', 'write', { path: fPath, content: 'C' }, { targetPath: fPath }), null);
    loop.recordFileWriteHash('s-rev', fPath, shaC);
    assert.equal(loop.checkBeforeCall('s-rev', 'write', { path: fPath, content: 'B' }, { targetPath: fPath }), null, 'brand-new content C resets revert oscillation');

    // Alternating A -> B -> A -> B -> next A blocked
    loop.recordResult('s-alt', 'toolA', { x: 1 }, { ok: true, value: { r: 1, durationMs: 10 } });
    loop.recordResult('s-alt', 'toolB', { y: 2 }, { ok: true, value: { r: 2, durationMs: 20 } });
    loop.recordResult('s-alt', 'toolA', { x: 1 }, { ok: true, value: { r: 1, durationMs: 99 } });
    loop.recordResult('s-alt', 'toolB', { y: 2 }, { ok: true, value: { r: 2, durationMs: 88 } });
    assert.equal(loop.checkBeforeCall('s-alt', 'toolA', { x: 1 })?.kind, 'tool_repeat');

    // Active BG job polling tolerance for onec_cr_sandbox_sync(job_status)
    for (let i = 0; i < 4; i += 1) {
      loop.recordResult('s-bg', 'onec_cr_sandbox_sync', { operation: 'job_status', jobId: 'j1' }, { ok: true, inProgress: true, elapsedSec: i * 10 });
    }
    const bgRes = loop.checkBeforeCall('s-bg', 'onec_cr_sandbox_sync', { operation: 'job_status', jobId: 'j1' }, { hasActiveBackgroundJobs: true });
    assert.equal(bgRes?.blocked, false);
    assert.equal(bgRes?.kind, 'active_bg_poll');

    // 4. validateBslSyntaxFast handles Async Procedure and single-line If ... EndIf;
    const asyncInline = 'Асинх Процедура Загрузить()\n\tЕсли Истина Тогда Возврат; КонецЕсли;\nКонецПроцедуры\n';
    assert.equal(validateBslSyntaxFast(asyncInline).ok, true);

    // 5. reconstructProspectiveBslContent (file-based wrapper) preserves $& literally
    const fileDollar = join(sandbox, 'Dollar.bsl');
    await writeFile(fileDollar, 'Стр = "X";\n', 'utf8');
    assert.equal(reconstructProspectiveBslContent('edit', { old_string: '"X"', new_string: '"$&"' }, fileDollar), 'Стр = "$&";\n');

    // 6. runPreWriteBslCheck: catches syntax error, returns honest unverified when unavailable
    const preUnavail = await runPreWriteBslCheck({ code: 'Процедура А()\nКонецПроцедуры', bslAnalyzerExe: '' });
    assert.equal(preUnavail.status, 'unverified');
    assert.equal(preUnavail.verified, false);

    const preErr = await runPreWriteBslCheck({
      code: 'Процедура А()\n\tХ = ;\nКонецПроцедуры',
      bslAnalyzerExe: 'mock',
      execRunner: async () => ({
        stdout: JSON.stringify({
          type: 'file',
          path: 'Snippet.bsl',
          diagnostics: [{ code: 'ParseError', severity: 'Error', start_line: 1, message: 'Unexpected ;' }],
        }) + '\n{"type":"done"}\n',
      }),
    });
    assert.equal(preErr.status, 'syntax_error');
    assert.equal(preErr.errors[0].code, 'ParseError');

    // 7. execBslAnalyzerWithCorpus retries without corpus on EXIT=0 + stderr "platform help unavailable"
    let calls = 0;
    const retryRes = await execBslAnalyzerWithCorpus(
      async (_exe, _args, opts) => {
        calls += 1;
        if (calls === 1) {
          assert.equal(opts.env.BSL_PLATFORM_HELP_CORPUS, 'https://example.invalid/manifest.json');
          return { stdout: '', stderr: 'WARN: platform help unavailable (connection refused)' };
        }
        assert.equal(opts.env.BSL_PLATFORM_HELP_CORPUS, undefined);
        return { stdout: '{"type":"done"}\n', stderr: '' };
      },
      'mock-bsl',
      ['analyze'],
      5000,
      { env: { BSL_PLATFORM_HELP_CORPUS: 'https://example.invalid/manifest.json', LOCALAPPDATA: join(sandbox, 'empty-localappdata') } },
    );
    assert.equal(retryRes.okRun, true);
    assert.equal(calls, 2);

    // Local platform help context never injects corporate HTTPS URLs
    const localHelpCtx = resolveBslPlatformHelpContext({});
    assert.equal(localHelpCtx.isHttps, false);
    assert.equal(typeof findLocal1cHbkBinDir({}), 'string');

    // 8. Scoped checkBslPathWithRustAnalyzer sets partialScope: true, verified: false & prioritizes ParseError
    const scopedFile = join(sandbox, 'Scoped.bsl');
    await writeFile(scopedFile, 'Процедура А()\n\tХ = 1;\nКонецПроцедуры\n\nПроцедура Б()\n\tУ = 2;\nКонецПроцедуры\n', 'utf8');
    const scopedRes = await checkBslPathWithRustAnalyzer(scopedFile, {
      bslAnalyzerExe: 'mock',
      scopeMode: 'method',
      changeScope: {
        mode: 'method',
        changedLines: new Set([6]),
        touchedMethodRanges: [{ startLine: 5, endLine: 7, name: 'Б' }],
        touchedMethodNames: ['Б'],
      },
      execRunner: async () => ({
        stdout: JSON.stringify({
          type: 'file',
          path: scopedFile,
          diagnostics: [
            { code: 'MagicNumber', severity: 'Error', start_line: 1, message: 'out of scope' },
            { code: 'MagicNumber', severity: 'Error', start_line: 5, message: 'in scope' },
            { code: 'ParseError', severity: 'Error', start_line: 1, message: 'syntax fatal always kept' },
          ],
        }) + '\n{"type":"done"}\n',
      }),
    });
    assert.equal(scopedRes.partialScope, true);
    assert.equal(scopedRes.verified, false);
    assert.equal(scopedRes.errorsCount, 2);
    assert.equal(scopedRes.errors[0].code, 'ParseError', 'ParseError must be sorted first before truncation');

    // 9. buildSessionRoleSyncReminder emits reminder on role mismatch and null when already active
    const rem1 = buildSessionRoleSyncReminder(
      { isOnecActive: true, role: { key: 'reviewer', title: 'Код-ревьюер', systemPrompt: 'Проверяй diff' } },
      '## Политика разработки и проверки 1С (open-1c-ai-kit)\n- **Разработчик 1С** (`developer`)',
    );
    assert.match(rem1 || '', /<system-reminder>/);
    assert.match(rem1 || '', /Код-ревьюер/);
    const rem2 = buildSessionRoleSyncReminder(
      { isOnecActive: true, role: { key: 'developer', title: 'Разработчик 1С', systemPrompt: 'Пиши код' } },
      '## Политика разработки и проверки 1С (open-1c-ai-kit)\n- **Разработчик 1С** (`developer`)',
    );
    assert.equal(rem2, null);

    // 10. Cordis pre-execute metadataXmlGuard (deny) works even when dynamicRules is false
    const ctx = makeMockCordis();
    const handle = installOnecGuards(ctx, {
      getGuardsConfig: () => ({ dynamicRules: false, metadataXmlGuard: 'deny', supportGuard: false }),
      getWorkspaceRoot: () => sandbox,
      isOnecContextActive: () => true,
    });
    try {
      const denied = await ctx.runWaterfall('tools/pre-execute', {
        sessionId: 's-deny',
        name: 'edit',
        arguments: { path: join(sandbox, 'Roles', 'Admin', 'Ext', 'Rights.xml'), old_string: 'a', new_string: 'b' },
      }, () => ({ kind: 'allow' }));
      assert.equal(denied.kind, 'deny');
      assert.match(denied.reason, /Metadata XML Guard/);
    } finally {
      handle.dispose();
    }
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('P1 integration: set_guards preserves metadataXmlGuard enum, analyst roles have shell, COM policy & delivery ledger lock', async () => {
  assert.match(PLUGIN_VERSION, /^0\.(?:5\.[3-9]|[6-9]\.\d+)$/);
  assert.match(STAND_DATA_ACCESS_POLICY, /V83\.COMConnector/);
  assert.match(STAND_DATA_ACCESS_POLICY, /onec_stand/);

  // Roles catalog: business-analyst and system-analyst must have shell
  const rolesPath = new URL('../../../kit/roles.json', import.meta.url);
  const roles = loadRolesCatalog(rolesPath);
  const ba = roles.find((r) => r.key === 'business-analyst');
  const sa = roles.find((r) => r.key === 'system-analyst');
  assert.ok(ba?.harnessTools.includes('shell'), 'business-analyst must include shell');
  assert.ok(sa?.harnessTools.includes('shell'), 'system-analyst must include shell');

  // set_guards enum validation via real registered onec_kit_configure tool
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-p1-cfg-'));
  try {
    const tools = new Map();
    const disposers = [];
    const ctx = {
      webServer: {
        register() { return () => {}; },
      },
      on() { return () => {}; },
      effect(fn) { disposers.push(fn); },
      get() { return null; },
      inject(deps, cb) {
        if (deps.includes('tools')) {
          cb({
            tools: {
              register(spec) {
                tools.set(spec.name, spec);
                return () => tools.delete(spec.name);
              },
            },
            effect(fn) { disposers.push(fn); },
          });
        }
      },
    };
    applyPlugin(ctx, {
      kitUiStatePath: join(sandbox, 'ui-state.json'),
      onecLiteStatePath: join(sandbox, 'lite-state.json'),
      standsPath: join(sandbox, 'stands.json'),
      dshProfileDir: join(sandbox, 'dsh-profile'),
    });
    const cfgTool = tools.get('onec_kit_configure');
    assert.ok(cfgTool);

    const setOff = await cfgTool.execute({ action: 'set_guards', guards: { metadataXmlGuard: 'off' } });
    assert.equal(setOff.ok, true);
    assert.equal(setOff.guards.metadataXmlGuard, 'off', 'must NOT coerce "off" to Boolean("off") === true');

    const setDeny = await cfgTool.execute({ action: 'set_guards', guards: { metadataXmlGuard: 'deny' } });
    assert.equal(setDeny.ok, true);
    assert.equal(setDeny.guards.metadataXmlGuard, 'deny');

    const setBad = await cfgTool.execute({ action: 'set_guards', guards: { metadataXmlGuard: 'bogus' } });
    assert.equal(setBad.ok, false);

    // repair_session_history action defaults to dryRun: true
    const sessDir = join(sandbox, 'dsh-profile', 'sessions', 'sess-cfg');
    await mkdir(sessDir, { recursive: true });
    await writeFile(join(sessDir, 'session.v1.jsonl'), '{"seq":1,"type":"user/message","data":{"role":"user","content":"hi"}}\n', 'utf8');
    const repDry = await cfgTool.execute({ action: 'repair_session_history' });
    assert.equal(repDry.ok, true);
    assert.equal(repDry.dryRun, true);
    assert.equal(repDry.needsRepair.length, 1);

    for (const d of disposers) {
      const cleanup = d();
      if (typeof cleanup === 'function') cleanup();
    }
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }

  // Delivery ledger integrity lock round-trip
  let ledger = {};
  ledger = recordDeliveryState(ledger, { baseBKey: 'file:d:/ib', bindingId: 'cf', stage: 'failed', integrityBroken: true, error: 'Нарушена целостность' });
  assert.equal(isBaseBWriteBlocked(ledger, 'file:d:/ib').blocked, true);
  ledger = resetBaseBIntegrityLock(ledger, 'file:d:/ib');
  assert.equal(isBaseBWriteBlocked(ledger, 'file:d:/ib').blocked, false);
});
