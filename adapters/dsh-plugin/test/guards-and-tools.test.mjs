import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateRawSync, deflateSync } from 'node:zlib';

import { createKitManagerHandlers } from '../index.js';
import { createLlmStreamOptionsScope } from '../llm-stream-options.js';
import { lockFileToCurrentUser, writeLockedFile } from '../file-acl.js';
import {
  COMPACTION_1C_DIRECTIVE,
  PostCompactTracker,
  STREAM_RULE_SPECS,
  StreamRulesEngine,
  ToolLoopTracker,
  applyBomAndEolPolicy,
  check1cXmlSourceIntegrity,
  checkBslOrQuerySnippet,
  checkBslPathWithRustAnalyzer,
  checkNotifyDescriptionExports,
  checkVendorSupportGuard,
  detectOnecWorkspace,
  discoverDynamicRules,
  evaluateSearchGuard,
  inspectBufferEncoding,
  installOnecGuards,
  normalizeBslReportedPath,
  parseBslAnalyzerJsonl,
  parseParentConfigurationsBin,
  parseParentConfigurationsBinText,
  parseRuleFrontmatter,
  parseYamlInlineList,
  probeLarge1cRootScale,
  reconstructProspectiveBslContent,
  validateBslSyntaxFast,
} from '../onec-guards.js';
import { EvidenceLedger, parseJunitXml, renderEvidenceReceiptHtml, writeEvidenceReceiptHtml } from '../evidence-receipt.js';
import { readOfficeOrPdfDocument } from '../document-reader.js';
import {
  SKIP_MASK_KEYS,
  SessionPiiVault,
  installPiiGuardMiddleware,
  isValidInn,
  isValidLuhnCard,
  isValidSnils,
  maskDeepValue,
  unmaskDeepValue,
  unmaskJsonFragment,
  unmaskLlmStream,
} from '../pii-guard.js';
import { validateCrRepoOperation } from '../cr-repo-manager.js';
import { decode1cLogBuffer, parse1cCheckConfigProblems, selectPreferredPlatformEntry } from '../platform-tools.js';

function makeMinimalZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const [name, content] of Object.entries(entries)) {
    const nameBuf = Buffer.from(name, 'utf8');
    const rawBuf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
    const compBuf = deflateRawSync(rawBuf);

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(8, 8);
    lh.writeUInt32LE(compBuf.length, 18);
    lh.writeUInt32LE(rawBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);

    localParts.push(lh, nameBuf, compBuf);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(8, 10);
    cd.writeUInt32LE(compBuf.length, 20);
    cd.writeUInt32LE(rawBuf.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);

    cdParts.push(cd, nameBuf);
    offset += lh.length + nameBuf.length + compBuf.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(Object.keys(entries).length, 8);
  eocd.writeUInt16LE(Object.keys(entries).length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

function makeRes() {
  const out = { status: 0, headers: {}, body: '' };
  return {
    out,
    writeHead(status, headers) { out.status = status; out.headers = headers; },
    end(text) { out.body = text; },
  };
}

function makeMockCordis(llmRuntime = null) {
  const listeners = new Map();
  const emitted = [];
  const ctx = {
    emitted,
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
      emitted.push({ eventName, args });
      for (const fn of (listeners.get(eventName) || [])) {
        fn(...args);
      }
    },
    get(svc) {
      if (svc === 'llm') return llmRuntime;
      return null;
    },
    async runWaterfall(eventName, ...args) {
      const fns = [...(listeners.get(eventName) || [])];
      const base = args.pop();
      let idx = 0;
      const dispatch = async () => {
        if (idx >= fns.length) return typeof base === 'function' ? base() : base;
        const fn = fns[idx++];
        return fn(...args, dispatch);
      };
      return dispatch();
    },
    runLlmStream(llmOpts, finalHandler) {
      const fns = [...(listeners.get('llm/stream') || [])];
      let idx = 0;
      const dispatch = () => {
        if (idx >= fns.length) return finalHandler(llmOpts);
        const fn = fns[idx++];
        return fn.call(llmRuntime, llmOpts, dispatch);
      };
      return dispatch();
    },
  };
  return ctx;
}

test('llm-stream-options: frozen llmOpts composition via adapterStream, stream_reentry, ref-count restore, fail-closed', async () => {
  const scopeA = createLlmStreamOptionsScope();
  const scopeB = createLlmStreamOptionsScope();

  // 1. Mutable in-place
  const mutable = { system: 'base', messages: [] };
  const rMut = scopeA.applyPatch(mutable, { system: 'updated' });
  assert.equal(rMut.ok, true);
  assert.equal(rMut.mode, 'in_place');
  assert.equal(mutable.system, 'updated');

  // 2. Frozen + LlmRuntime.adapterStream composition
  const seen = [];
  const origAdapterStream = function origAdapter(opts, prepared) {
    seen.push({ opts, prepared });
    return 'stream-ok';
  };
  const runtime = { adapterStream: origAdapterStream };
  const frozen = Object.freeze({ system: 'orig', messages: Object.freeze([{ role: 'user', content: 'hi' }]) });

  const p1 = scopeA.applyPatch(frozen, { system: 'orig + rule' }, { llmRuntime: runtime });
  assert.equal(p1.ok, true);
  assert.equal(p1.mode, 'adapter_stream');
  assert.equal(runtime.adapterStream.name, 'onecKitAdapterStreamWrapper');

  // Second middleware sees patched view via getEffective and composes on top
  assert.equal(scopeB.getEffective(frozen).system, 'orig + rule');
  const p2 = scopeB.applyPatch(frozen, { system: 'orig + rule + masked' }, { llmRuntime: runtime });
  assert.equal(p2.ok, true);
  assert.equal(p2.mode, 'adapter_stream');

  const ret = runtime.adapterStream(frozen, { modelInfo: 'test' });
  assert.equal(ret, 'stream-ok');
  assert.equal(seen.length, 1);
  assert.equal(seen[0].opts.system, 'orig + rule + masked');
  assert.equal(seen[0].prepared.modelInfo, 'test');

  // Ref-counted restore: disposing A keeps wrapper while B holds it; disposing B restores original
  scopeA.dispose();
  assert.notEqual(runtime.adapterStream, origAdapterStream);
  scopeB.dispose();
  assert.equal(runtime.adapterStream, origAdapterStream);

  // 3. stream_reentry fallback when runtime has .stream() without .adapterStream()
  const scopeC = createLlmStreamOptionsScope();
  let reentrySeen = null;
  const streamOnlyRuntime = {
    stream(opts) {
      reentrySeen = { opts, isReentry: scopeC.isReentry(opts) };
      return 'reentry-ok';
    },
  };
  const p3 = scopeC.applyPatch(frozen, { system: 'reentry-sys' }, { llmRuntime: streamOnlyRuntime });
  assert.equal(p3.ok, true);
  assert.equal(p3.mode, 'stream_reentry');
  assert.equal(p3.dispatch(), 'reentry-ok');
  assert.equal(reentrySeen.isReentry, true);
  assert.equal(reentrySeen.opts.system, 'reentry-sys');
  scopeC.dispose();

  // 4. Frozen with no hookable runtime -> fail-closed { ok: false }
  const scopeD = createLlmStreamOptionsScope();
  const failRes = scopeD.applyPatch(frozen, { system: 'x' }, {});
  assert.equal(failRes.ok, false);
  scopeD.dispose();
});

test('file-acl: writeLockedFile and lockFileToCurrentUser create user-only file', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-acl-'));
  try {
    const target = join(sandbox, 'nested', 'secret-params.txt');
    const outPath = await writeLockedFile(target, '/N "dev" /P "s3cr3t"\r\n', 'utf8');
    assert.equal(outPath, target);
    const content = await readFile(target, 'utf8');
    assert.equal(content, '/N "dev" /P "s3cr3t"\r\n');
    await lockFileToCurrentUser(target);
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('pii-guard: SNILS bugfix, context INN/passport, mobile phone, FIO, SKIP_MASK_KEYS, JSON-delta stream & frozen llmOpts', async () => {
  // 1. SNILS validation edge cases
  assert.equal(isValidSnils('001-001-998 00'), false, 'SNILS <= 1001998 must be false');
  assert.equal(isValidSnils('112-233-445 95'), true);
  assert.equal(isValidSnils('112-233-445 96'), false);
  // Checksum 100 -> 00: 1*9+0*8+0*7+1*6+9*5+9*4+9*3+9*2+9*1 = ... let's compute exact sum=100: 9*9+1*8+1*7+0+0+0+1*3+0+1*1 = 81+8+7+3+1 = 100
  assert.equal(isValidSnils('911-000-101 00'), true, 'SNILS checksum 100 -> 00');
  // Sum=101: 9*9+1*8+1*7+0+0+0+1*3+1*2+0 = 81+8+7+3+2 = 101 -> 00
  assert.equal(isValidSnils('911-000-110 00'), true, 'SNILS checksum 101 -> 00');

  // 2. INN, Luhn card
  assert.equal(isValidInn('7707083893'), true);
  assert.equal(isValidInn('7707083894'), false);
  assert.equal(isValidInn('500100732259'), true);
  assert.equal(isValidLuhnCard('4111111111111111'), true);
  assert.equal(isValidLuhnCard('0000000000000000'), false);

  // 3. Context-triggered masking vs non-PII numbers (no false positives)
  const vault = new SessionPiiVault();
  const sample = [
    'Договор 7707083893 и номер 4501 123456 не должны маскироваться без контекста.',
    'ИНН: 7707083893, ИП 500100732259, паспорт 4501 123456.',
    'СНИЛС 112-233-445 95, тел +7 (916) 555-44-33, email dev@example.org.',
    'Клиент Иванов Иван Иванович просит проверить счёт.',
  ].join('\n');
  const masked = vault.maskText(sample);
  assert.ok(masked.includes('Договор 7707083893'), 'bare 10-digit number must NOT be masked');
  assert.ok(masked.includes('номер 4501 123456'), 'bare 4+6 digits without passport context must NOT be masked');
  assert.ok(masked.includes('ИНН: [INN_1]'));
  assert.ok(masked.includes('ИП [INN_2]'));
  assert.ok(masked.includes('паспорт [PASSPORT_1]'));
  assert.ok(masked.includes('[SNILS_1]'));
  assert.ok(masked.includes('[PHONE_1]'));
  assert.ok(masked.includes('[EMAIL_1]'));
  assert.ok(masked.includes('[PERSON_1]'));
  assert.equal(vault.unmaskText(masked), sample);

  // 4. Deep masking respects SKIP_MASK_KEYS
  assert.ok(SKIP_MASK_KEYS.has('signature'));
  assert.ok(SKIP_MASK_KEYS.has('encryptedContent'));
  assert.ok(SKIP_MASK_KEYS.has('data'));
  const deepIn = {
    type: 'text',
    signature: 'dev@example.org',
    encryptedContent: 'Иванов Иван Иванович',
    data: '500100732259',
    text: 'Напишите dev@example.org и Иванов Иван Иванович',
  };
  const deepMasked = maskDeepValue(deepIn, vault);
  assert.equal(deepMasked.signature, 'dev@example.org');
  assert.equal(deepMasked.encryptedContent, 'Иванов Иван Иванович');
  assert.equal(deepMasked.data, '500100732259');
  assert.match(deepMasked.text, /\[EMAIL_1\]/);
  assert.match(deepMasked.text, /\[PERSON_1\]/);
  assert.deepEqual(unmaskDeepValue(deepMasked, vault), deepIn);

  // 5. unmaskJsonFragment escapes quotes/newlines
  const quoteVault = new SessionPiiVault();
  const tok = quoteVault.tokenFor('PERSON', 'Иванов "И." Иванович\n');
  const jsonFrag = unmaskJsonFragment(`{"name":"${tok}"}`, quoteVault);
  assert.deepEqual(JSON.parse(jsonFrag), { name: 'Иванов "И." Иванович\n' });

  // 6. unmaskLlmStream: text-delta, reasoning-delta, tool-call-delta (argumentsDelta), block-end, tool-call
  async function* fakeStream() {
    yield { type: 'reasoning-delta', index: 0, text: 'Думаю про [PER' };
    yield { type: 'reasoning-delta', index: 0, text: 'SON_1]' };
    yield { type: 'text-delta', index: 1, text: 'Клиент [IN' };
    yield { type: 'text-delta', index: 1, text: 'N_1] и [EMAIL_1]' };
    yield { type: 'tool-call-delta', index: 2, id: 'tc1', name: 'send', argumentsDelta: '{"to":"[EM' };
    yield { type: 'tool-call-delta', index: 2, id: 'tc1', argumentsDelta: 'AIL_1]"}' };
    yield { type: 'block-end', index: 2, block: { type: 'text', text: 'Финал [PHONE_1]' } };
    yield { type: 'tool-call', id: 'tc2', input: { person: '[PERSON_1]' } };
  }
  const outChunks = [];
  for await (const ch of unmaskLlmStream(fakeStream(), vault)) outChunks.push(ch);
  const reasoning = outChunks.filter((c) => c.type === 'reasoning-delta').map((c) => c.text).join('');
  const textOut = outChunks.filter((c) => c.type === 'text-delta').map((c) => c.text).join('');
  const argsOut = outChunks.filter((c) => c.type === 'tool-call-delta').map((c) => c.argumentsDelta).join('');
  const blockEnd = outChunks.find((c) => c.type === 'block-end');
  const toolCall = outChunks.find((c) => c.type === 'tool-call');
  assert.match(reasoning, /Иванов Иван Иванович/);
  assert.match(textOut, /7707083893/);
  assert.match(textOut, /dev@example\.org/);
  assert.deepEqual(JSON.parse(argsOut), { to: 'dev@example.org' });
  assert.match(blockEnd.block.text, /\+7 \(916\) 555-44-33/);
  assert.equal(toolCall.input.person, 'Иванов Иван Иванович');

  // 7. installPiiGuardMiddleware with frozen llmOpts + Promise<AsyncIterable> + fail-closed without runtime
  let sentToAdapter = null;
  const llmRuntime = {
    adapterStream(opts) {
      sentToAdapter = opts;
      return Promise.resolve((async function* () {
        yield { type: 'text-delta', index: 0, text: 'Ответ для [PERSON_1]' };
      })());
    },
  };
  const ctx = makeMockCordis(llmRuntime);
  const piiHandle = installPiiGuardMiddleware(ctx, { isEnabled: () => true });
  try {
    const frozenOpts = Object.freeze({
      sessionId: 'sess-frozen',
      system: 'Система',
      messages: Object.freeze([{ role: 'user', content: [{ type: 'text', text: 'Проверь Петров Петр Петрович' }] }]),
    });
    const stream = await ctx.runLlmStream(frozenOpts, (o) => llmRuntime.adapterStream(o));
    assert.ok(sentToAdapter.messages[0].content[0].text.includes('[PERSON_1]'));
    let unmaskedOut = '';
    for await (const ch of stream) {
      if (ch.type === 'text-delta') unmaskedOut += ch.text;
    }
    assert.equal(unmaskedOut, 'Ответ для Петров Петр Петрович');
    assert.equal(piiHandle.getStats('sess-frozen').totalEntities, 1);
    assert.equal(piiHandle.getSessionStats('sess-frozen').maskedCount, 1);

    // Session eviction on session/closed
    ctx.emit('session/event', { id: 'sess-frozen' }, { type: 'session/closed' });
    assert.equal(piiHandle.getStats('sess-frozen').totalEntities, 0);
  } finally {
    piiHandle.dispose();
  }

  // Fail-closed when frozen and no runtime available
  const ctxNoRuntime = makeMockCordis(null);
  const piiNoRt = installPiiGuardMiddleware(ctxNoRuntime, { isEnabled: () => true });
  try {
    const frozenNoRt = Object.freeze({
      sessionId: 'sess-fail',
      messages: Object.freeze([{ role: 'user', content: 'СНИЛС 112-233-445 95' }]),
    });
    assert.throws(
      () => ctxNoRuntime.runLlmStream(frozenNoRt, () => null),
      /Фильтр ПДн/,
    );
  } finally {
    piiNoRt.dispose();
  }
});

test('onec-guards: BOM/CRLF, Search Guard, Support Guard 0/1/2 + pre-execute deny, ToolLoopTracker, PostCompact, Dynamic Rules', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-p2-guards-'));
  try {
    // 1. BOM + CRLF policy
    const bslLf = Buffer.from('Процедура Тест()\nКонецПроцедуры\n', 'utf8');
    const fixedBsl = applyBomAndEolPolicy(bslLf, join(sandbox, 'Module.bsl'), null);
    assert.equal(fixedBsl.changed, true);
    assert.deepEqual(fixedBsl.buffer.subarray(0, 3), Buffer.from([0xef, 0xbb, 0xbf]));
    assert.ok(fixedBsl.buffer.toString('utf8').includes('\r\n'));
    const snap = inspectBufferEncoding(fixedBsl.buffer);
    assert.equal(snap.hadBom, true);
    assert.equal(snap.hasBom, true);
    assert.equal(snap.hadCrlf, true);
    assert.equal(snap.eol, 'crlf');

    // New 1C XML gets BOM + CRLF, non-1C XML stays untouched
    const onecXml = applyBomAndEolPolicy(Buffer.from('<?xml version="1.0"?>\n<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses"/>\n', 'utf8'), join(sandbox, 'Item.xml'), null);
    assert.equal(onecXml.changed, true);
    assert.equal(onecXml.bom, true);
    assert.equal(onecXml.crlf, true);
    const plainXml = applyBomAndEolPolicy(Buffer.from('<project><name>app</name></project>\n', 'utf8'), join(sandbox, 'pom.xml'), null);
    assert.equal(plainXml.changed, false);

    // 2. detectOnecWorkspace & fast cached probeLarge1cRootScale & evaluateSearchGuard
    const non1cDir = join(sandbox, 'plain-js');
    await mkdir(non1cDir, { recursive: true });
    await writeFile(join(non1cDir, 'index.js'), 'console.log(1);', 'utf8');
    assert.equal(detectOnecWorkspace(non1cDir, { force: true }), false);

    const cfDir = join(sandbox, 'cf');
    await mkdir(join(cfDir, 'Ext'), { recursive: true });
    await mkdir(join(cfDir, 'Catalogs'), { recursive: true });
    await writeFile(join(cfDir, 'Configuration.xml'), '<MetaDataObject><Configuration/></MetaDataObject>', 'utf8');
    assert.equal(detectOnecWorkspace(cfDir, { force: true }), true);

    const smallScale = probeLarge1cRootScale(cfDir, { force: true });
    assert.equal(smallScale.isLarge1cDump, false);
    const blockedGlob = evaluateSearchGuard('glob', { path: cfDir, pattern: '**/*' }, cfDir, { isLarge1cDump: true, configRoot: cfDir, metadataObjectCount: 1500, estimatedFiles: 12000 });
    assert.equal(blockedGlob.blocked, true);
    assert.equal(blockedGlob.block, true);
    const allowedGlobPattern = evaluateSearchGuard('glob', { path: cfDir, pattern: 'CommonModules/**/*.bsl' }, cfDir, { isLarge1cDump: true, configRoot: cfDir });
    assert.equal(allowedGlobPattern.blocked, false);
    const allowedGlobPath = evaluateSearchGuard('glob', { path: join(cfDir, 'CommonModules'), pattern: '*.bsl' }, cfDir, { isLarge1cDump: true, configRoot: cfDir });
    assert.equal(allowedGlobPath.blocked, false);
    const blockedShell = evaluateSearchGuard('pwsh', { command: 'Get-ChildItem -Recurse *.bsl' }, cfDir, { isLarge1cDump: true, configRoot: cfDir });
    assert.equal(blockedShell.blocked, true);
    const allowedShell = evaluateSearchGuard('pwsh', { command: 'Get-ChildItem CommonModules/ -Recurse *.bsl' }, cfDir, { isLarge1cDump: true, configRoot: cfDir });
    assert.equal(allowedShell.blocked, false);

    // 3. ToolLoopTracker (callHash + resultHash + checkBeforeCall)
    const loop = new ToolLoopTracker({ threshold: 3 });
    assert.equal(loop.checkBeforeCall('s1', 'read_file', { path: 'a.bsl' }), null);
    loop.recordResult('s1', 'read_file', { path: 'a.bsl' }, { isError: true, error: 'ENOENT' });
    loop.recordResult('s1', 'read_file', { path: 'a.bsl' }, { isError: true, error: 'ENOENT' });
    assert.equal(loop.checkBeforeCall('s1', 'read_file', { path: 'a.bsl' }), null);
    loop.recordResult('s1', 'read_file', { path: 'a.bsl' }, { isError: true, error: 'ENOENT' });
    const hitLoop = loop.checkBeforeCall('s1', 'read_file', { path: 'a.bsl' });
    assert.equal(hitLoop.blocked, true);
    assert.equal(hitLoop.count, 3);
    // Different result resets loop
    loop.recordResult('s1', 'read_file', { path: 'a.bsl' }, { ok: true, content: [{ text: 'found' }] });
    assert.equal(loop.checkBeforeCall('s1', 'read_file', { path: 'a.bsl' }), null);

    // 4. Post-Compact restore (compact manifest <= 3.5 KB: file paths + BSL method names + skills, no full file dump)
    const trackedFile = join(sandbox, 'Test.bsl');
    await writeFile(trackedFile, 'Процедура Восстановить()\r\n\tСекретнаяСтрокаТела = 1;\r\nКонецПроцедуры', 'utf8');
    const compact = new PostCompactTracker();
    compact.recordFile('s1', trackedFile);
    compact.recordSkill('s1', '1c-implement-feature');
    compact.markCompacted('s1');
    const restored = compact.consumeRestoreContext('s1');
    assert.match(restored, /Test\.bsl/);
    assert.match(restored, /Восстановить/);
    assert.doesNotMatch(restored, /СекретнаяСтрокаТела/, 'compact manifest must NOT dump raw file bodies');
    assert.ok(Buffer.byteLength(restored, 'utf8') <= 3500);
    assert.match(restored, /1c-implement-feature/);
    assert.equal(compact.consumeRestoreContext('s1'), '');
    assert.ok(COMPACTION_1C_DIRECTIVE.includes('UUID'));

    // 5. Support Guard: ParentConfigurations.bin modes 0 / 1 / 2 + raw-DEFLATE + strictest wins
    const uuidLocked = '11111111-2222-3333-4444-555555555555';
    const uuidEditable = '22222222-2222-3333-4444-555555555555';
    const uuidFree = '33333333-2222-3333-4444-555555555555';
    const binText = `{2,${uuidLocked}},{0,${uuidLocked}},{1,${uuidEditable}},{${uuidFree},2}`;
    const parsedModes = parseParentConfigurationsBinText(binText);
    assert.equal(parsedModes.get(uuidLocked), 0, 'strictest mode 0 must win over 2');
    assert.equal(parsedModes.get(uuidEditable), 1);
    assert.equal(parsedModes.get(uuidFree), 2);
    // Compressed raw-DEFLATE ParentConfigurations.bin
    await writeFile(join(cfDir, 'Ext', 'ParentConfigurations.bin'), deflateRawSync(Buffer.from(binText, 'utf8')));
    const parsedBin = parseParentConfigurationsBin(await readFile(join(cfDir, 'Ext', 'ParentConfigurations.bin')));
    assert.equal(parsedBin.lockedUuids.has(uuidLocked), true);
    assert.equal(parsedBin.lockedUuids.has(uuidEditable), false);

    await writeFile(join(cfDir, 'Catalogs', 'LockedItem.xml'), `<MetaDataObject><Catalog uuid="${uuidLocked}"><Name>LockedItem</Name></Catalog></MetaDataObject>`, 'utf8');
    await writeFile(join(cfDir, 'Catalogs', 'EditableItem.xml'), `<MetaDataObject><Catalog uuid="${uuidEditable}"><Name>EditableItem</Name></Catalog></MetaDataObject>`, 'utf8');
    await writeFile(join(cfDir, 'Catalogs', 'FreeItem.xml'), `<MetaDataObject><Catalog uuid="${uuidFree}"><Name>FreeItem</Name></Catalog></MetaDataObject>`, 'utf8');
    await writeFile(join(cfDir, 'Catalogs', 'LockedItemDup.xml'), `<MetaDataObject><Catalog uuid="${uuidLocked}"><Name>LockedItemDup</Name></Catalog></MetaDataObject>`, 'utf8');

    const supLocked = checkVendorSupportGuard(join(cfDir, 'Catalogs', 'LockedItem.xml'));
    assert.equal(supLocked.protected, true);
    assert.equal(supLocked.mode, 0);
    const supEditable = checkVendorSupportGuard(join(cfDir, 'Catalogs', 'EditableItem.xml'));
    assert.equal(supEditable.protected, false);
    assert.equal(supEditable.mode, 1);
    const supFree = checkVendorSupportGuard(join(cfDir, 'Catalogs', 'FreeItem.xml'));
    assert.equal(supFree.protected, false);
    assert.equal(supFree.mode, 2);

    const xmlCheck = check1cXmlSourceIntegrity(cfDir);
    assert.equal(xmlCheck.ok, false);
    assert.equal(xmlCheck.duplicates.length, 1);

    // 6. Dynamic Rule Injector: STREAM_RULE_SPECS, parseYamlInlineList, ReDoS guard, custom dirs, Form.xml steering
    assert.equal(STREAM_RULE_SPECS.length, 8);
    assert.deepEqual(parseYamlInlineList('["a, b", \'c\', d]'), ['a, b', 'c', 'd']);

    const rulesDir = join(sandbox, '.dsh', 'rules');
    await mkdir(rulesDir, { recursive: true });
    await writeFile(
      join(rulesDir, 'custom-forms.md'),
      [
        '---',
        'id: custom-forms',
        'title: Custom Form Rule',
        'paths: ["**/Ext/Form.xml"]',
        'tools: ["mcp__onec_lite__*"]',
        'keywords: ["/особый\\s+триггер/i", "/(a+)+$/"]',
        'priority: 90',
        '---',
        'Правьте Form.xml через cc-1c-skills.',
      ].join('\n'),
      'utf8',
    );
    const parsedFm = parseRuleFrontmatter(await readFile(join(rulesDir, 'custom-forms.md'), 'utf8'));
    assert.equal(parsedFm.hasFrontmatter, true);
    assert.equal(parsedFm.meta.priority, 90);
    const discovered = discoverDynamicRules({ projectRoot: sandbox });
    assert.equal(discovered.rules.length, 1);

    const engine = new StreamRulesEngine();
    const cat = engine.inspectCatalog({ projectRoot: sandbox });
    assert.equal(cat.builtinCount, 8);
    assert.equal(cat.customCount, 1);

    // Form.xml soft first-attempt steering
    const steer1 = engine.checkRawFormXmlSteering('s-form', 'edit', 'Documents/Order/Forms/Item/Ext/Form.xml');
    assert.equal(steer1?.blocked, true);
    const steer2 = engine.checkRawFormXmlSteering('s-form', 'edit', 'Documents/Order/Forms/Item/Ext/Form.xml');
    assert.equal(steer2, null);
    engine.markSkillUsed('s-form-skill', 'form-edit');
    assert.equal(engine.checkRawFormXmlSteering('s-form-skill', 'edit', 'Documents/Order/Forms/Item/Ext/Form.xml'), null);

    // Built-in RU query + async-notify-signatures prompt triggers
    const promptHits = engine.collectMatchingRules('s-prompt', {
      promptText: 'Напиши запрос 1С с временной таблицей и обработчик Новый ОписаниеОповещения("ПослеВыбора")',
      projectRoot: sandbox,
      includeBuiltin1c: true,
    });
    const hitIds = promptHits.map((r) => r.id);
    assert.ok(hitIds.includes('async-notify-signatures'));
    assert.ok(hitIds.includes('queries'));
    // Second call in same session does not duplicate
    const repeatHits = engine.collectMatchingRules('s-prompt', {
      promptText: 'Напиши запрос 1С с временной таблицей и Новый ОписаниеОповещения("ПослеВыбора")',
      projectRoot: sandbox,
      includeBuiltin1c: true,
    });
    assert.equal(repeatHits.length, 0);

    // 7. End-to-end Cordis wiring: Support Guard deny in pre-execute, Cordis post-execute accept contract,
    //    mcp__onec_lite__ & mcp__onec-lite__ triggers, frozen llm/stream prompt rules, NotifyDescription Export check
    let capturedLlm = null;
    const llmRt = {
      adapterStream(o) {
        capturedLlm = o;
        return 'ok';
      },
    };
    const ctx = makeMockCordis(llmRt);
    const guardsHandle = installOnecGuards(ctx, {
      getGuardsConfig: () => ({ bomCrlf: true, supportGuard: true, dynamicRules: true, toolLoopGuard: true, postCompactRestore: true, searchGuard: true }),
      getWorkspaceRoot: () => cfDir,
      getProjectRoot: () => sandbox,
      isOnecContextActive: () => true,
    });
    try {
      // Support Guard blocks mode=0 in pre-execute
      const denySup = await ctx.runWaterfall('tools/pre-execute', {
        sessionId: 'e2e-1',
        name: 'write',
        arguments: { path: join(cfDir, 'Catalogs', 'LockedItem.xml'), content: '<xml/>' },
      }, () => ({ kind: 'allow' }));
      assert.equal(denySup.kind, 'deny');
      assert.match(denySup.reason, /ParentConfigurations\.bin/);

      // Post-execute Cordis contract on mcp__onec_lite__get_object + NotifyDescription Export check on .bsl write
      const bslNotifyFile = join(sandbox, 'NotifySample.bsl');
      await writeFile(bslNotifyFile, [
        '&НаКлиенте',
        'Процедура Открыть()',
        '\tОповещение = Новый ОписаниеОповещения("ПослеЗакрытия", ЭтотОбъект);',
        'КонецПроцедуры',
        '&НаКлиенте',
        'Процедура ПослеЗакрытия(Результат, ДопПараметры)',
        'КонецПроцедуры',
      ].join('\r\n'), 'utf8');

      const postWriteRes = await ctx.runWaterfall('tools/post-execute', {
        sessionId: 'e2e-notify',
        name: 'write',
        arguments: { path: bslNotifyFile, content: 'x' },
      }, { isError: false }, () => ({ kind: 'accept', additionalContexts: [] }));
      assert.equal(postWriteRes.kind, 'accept');
      const notifyMsg = postWriteRes.additionalContexts.find((m) => m.source?.kind === 'plugin:open-1c-ai-kit:notify-export-check');
      assert.ok(notifyMsg, 'must warn about missing Экспорт on ОписаниеОповещения handler');
      assert.match(notifyMsg.content[0].text, /ПослеЗакрытия/);

      // mcp__onec_lite__ AND mcp__onec-lite__ tool triggers with contentHint
      const liteRes1 = await ctx.runWaterfall('tools/post-execute', {
        sessionId: 'e2e-lite-1',
        name: 'mcp__onec_lite__read_module',
        arguments: { object: 'Document.Order' },
      }, { isError: false, content: [{ text: 'НачатьТранзакцию(); БлокировкаДанных = Новый БлокировкаДанных;' }] }, () => ({ kind: 'accept' }));
      assert.ok(liteRes1.additionalContexts.some((m) => m.source?.kind === 'plugin:open-1c-ai-kit:stream-rule:transactions-and-locks'));
      assert.ok(liteRes1.additionalContexts.some((m) => m.source?.kind === 'plugin:open-1c-ai-kit:stream-rule:custom-forms'));

      const liteRes2 = await ctx.runWaterfall('tools/post-execute', {
        sessionId: 'e2e-lite-2',
        name: 'mcp__onec-lite__read_module',
        arguments: { path: 'Roles/Admin/Ext/Rights.xml' },
      }, { isError: false, content: [{ text: 'Rights.xml' }] }, () => ({ kind: 'accept' }));
      assert.ok(liteRes2.additionalContexts.some((m) => m.source?.kind === 'plugin:open-1c-ai-kit:stream-rule:access-rights-rls'));

      // Frozen llm/stream prompt rule injection
      const frozenLlm = Object.freeze({
        sessionId: 'e2e-llm',
        system: 'Base system',
        messages: Object.freeze([
          { role: 'user', content: 'Сделай запрос 1С по регистру остатков' },
          { role: 'user', source: { kind: 'plugin:open-1c-ai-kit:something' }, content: 'ignored plugin msg' },
        ]),
      });
      ctx.runLlmStream(frozenLlm, (o) => llmRt.adapterStream(o));
      assert.match(capturedLlm.system, /queries\.md/);
    } finally {
      guardsHandle.dispose();
    }

    // 8. Strict Cordis proxy: direct ctx.fs access throws, ctx.get('fs') must be used for fs/observed refresh
    const observedEvents = [];
    const strictBase = makeMockCordis(null);
    strictBase.get = (svc) => (svc === 'fs'
      ? {
          resolve: async (p) => p,
          stat: async (p) => ({ path: p, size: 42 }),
        }
      : null);
    const strictCtx = new Proxy(strictBase, {
      get(target, prop, receiver) {
        if (prop === 'fs' || prop === 'llm' || prop === 'systemPrompt') {
          throw new Error(`cannot get property "${String(prop)}" without inject`);
        }
        return Reflect.get(target, prop, receiver);
      },
    });
    const strictGuards = installOnecGuards(strictCtx, {
      getGuardsConfig: () => ({ bomCrlf: true }),
      getWorkspaceRoot: () => cfDir,
      isOnecContextActive: () => true,
    });
    try {
      const lfBsl = join(sandbox, 'StrictFsObserved.bsl');
      await writeFile(lfBsl, 'Процедура Стрикт()\nКонецПроцедуры\n', 'utf8');
      await strictBase.runWaterfall('tools/post-execute', {
        sessionId: 'strict-1',
        name: 'write',
        arguments: Object.freeze({ path: lfBsl, content: 'Процедура Стрикт()\nКонецПроцедуры\n' }),
      }, { isError: false }, () => ({ kind: 'accept' }));
      for (const ev of strictBase.emitted) {
        if (ev.eventName === 'fs/observed') observedEvents.push(ev);
      }
      assert.equal(observedEvents.length, 1, 'fs/observed must be emitted via ctx.get("fs") under strict Cordis proxy');
    } finally {
      strictGuards.dispose();
    }
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('onec-guards P-36a: validateBslSyntaxFast, normalizeBslReportedPath, parseBslAnalyzerJsonl, snippet & full-config guard', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-p36a-'));
  try {
    // 1. validateBslSyntaxFast handles multiline strings, escaped quotes, comments, parens, block mismatches
    const validWithTrickyStrings = [
      'Процедура Тест()',
      '\t// Если Истина Тогда — в комментарии',
      '\tТекст = "Если ""цитата"" Тогда',
      '\t|Для Каждого Эл Из Список Цикл',
      '\t|Конец";',
      '\tЕсли (А = 1) Тогда',
      '\t\tСообщить(Текст);',
      '\tКонецЕсли;',
      'КонецПроцедуры',
    ].join('\n');
    assert.equal(validateBslSyntaxFast(validWithTrickyStrings).ok, true);

    const brokenBsl = [
      'Процедура Сломано()',
      '\tЕсли Истина Тогда',
      '\t\tА = (1 + 2;',
      'КонецПроцедуры',
    ].join('\n');
    const badRes = validateBslSyntaxFast(brokenBsl);
    assert.equal(badRes.ok, false);
    assert.ok(badRes.errors.some((e) => e.code === 'BSL_UNCLOSED_PAREN'));
    assert.ok(badRes.errors.some((e) => e.code === 'BSL_MISMATCHED_BLOCK' || e.code === 'BSL_UNCLOSED_BLOCK'));

    // 2. NotifyDescription export helper
    const ndRes = checkNotifyDescriptionExports([
      'Оп = Новый ОписаниеОповещения("ОбработчикБезЭкспорта", ЭтотОбъект);',
      'Оп2 = New NotifyDescription("ValidExported", ThisObject);',
      'Процедура ОбработчикБезЭкспорта(Рез, Доп)',
      'КонецПроцедуры',
      'Процедура ValidExported(Res, Add) Export',
      'КонецПроцедуры',
    ].join('\n'));
    assert.deepEqual(ndRes.missingExport, ['ОбработчикБезЭкспорта']);

    // 3. normalizeBslReportedPath & parseBslAnalyzerJsonl
    assert.equal(normalizeBslReportedPath('\\\\?\\UNC\\srv\\share\\Mod.bsl'), '\\\\srv\\share\\Mod.bsl');
    assert.equal(normalizeBslReportedPath('\\\\?\\D:\\src\\Mod.bsl'), 'D:\\src\\Mod.bsl');

    const jsonl = [
      '{"type":"start"}',
      JSON.stringify({
        type: 'file',
        path: '\\\\?\\D:\\src\\Module.bsl',
        diagnostics: [
          { code: 'ParseError', severity: 'Error', start_line: 4, start_column: 2, message: 'Syntax error' },
        ],
      }),
      '{"type":"done"}',
    ].join('\n');
    const parsedDiags = parseBslAnalyzerJsonl(jsonl);
    assert.equal(parsedDiags.length, 1);
    assert.equal(parsedDiags[0].file, 'D:\\src\\Module.bsl');
    assert.equal(parsedDiags[0].line, 5);
    assert.equal(parsedDiags[0].code, 'ParseError');

    // 4. reconstructProspectiveBslContent
    const sampleBsl = join(sandbox, 'Mod.bsl');
    await writeFile(sampleBsl, 'Процедура А()\nКонецПроцедуры', 'utf8');
    assert.match(reconstructProspectiveBslContent('write_file', { CodeContent: 'Процедура Б()\nКонецПроцедуры' }, sampleBsl), /Процедура Б/);
    assert.match(reconstructProspectiveBslContent('edit_file', { old_string: 'А()', new_string: 'В()' }, sampleBsl), /Процедура В/);

    // 5. checkBslOrQuerySnippet with mocked execRunner & sessionToggles skip
    const skippedSnippet = await checkBslOrQuerySnippet('ВЫБРАТЬ 1', { sessionToggles: { rustBslEnabled: false } });
    assert.equal(skippedSnippet.ok, true);
    assert.equal(skippedSnippet.skipped, true);

    const snipRes = await checkBslOrQuerySnippet('ВЫБРАТЬ 1 КАК Поле', {
      bslAnalyzerExe: 'mock-bsl-analyzer',
      execRunner: async () => ({
        stdout: JSON.stringify({
          type: 'file',
          path: 'Snippet.bsl',
          diagnostics: [
            { code: 'CodeOutOfRegion', severity: 'Info', start_line: 9, message: 'noise' },
            { code: 'UnknownQueryFunction', severity: 'Error', start_line: 9, message: 'bad func' },
          ],
        }),
      }),
    });
    assert.equal(snipRes.mode, 'query');
    assert.equal(snipRes.ok, false);
    assert.equal(snipRes.errorsCount, 1);
    assert.equal(snipRes.errors[0].line, 1);
    assert.equal(snipRes.errors[0].code, 'UnknownQueryFunction');

    // 6. checkBslPathWithRustAnalyzer: full-config scan guard (>200 in main config, >600 anywhere)
    const mainCfgDir = join(sandbox, 'main-cf');
    await mkdir(join(mainCfgDir, 'CommonModules'), { recursive: true });
    await writeFile(join(mainCfgDir, 'Configuration.xml'), '<MetaDataObject><Configuration/></MetaDataObject>', 'utf8');
    for (let i = 0; i < 205; i += 1) {
      await writeFile(join(mainCfgDir, 'CommonModules', `M${i}.bsl`), 'Процедура Т()\nКонецПроцедуры\n', 'utf8');
    }
    const blockedMain = await checkBslPathWithRustAnalyzer(mainCfgDir, { bslAnalyzerExe: 'mock' });
    assert.equal(blockedMain.ok, false);
    assert.equal(blockedMain.blocked, true);
    assert.equal(blockedMain.checkLevel, 'blocked_full_config');
    assert.equal(blockedMain.bslCheckDegraded, false);

    // With allowFullConfig: true and missing binary -> honest degraded syntax_only fallback
    const allowedMain = await checkBslPathWithRustAnalyzer(mainCfgDir, { allowFullConfig: true, bslAnalyzerExe: '' });
    assert.equal(allowedMain.ok, true);
    assert.equal(allowedMain.checkLevel, 'syntax_only');
    assert.equal(allowedMain.bslCheckDegraded, true);
    assert.equal(allowedMain.fallbackReason, 'binary_missing');

    // >600 files even in CFE extension is blocked unless allowFullConfig: true
    const hugeCfeDir = join(sandbox, 'huge-cfe');
    await mkdir(join(hugeCfeDir, 'CommonModules'), { recursive: true });
    await writeFile(join(hugeCfeDir, 'Configuration.xml'), '<MetaDataObject><Configuration><Properties><ConfigurationExtensionPurpose>Customization</ConfigurationExtensionPurpose></Properties></Configuration></MetaDataObject>', 'utf8');
    for (let i = 0; i < 601; i += 1) {
      await writeFile(join(hugeCfeDir, 'CommonModules', `E${i}.bsl`), '// ok\n', 'utf8');
    }
    const blockedHuge = await checkBslPathWithRustAnalyzer(hugeCfeDir, { bslAnalyzerExe: 'mock' });
    assert.equal(blockedHuge.blocked, true);
    assert.equal(blockedHuge.checkLevel, 'blocked_full_config');

    // Session toggle skip on path check
    const skippedPath = await checkBslPathWithRustAnalyzer(sampleBsl, { getSessionToggles: () => ({ rustBslEnabled: false }) });
    assert.equal(skippedPath.ok, true);
    assert.equal(skippedPath.skipped, true);
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('document-reader: DOCX tables/headings, XLSX workbook.xml.rels, PPTX/ODT, PDF BT..ET/TJ/UTF-16BE & isLikelyScan', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-docs-'));
  try {
    // 1. DOCX with heading + table
    const docxPath = join(sandbox, 'spec.docx');
    await writeFile(docxPath, makeMinimalZip({
      'word/document.xml': [
        '<w:document><w:body>',
        '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Раздел 1</w:t></w:r></w:p>',
        '<w:p><w:r><w:t>Привет 1С</w:t></w:r></w:p>',
        '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Поле</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Тип</w:t></w:r></w:p></w:tc></w:tr>',
        '<w:tr><w:tc><w:p><w:r><w:t>Код</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Строка</w:t></w:r></w:p></w:tc></w:tr></w:tbl>',
        '</w:body></w:document>',
      ].join(''),
    }));
    const docxRes = readOfficeOrPdfDocument(docxPath);
    assert.equal(docxRes.ok, true);
    assert.equal(docxRes.format, 'docx');
    assert.equal(docxRes.tablesCount, 1);
    assert.match(docxRes.text, /^# Раздел 1/m);
    assert.match(docxRes.text, /\| Поле \| Тип \|/);
    assert.match(docxRes.text, /\| Код \| Строка \|/);

    // 2. XLSX with workbook.xml.rels remapping rId1 -> worksheets/sheet2.xml
    const xlsxPath = join(sandbox, 'table.xlsx');
    await writeFile(xlsxPath, makeMinimalZip({
      'xl/workbook.xml': '<workbook><sheets><sheet name="Данные" sheetId="1" r:id="rId9"/></sheets></workbook>',
      'xl/_rels/workbook.xml.rels': '<Relationships><Relationship Id="rId9" Target="worksheets/sheet2.xml"/></Relationships>',
      'xl/sharedStrings.xml': '<sst><si><t>Код</t></si><si><t>Наименование</t></si></sst>',
      'xl/worksheets/sheet2.xml': '<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>001</t></is></c><c r="B2" t="inlineStr"><is><t>Товар</t></is></c></row></sheetData></worksheet>',
    }));
    const xlsxRes = readOfficeOrPdfDocument(xlsxPath);
    assert.equal(xlsxRes.ok, true);
    assert.equal(xlsxRes.format, 'xlsx');
    assert.match(xlsxRes.text, /## Лист: Данные/);
    assert.match(xlsxRes.text, /\| Код \| Наименование \|/);
    assert.match(xlsxRes.text, /\| 001 \| Товар \|/);

    // 3. PPTX & ODT
    const pptxPath = join(sandbox, 'deck.pptx');
    await writeFile(pptxPath, makeMinimalZip({
      'ppt/slides/slide2.xml': '<p:sld><a:p><a:r><a:t>Второй</a:t></a:r></a:p></p:sld>',
      'ppt/slides/slide1.xml': '<p:sld><a:p><a:r><a:t>Первый</a:t></a:r></a:p></p:sld>',
    }));
    const pptxRes = readOfficeOrPdfDocument(pptxPath);
    assert.equal(pptxRes.ok, true);
    assert.ok(pptxRes.text.indexOf('Первый') < pptxRes.text.indexOf('Второй'));

    const odtPath = join(sandbox, 'doc.odt');
    await writeFile(odtPath, makeMinimalZip({
      'content.xml': '<office:document-content><text:h>Заголовок ODT</text:h><text:p>Абзац текста</text:p></office:document-content>',
    }));
    const odtRes = readOfficeOrPdfDocument(odtPath);
    assert.equal(odtRes.ok, true);
    assert.match(odtRes.text, /Заголовок ODT\n\nАбзац текста/);

    // 4. PDF with compressed BT..ET stream, TJ array & UTF-16BE hex string
    const utf16Hello = 'FEFF041F04400438043204350442'; // "Привет"
    const pdfStreamBody = `BT (Hello \\(PDF\\) ) Tj [(World ) <${utf16Hello}>] TJ ET`;
    const compressed = deflateSync(Buffer.from(pdfStreamBody, 'latin1'));
    const pdfBuf = Buffer.concat([
      Buffer.from('%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n', 'latin1'),
      compressed,
      Buffer.from('\nendstream\nendobj\n%%EOF', 'latin1'),
    ]);
    const pdfPath = join(sandbox, 'sample.pdf');
    await writeFile(pdfPath, pdfBuf);
    const pdfRes = readOfficeOrPdfDocument(pdfPath);
    assert.equal(pdfRes.ok, true);
    assert.equal(pdfRes.format, 'pdf');
    assert.match(pdfRes.text, /Hello \(PDF\) World Привет/);

    // Scan PDF -> isLikelyScan true, neutral hint (no corporate tool names)
    const scanPdfPath = join(sandbox, 'scan.pdf');
    await writeFile(scanPdfPath, '%PDF-1.4\n%%EOF', 'latin1');
    const scanRes = readOfficeOrPdfDocument(scanPdfPath);
    assert.equal(scanRes.ok, true);
    assert.equal(scanRes.isLikelyScan, true);
    assert.ok(scanRes.hint && /OCR/i.test(scanRes.hint) && !/ocr_document/i.test(scanRes.hint));

    // Plain text format + missing file soft error
    const mdPath = join(sandbox, 'notes.md');
    await writeFile(mdPath, '# Notes\nBody', 'utf8');
    const mdRes = readOfficeOrPdfDocument(mdPath);
    assert.equal(mdRes.ok, true);
    assert.equal(mdRes.format, 'md');

    const missingRes = readOfficeOrPdfDocument(join(sandbox, 'nope.docx'));
    assert.equal(missingRes.ok, false);
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('evidence-receipt: verifiedSha256, STALE detection, overallStatus, getLatestActiveSessionId, junitPaths & taskKey', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-receipt-'));
  try {
    const sampleFile = join(sandbox, 'Code.bsl');
    await writeFile(sampleFile, '// v1', 'utf8');

    const ledger = new EvidenceLedger();
    ledger.recordModifiedFile('sess-active', sampleFile);
    // Before check -> UNVERIFIED
    const sUnverified = ledger.buildSnapshot('sess-active');
    assert.equal(sUnverified.overallStatus, 'UNVERIFIED');
    assert.equal(sUnverified.files[0].verified, false);
    assert.equal(sUnverified.files[0].stale, false);

    // Unscoped check without coveredFiles must NOT falsely verify modified files (P0-01 anti-false-PASS)
    ledger.recordCheck('sess-active', { tool: 'onec_check_bsl', ok: true, summary: 'unscoped check' });
    const sStillUnverified = ledger.buildSnapshot('sess-active');
    assert.equal(sStillUnverified.overallStatus, 'UNVERIFIED');
    assert.equal(sStillUnverified.files[0].verified, false);

    // Passing check with explicit coveredFiles binds verifiedSha256/verifiedBy/verifiedAt -> VERIFIED
    ledger.recordCheck('sess-active', {
      tool: 'onec_check_bsl',
      ok: true,
      coveredFiles: [sampleFile],
      summary: '0 errors',
    });
    const sVerified = ledger.buildSnapshot('sess-active');
    assert.equal(sVerified.overallStatus, 'VERIFIED');
    assert.equal(sVerified.files[0].verified, true);
    assert.equal(sVerified.files[0].verifiedBy, 'onec_check_bsl');
    assert.ok(sVerified.files[0].verifiedAt);

    // fallbackLatest resolves empty 'default' to 'sess-active'
    assert.equal(ledger.getLatestActiveSessionId(), 'sess-active');
    const sFallback = ledger.buildSnapshot('default', { fallbackLatest: true });
    assert.equal(sFallback.sessionId, 'sess-active');
    assert.equal(sFallback.overallStatus, 'VERIFIED');

    // Modify file on disk AFTER check -> STALE!
    await writeFile(sampleFile, '// v2 modified after check', 'utf8');
    const sStale = ledger.buildSnapshot('sess-active', { taskKey: 'TASK-42' });
    assert.equal(sStale.overallStatus, 'STALE');
    assert.equal(sStale.summary.staleFilesCount, 1);
    assert.equal(sStale.files[0].stale, true);
    assert.equal(sStale.files[0].verified, false);

    // JUnit XML from disk via junitPaths + FAILED overall status when test fails
    const junitFile = join(sandbox, 'junit.xml');
    await writeFile(
      junitFile,
      '<testsuite name="OneC"><testcase classname="Demo" name="TestOK" time="0.12"/><testcase classname="Demo" name="TestFail" time="0.2"><failure message="Assertion failed">Expected 1</failure></testcase></testsuite>',
      'utf8',
    );
    const parsedJunit = parseJunitXml(await readFile(junitFile, 'utf8'));
    assert.equal(parsedJunit.suiteName, 'OneC');
    assert.equal(parsedJunit.passed, 1);
    assert.equal(parsedJunit.failed, 1);
    assert.match(parsedJunit.cases[1].message, /Assertion failed/);
    assert.match(parsedJunit.cases[1].message, /Expected 1/);

    const sFailed = ledger.buildSnapshot('sess-active', { junitPaths: [junitFile], taskKey: 'TASK-42' });
    assert.equal(sFailed.overallStatus, 'FAILED');
    assert.equal(sFailed.junitReports.length, 1);

    const html = renderEvidenceReceiptHtml(sFailed);
    assert.match(html, /TASK-42/);
    assert.match(html, /FAILED/);
    assert.match(html, /Изменён после проверки/);
    assert.match(html, /TestOK/);

    const written = writeEvidenceReceiptHtml(sFailed, join(sandbox, 'out'));
    assert.equal(written.ok, true);
    assert.ok(written.path.endsWith('.html'));
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test('Phase 2 integration: CR Repo validation, PlatformTools, and HTTP routes', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'open1c-p2-tools-'));
  try {
    // 1. CR Repo validation blocks wildcards and prod names (returns { ok: false, error })
    const wildRes = validateCrRepoOperation({ operation: 'lock', ibPath: sandbox, objects: ['*'], repoUser: 'dev' });
    assert.equal(wildRes.ok, false);
    const prodRes = validateCrRepoOperation({ operation: 'status', ibServer: 'srv-prod', ibRef: 'db_prod' });
    assert.equal(prodRes.ok, false);
    const okCr = validateCrRepoOperation({ operation: 'status', ibPath: join(sandbox, 'dev_ib') });
    assert.equal(okCr.ok, true);

    // 2. Platform priority (8.3.27 > 8.5.x), log decoding & CheckConfig parser
    const chosen = selectPreferredPlatformEntry([
      { version: '8.5.4.2056', path: 'C:\\v85' },
      { version: '8.3.27.1500', path: 'C:\\v8327' },
      { version: '8.3.25.1257', path: 'C:\\v8325' },
    ]);
    assert.equal(chosen.version, '8.3.27.1500');
    assert.equal(decode1cLogBuffer(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('Ок', 'utf8')])), 'Ок');
    const probs = parse1cCheckConfigProblems('Документ.Заказ\n{Документ.Заказ.МодульОбъекта}(42, 5): Переменная не определена');
    assert.equal(probs.length, 1);
    assert.equal(probs[0].line, 42);

    // 3. Phase 2 HTTP routes (/guards/save, /xml/check, /receipt/generate)
    const handlers = createKitManagerHandlers({
      installBaseDir: join(sandbox, 'kit-home'),
      globalSkillsDir: join(sandbox, 'skills'),
      dshProfileDir: join(sandbox, 'dsh'),
      onecLiteStatePath: join(sandbox, 'onec_lite.json'),
      kitUiStatePath: join(sandbox, 'kit-ui-state.json'),
      standsPath: join(sandbox, 'stands.json'),
      sandboxMode: true,
    });
    try {
      const callRoute = async (urlPath, body) => {
        const res = makeRes();
        await handlers[urlPath]({
          method: 'POST',
          url: urlPath,
          [Symbol.asyncIterator]: async function* () { yield Buffer.from(JSON.stringify(body), 'utf8'); },
        }, res);
        return { status: res.out.status, json: JSON.parse(res.out.body) };
      };
      const gRes = await callRoute('/open-1c-kit/guards/save', { guards: { rejectInvalidBsl: true, piiFilterEnabled: true } });
      assert.equal(gRes.status, 200);
      assert.equal(gRes.json.guards.rejectInvalidBsl, true);
      assert.equal(gRes.json.guards.piiFilterEnabled, true);

      const xRes = await callRoute('/open-1c-kit/xml/check', { sourceDir: sandbox });
      assert.equal(xRes.status, 200);
      assert.equal(xRes.json.ok, true);

      const rRes = await callRoute('/open-1c-kit/receipt/generate', { sessionId: 'sess-1' });
      assert.equal(rRes.status, 200);
      assert.equal(rRes.json.ok, true);
    } finally {
      handlers._stopScheduler();
    }
  } finally {
    await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});
