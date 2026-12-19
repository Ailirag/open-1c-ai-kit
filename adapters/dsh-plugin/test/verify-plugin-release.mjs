#!/usr/bin/env node
/**
 * Pre-publish mechanical verification gate for `@open-1c-ai/dsh-kit-manager`.
 *
 * Zero external npm dependencies required (pure Node.js ESM).
 *
 * 7-stage gate:
 *  [1/7] Syntax Gate: `node --check` on every `.js`/`.mjs` file in `adapters/dsh-plugin/` + no merge markers.
 *  [2/7] Static Hazard Gate (`client.js`): ReferenceError hazards (undeclared PascalCase components in `h(...)`,
 *        top-level scope of `formatCrRunBadge` & `CR_ACTION_TOOLTIPS`, bare `state.`, required P0 features).
 *  [3/7] API Contract Gate (`client.js` <-> `index.js`): extracts every literal `/open-1c-kit/...` route from
 *        `client.js` and verifies each is registered in `createKitManagerHandlers()` from `index.js`.
 *  [4/7] Isolated Backend Runtime Gate: `createMockCordisCtx()` + `mkdtempSync` + `apply(ctx, { sandboxMode: true, ... })`
 *        -> verifies HTTP routes (`auth: 'required'`), guards, PII middleware, `ctx.tools` registration, and `sessionToggles` reboot lifecycle.
 *  [5/7] Slash Commands Smoke Gate: executes safe commands (`/help-1c`, `/bsl-guard status`, `/pii status`,
 *        `/1c-mode status`, `/cr-profile`, `/receipt`) and asserts non-empty text and `kind !== 'error'`.
 *  [6/7] Headless Zero-Dep Mini-React Smoke Render: `KitErrorBoundary` intentionally does NOT swallow errors!
 *  [7/7] DSH 0.3 Compatibility & P0 Regression Gate: `auth: 'required'` + fail-closed `admitHttpRequest`,
 *        `startNativeDshJob` synchronous `{ cancel, done }` contract + non-rejecting `done` + `{ callId, rootCallId }`,
 *        `toLosslessJsonValue` lossless JSON sanitization, `client.js` `credentials: 'same-origin'`,
 *        no `--threads=` on `ibcmd` 8.3.x `import`/`check`, and `package.json` `files` parity.
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const PLUGIN_DIR = resolve(__dirname, '..');

const EXCLUDED_DIRS = new Set([
  'node_modules',
  '.git',
  '.tmp',
  'dist',
  'build',
  'test-results',
]);

const ALL_TABS = ['work', 'team', 'env'];

function collectScriptFiles(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (EXCLUDED_DIRS.has(entry.name)) continue;
      collectScriptFiles(join(dir, entry.name), out);
    } else if (entry.isFile() && (entry.name.endsWith('.js') || entry.name.endsWith('.mjs'))) {
      out.push(join(dir, entry.name));
    }
  }
  return out;
}

/**
 * Strips JS line/block comments and non-template string literal contents while preserving
 * line breaks and `${...}` expressions inside template literals so line numbers stay exact.
 */
function stripCommentsAndStrings(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  const tplStack = [];

  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];

    if (tplStack.length > 0 && tplStack[tplStack.length - 1].mode === 'tpl') {
      if (ch === '\\') {
        out += '  ';
        i += 2;
        continue;
      }
      if (ch === '`') {
        tplStack.pop();
        out += ' ';
        i += 1;
        continue;
      }
      if (ch === '$' && next === '{') {
        tplStack[tplStack.length - 1].mode = 'expr';
        tplStack[tplStack.length - 1].braceDepth = 1;
        out += '${';
        i += 2;
        continue;
      }
      out += ch === '\n' ? '\n' : ' ';
      i += 1;
      continue;
    }

    if (ch === '/' && next === '/') {
      while (i < n && src[i] !== '\n') {
        out += ' ';
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        out += src[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      if (i < n) {
        out += '  ';
        i += 2;
      }
      continue;
    }

    if (ch === '\'' || ch === '"') {
      const quote = ch;
      out += ' ';
      i += 1;
      while (i < n && src[i] !== quote) {
        if (src[i] === '\\') {
          out += src[i + 1] === '\n' ? ' \n' : '  ';
          i += 2;
        } else {
          out += src[i] === '\n' ? '\n' : ' ';
          i += 1;
        }
      }
      if (i < n) {
        out += ' ';
        i += 1;
      }
      continue;
    }

    if (ch === '`') {
      tplStack.push({ mode: 'tpl', braceDepth: 0 });
      out += ' ';
      i += 1;
      continue;
    }

    if (tplStack.length > 0 && tplStack[tplStack.length - 1].mode === 'expr') {
      if (ch === '{') {
        tplStack[tplStack.length - 1].braceDepth += 1;
      } else if (ch === '}') {
        tplStack[tplStack.length - 1].braceDepth -= 1;
        if (tplStack[tplStack.length - 1].braceDepth === 0) {
          tplStack[tplStack.length - 1].mode = 'tpl';
          out += '}';
          i += 1;
          continue;
        }
      }
    }

    out += ch;
    i += 1;
  }
  return out;
}

/**
 * Strips JS comments while preserving string/template literals and line breaks.
 */
function stripCommentsPreserveStrings(src) {
  let out = '';
  let i = 0;
  const n = src.length;

  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];

    if (ch === '/' && next === '/') {
      while (i < n && src[i] !== '\n') {
        out += ' ';
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        out += src[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      if (i < n) {
        out += '  ';
        i += 2;
      }
      continue;
    }

    if (ch === '\'' || ch === '"' || ch === '`') {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < n && src[i] !== quote) {
        if (src[i] === '\\' && i + 1 < n) {
          out += src[i] + src[i + 1];
          i += 2;
        } else {
          out += src[i];
          i += 1;
        }
      }
      if (i < n) {
        out += src[i];
        i += 1;
      }
      continue;
    }

    out += ch;
    i += 1;
  }
  return out;
}

function hasLocalStateInScope(lines, lineIdx, lookback = 25) {
  const start = Math.max(0, lineIdx - lookback);
  const windowText = lines.slice(start, lineIdx + 1).join('\n');
  if (/\b(?:const|let|var)\s+state\b/.test(windowText)) return true;
  if (/\b(?:const|let|var)\s*\{[^}]*\bstate\b[^}]*\}\s*=/.test(windowText)) return true;
  if (/(?:function\s*\w*\s*\(|=>|\basync\s*\(|\()\s*[^()\n]*\bstate\b[^()\n]*\)\s*(?:=>|\{)/.test(windowText)) {
    return true;
  }
  if (/\bstate\s*=>/.test(windowText)) return true;
  return false;
}

// ============================================================================
// [1/6] Syntax & Merge Conflict Gate
// ============================================================================
function runSyntaxGate() {
  const files = collectScriptFiles(PLUGIN_DIR).sort();
  assert.ok(files.length > 0, `No .js/.mjs files found under ${PLUGIN_DIR}`);

  const mergeIssues = [];
  for (const file of files) {
    const rel = relative(PLUGIN_DIR, file);
    const raw = readFileSync(file, 'utf8');
    const lines = raw.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      if (/^(<{7}|>{7})\s/.test(lines[i])) {
        mergeIssues.push(`${rel}:${i + 1}: merge conflict marker found`);
      }
    }
    try {
      execFileSync(process.execPath, ['--check', file], {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      const stderr = String(err?.stderr || err?.message || err).trim();
      throw new Error(`node --check failed for ${rel}:\n${stderr}`);
    }
  }
  if (mergeIssues.length > 0) {
    throw new Error(`Merge conflict markers found:\n  - ${mergeIssues.join('\n  - ')}`);
  }
  console.log(`[1/7] OK: node --check & merge-marker check passed for ${files.length} .js/.mjs files`);
}

// ============================================================================
// [2/6] Static ReferenceError Hazard Gate
// ============================================================================
function runStaticHazardGate() {
  const clientPath = join(PLUGIN_DIR, 'client.js');
  const raw = readFileSync(clientPath, 'utf8');
  const rawLines = raw.split(/\r?\n/);
  const cleaned = stripCommentsAndStrings(raw);
  const lines = cleaned.split(/\r?\n/);
  const issues = [];

  // 1. Bare `state.` / `state?.` outside callback/local scope
  for (let i = 0; i < lines.length; i += 1) {
    if (!/(?<![.\w$])state\??\./.test(lines[i])) continue;
    if (!hasLocalStateInScope(lines, i, 25)) {
      issues.push(`client.js:${i + 1}: bare "state." reference outside local scope: ${rawLines[i].trim().slice(0, 120)}`);
    }
  }

  // 2. Undeclared PascalCase React components in h(Component, ...)
  const declared = new Set(['React', 'Fragment']);
  for (const m of cleaned.matchAll(/\bfunction\s+([A-Z][A-Za-z0-9_]*)\b/g)) declared.add(m[1]);
  for (const m of cleaned.matchAll(/\bclass\s+([A-Z][A-Za-z0-9_]*)\b/g)) declared.add(m[1]);
  for (const m of cleaned.matchAll(/\b(?:const|let|var)\s+([A-Z][A-Za-z0-9_]*)\s*=/g)) declared.add(m[1]);

  for (let i = 0; i < lines.length; i += 1) {
    for (const m of lines[i].matchAll(/\bh\(\s*([A-Z][A-Za-z0-9_]*)\b(?!\s*\.)/g)) {
      const comp = m[1];
      if (!declared.has(comp)) {
        issues.push(`client.js:${i + 1}: undeclared React component "${comp}" in h(${comp}, ...)`);
      }
    }
  }

  // 3. Top-level scope check: formatCrRunBadge & CR_ACTION_TOOLTIPS must be declared before KitManagerPage and ChatKitChip
  const idxTooltips = raw.indexOf('const CR_ACTION_TOOLTIPS');
  const idxBadgeFn = raw.indexOf('function formatCrRunBadge');
  const idxMainPage = raw.indexOf('function KitManagerPage');
  const idxChatChip = raw.indexOf('function ChatKitChip');
  if (idxTooltips < 0 || idxBadgeFn < 0) {
    issues.push('client.js: missing top-level CR_ACTION_TOOLTIPS or formatCrRunBadge declaration');
  } else if (idxMainPage > 0 && (idxTooltips > idxMainPage || idxBadgeFn > idxMainPage)) {
    issues.push('client.js: CR_ACTION_TOOLTIPS and formatCrRunBadge must be declared above KitManagerPage/ChatKitChip');
  } else if (idxChatChip > 0 && (idxTooltips > idxChatChip || idxBadgeFn > idxChatChip)) {
    issues.push('client.js: CR_ACTION_TOOLTIPS and formatCrRunBadge must be declared above ChatKitChip');
  }

  // 4. Required P0 resilience checks in client.js
  if (!raw.includes('class KitErrorBoundary')) {
    issues.push('client.js: missing KitErrorBoundary class');
  }
  if (!raw.includes('body[data-ds-dark-theme] .okm')) {
    issues.push('client.js: missing DSH dark theme selector "body[data-ds-dark-theme] .okm"');
  }
  if (!raw.includes('document.hidden') || !raw.includes('visibilitychange')) {
    issues.push('client.js: missing document.hidden + visibilitychange poller pause');
  }

  if (issues.length > 0) {
    throw new Error(`Static ReferenceError hazard check failed (${issues.length} issue(s)):\n  - ${issues.join('\n  - ')}`);
  }
  console.log('[2/7] OK: static ReferenceError hazard & P0 invariant check passed for client.js');
}

// ============================================================================
// [3/6] API Contract Gate (client.js <-> index.js)
// ============================================================================
async function runApiContractGate(tmpDir) {
  const clientPath = join(PLUGIN_DIR, 'client.js');
  const clientClean = stripCommentsPreserveStrings(readFileSync(clientPath, 'utf8'));
  const clientLines = clientClean.split(/\r?\n/);

  const clientRoutes = new Map(); // route -> first line number
  for (let i = 0; i < clientLines.length; i += 1) {
    for (const m of clientLines[i].matchAll(/(\/open-1c-kit\/[a-z0-9/_-]+)/gi)) {
      const route = m[1].replace(/\/+$/, '');
      if (!clientRoutes.has(route)) {
        clientRoutes.set(route, i + 1);
      }
    }
  }
  assert.ok(clientRoutes.size > 0, 'API contract check found 0 literal /open-1c-kit/* routes in client.js');

  const indexUrl = pathToFileURL(join(PLUGIN_DIR, 'index.js')).href;
  const { createKitManagerHandlers } = await import(indexUrl);
  assert.equal(typeof createKitManagerHandlers, 'function', 'index.js must export createKitManagerHandlers');

  const handlers = createKitManagerHandlers({
    sandboxMode: true,
    onecLiteStatePath: join(tmpDir, 'contract-onec-lite.json'),
    kitUiStatePath: join(tmpDir, 'contract-ui-state.json'),
    standsPath: join(tmpDir, 'contract-stands.json'),
    defaultInstallBase: join(tmpDir, 'contract-home'),
    programRoots: [join(tmpDir, 'no-1c')],
    execRunner: async () => ({ stdout: '{}', stderr: '' }),
  });

  try {
    const registeredRoutes = new Set(
      Object.entries(handlers)
        .filter(([k, v]) => k.startsWith('/open-1c-kit/') && typeof v === 'function')
        .map(([k]) => k),
    );
    assert.ok(registeredRoutes.size > 0, 'createKitManagerHandlers() registered 0 /open-1c-kit/* routes');

    const missing = [];
    for (const [route, lineNo] of [...clientRoutes.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      if (!registeredRoutes.has(route)) {
        missing.push(`"${route}" (called at client.js:${lineNo})`);
      }
    }

    if (missing.length > 0) {
      throw new Error(
        `API contract check failed: ${missing.length} route(s) called by client.js are NOT registered in index.js:\n  - ${missing.join('\n  - ')}`,
      );
    }

    console.log(
      `[3/7] OK: API contract check passed (${clientRoutes.size} client.js routes verified against ${registeredRoutes.size} index.js handlers)`,
    );
  } finally {
    handlers._stopScheduler?.();
  }
}

// ============================================================================
// Mock Cordis Context (Strict Proxy) + HTTP Helper
// ============================================================================
const CORDIS_KNOWN_SERVICES = new Set([
  'webServer',
  'tools',
  'commands',
  'systemPrompt',
  'jobs',
  'agents',
  'fs',
  'llm',
  'session',
  'connection',
  'settings',
  'agentPresets',
  'slots',
]);

function normalizeInjectList(rawInject) {
  if (Array.isArray(rawInject)) return rawInject.filter((s) => typeof s === 'string' && s);
  if (rawInject && typeof rawInject === 'object') {
    const req = Array.isArray(rawInject.required) ? rawInject.required : [];
    const opt = Array.isArray(rawInject.optional) ? rawInject.optional : [];
    return [...req, ...opt].filter((s) => typeof s === 'string' && s);
  }
  return [];
}

function createMockCordisCtx(declaredInject = []) {
  const cleanups = [];
  const tools = new Map();
  const routes = new Map();
  const commands = new Map();
  const events = new Map();
  const systemPrompts = [];
  const systemPromptSections = [];
  const agentPresets = new Map();

  const services = {
    systemPrompt: {
      context(fn) {
        systemPrompts.push(fn);
        return () => {};
      },
      section(def) {
        systemPromptSections.push(def);
        return () => {
          const idx = systemPromptSections.indexOf(def);
          if (idx >= 0) systemPromptSections.splice(idx, 1);
        };
      },
    },
    agentPresets: {
      register(preset) {
        if (!preset || !preset.id) throw new Error('agentPresets.register requires preset.id');
        agentPresets.set(preset.id, preset);
        return () => {
          agentPresets.delete(preset.id);
        };
      },
      get(id) {
        return agentPresets.get(id) || null;
      },
      has(id) {
        return agentPresets.has(id);
      },
      list() {
        return [...agentPresets.values()];
      },
    },
    tools: {
      register(spec) {
        tools.set(spec.name, spec);
        return () => {
          tools.delete(spec.name);
        };
      },
    },
    commands: {
      register(def) {
        commands.set(def.name, def);
        return () => {
          commands.delete(def.name);
        };
      },
    },
    webServer: {
      register(route) {
        routes.set(route.path, route);
        return () => {
          routes.delete(route.path);
        };
      },
    },
    fs: {
      observe() {},
    },
  };

  function makeScopedProxy(allowedSet) {
    const core = {
      effect(fn) {
        const cleanup = fn();
        if (typeof cleanup === 'function') cleanups.push(cleanup);
        return cleanup;
      },
      inject(depSpec, fn) {
        const reqList = Array.isArray(depSpec)
          ? depSpec
          : (depSpec && typeof depSpec === 'object' && Array.isArray(depSpec.required) ? depSpec.required : []);
        const optList = depSpec && typeof depSpec === 'object' && Array.isArray(depSpec.optional) ? depSpec.optional : [];
        if (reqList.every((s) => Boolean(services[s]))) {
          const nextAllowed = new Set([...allowedSet, ...reqList, ...optList]);
          return fn(makeScopedProxy(nextAllowed));
        }
        return undefined;
      },
      get(serviceName) {
        return services[serviceName] || null;
      },
      on(eventName, handler) {
        if (!events.has(eventName)) events.set(eventName, new Set());
        events.get(eventName).add(handler);
        const off = () => events.get(eventName)?.delete(handler);
        cleanups.push(off);
        return off;
      },
      emit(eventName, ...args) {
        const handlers = events.get(eventName);
        if (!handlers) return;
        for (const fn of [...handlers]) {
          fn(...args);
        }
      },
      logger: {
        info() {},
        warn() {},
        error() {},
        debug() {},
      },
    };

    return new Proxy(core, {
      get(target, prop, receiver) {
        if (typeof prop === 'string' && CORDIS_KNOWN_SERVICES.has(prop)) {
          if (!allowedSet.has(prop)) {
            throw new Error(`cannot get property "${prop}" without inject`);
          }
          return services[prop];
        }
        return Reflect.get(target, prop, receiver);
      },
    });
  }

  const ctx = makeScopedProxy(new Set(normalizeInjectList(declaredInject)));

  const dispose = () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      try {
        const res = fn?.();
        if (res && typeof res.catch === 'function') res.catch(() => {});
      } catch {
        // ignore cleanup errors
      }
    }
  };

  return { ctx, tools, routes, commands, events, systemPrompts, systemPromptSections, agentPresets, dispose };
}

async function invokeRoute(routesMap, method, path, bodyObj = null) {
  const basePath = path.split('?')[0];
  const entry = routesMap.get(basePath);
  assert.ok(entry && typeof entry.handler === 'function', `Route "${basePath}" is not registered`);
  const payload = bodyObj === null ? '' : JSON.stringify(bodyObj);
  const req = Readable.from(payload ? [payload] : []);
  req.method = method;
  req.url = path;
  const out = { status: 0, headers: {}, body: '' };
  const res = {
    writeHead(status, headers) {
      out.status = status;
      out.headers = headers || {};
    },
    end(text) {
      out.body = String(text || '');
    },
  };
  await entry.handler(req, res);
  let json = null;
  try {
    json = out.body ? JSON.parse(out.body) : null;
  } catch {
    json = null;
  }
  return { status: out.status, json, raw: out.body };
}

// ============================================================================
// [4/6] Isolated Backend Runtime Gate + [5/6] Slash Commands Smoke Gate
// ============================================================================
async function runBackendAndSlashGates(tmpDir) {
  const indexUrl = pathToFileURL(join(PLUGIN_DIR, 'index.js')).href;
  const pluginMod = await import(indexUrl);
  const { apply } = pluginMod;
  const pluginInject = pluginMod.inject || [];
  assert.equal(typeof apply, 'function', 'index.js must export apply(ctx, config)');
  assert.ok(
    normalizeInjectList(pluginInject).includes('webServer'),
    'index.js must export inject including "webServer"',
  );

  const bootConfig = {
    sandboxMode: true,
    onecLiteStatePath: join(tmpDir, 'onec-lite', 'config.json'),
    kitUiStatePath: join(tmpDir, 'kit-ui-state.json'),
    standsPath: join(tmpDir, 'stands.json'),
    defaultInstallBase: join(tmpDir, 'home'),
    programRoots: [join(tmpDir, 'no-1c')],
    execRunner: async (_cmd, args = []) => {
      if (args.includes('doctor')) {
        return {
          stdout: JSON.stringify({
            tools: { uv: { ok: true }, git: { ok: true }, rg: { ok: true }, 'onec-lite': { ok: true }, 'onec-bsl-mcp': { ok: true } },
            repositories: { open_1c_ai_kit: { exists: true, branch: 'main', sha: '1234567' } },
            clients: { dsh: { profilePatched: true, pluginInstalled: true } },
          }),
          stderr: '',
        };
      }
      return { stdout: '{"ok":true}', stderr: '' };
    },
  };

  // --- Boot #1: strict Cordis Proxy, routes, guards, tools, agentPresets, systemPrompt, sessionToggles ---
  const host1 = createMockCordisCtx(pluginInject);
  assert.throws(
    () => host1.ctx.fs,
    /cannot get property "fs" without inject/,
    'Strict Cordis Proxy must throw on direct access to non-injected service (fs)',
  );
  assert.throws(
    () => host1.ctx.agentPresets,
    /cannot get property "agentPresets" without inject/,
    'Strict Cordis Proxy must throw on direct access to non-injected service (agentPresets)',
  );
  try {
    await apply(host1.ctx, bootConfig);

    // Verify routes, systemPrompt, & guard hooks
    assert.ok(host1.routes.size >= 30, `Expected >= 30 HTTP routes, got ${host1.routes.size}`);
    assert.ok(host1.events.has('llm/stream'), 'Expected llm/stream middleware (guards / PII) to be attached');
    assert.ok(host1.systemPrompts.length > 0, 'Expected ctx.systemPrompt.context to be registered via inject/get');

    // Enable 1C context always so all managed 1C tools and role presets are registered
    const scopeRes = await invokeRoute(host1.routes, 'POST', '/open-1c-kit/scope', { onecContextMode: 'always' });
    assert.equal(scopeRes.status, 200, `POST /open-1c-kit/scope failed: ${scopeRes.raw}`);
    assert.equal(scopeRes.json?.ok, true);

    // Check all 13 required tools registered
    const requiredTools = [
      'onec_read_document',
      'onec_check_xml_integrity',
      'onec_parse_check_log',
      'onec_build_artifact',
      'onec_check_bsl',
      'onec_kit_help',
      'onec_kit_configure',
      'onec_cr_repo_ops',
      'onec_cr_sandbox_sync',
      'onec_source_snapshot',
      'onec_git_build',
      'onec_run_tests',
      'onec_run_vanessa',
    ];
    for (const toolName of requiredTools) {
      assert.ok(host1.tools.has(toolName), `Expected tool "${toolName}" to be registered`);
    }
    assert.ok(
      host1.systemPromptSections.some((s) => s && s.name === 'open-1c:1c-code-links' && s.order === 9050 && s.interpolate === false),
      'Expected static systemPrompt.section "open-1c:1c-code-links" (order 9050, interpolate: false) to be registered',
    );

    // Check all 6 native DSH role presets registered in ctx.agentPresets with valid @deepseek-ai/dsh-persona prefix
    const expectedPresetIds = [
      'open-1c-business-analyst',
      'open-1c-system-analyst',
      'open-1c-architect',
      'open-1c-developer',
      'open-1c-reviewer',
      'open-1c-qa',
    ];
    for (const presetId of expectedPresetIds) {
      const preset = host1.agentPresets.get(presetId);
      assert.ok(preset, `Expected role preset "${presetId}" to be registered in ctx.agentPresets`);
      assert.ok(Array.isArray(preset.plugins) && preset.plugins.length > 0, `Preset "${presetId}" must declare plugins[]`);
      const persona = preset.plugins.find((p) => p && p.name === '@deepseek-ai/dsh-persona');
      const prefix = String(persona?.config?.prefix || '');
      assert.ok(
        prefix.trim().length >= 200,
        `Preset "${presetId}" @deepseek-ai/dsh-persona prefix too short (${prefix.trim().length} chars)`,
      );
      assert.match(
        prefix,
        /\b(?:onec_lite|onec_check_bsl|onec_read_document|onec_kit_help|onec_stand|onec_bsl)\b/,
        `Preset "${presetId}" @deepseek-ai/dsh-persona prefix must mention 1C tools`,
      );
    }

    // Verify ctx.systemPrompt.context includes the map of all 9 onec_* tools
    const renderedPrompts = [];
    for (const provider of host1.systemPrompts) {
      const res = await provider({
        sessionId: 'verify-sp-session',
        session: { id: 'verify-sp-session', cwd: tmpDir },
        agent: { session: { id: 'verify-sp-session', cwd: tmpDir } },
        cwd: tmpDir,
      });
      if (typeof res === 'string' && res.trim()) renderedPrompts.push(res);
      else if (Array.isArray(res)) renderedPrompts.push(res.filter(Boolean).join('\n'));
    }
    const combinedSystemPrompt = renderedPrompts.join('\n');
    for (const toolName of requiredTools) {
      assert.ok(
        combinedSystemPrompt.includes(toolName),
        `ctx.systemPrompt.context must include tool "${toolName}" in the 1C tools map`,
      );
    }

    // Initial sessionToggles must be true
    const st1 = await invokeRoute(host1.routes, 'GET', '/open-1c-kit/status');
    assert.equal(st1.status, 200);
    assert.equal(st1.json?.sessionToggles?.rustBslEnabled, true, 'Initial sessionToggles.rustBslEnabled must be true');

    // Disable rustBslEnabled for this session
    const togRes = await invokeRoute(host1.routes, 'POST', '/open-1c-kit/session-toggles', {
      rustBslEnabled: false,
      externalLintEnabled: false,
    });
    assert.equal(togRes.status, 200);
    assert.equal(togRes.json?.ok, true);
    assert.equal(togRes.json?.sessionToggles?.rustBslEnabled, false);

    // Verify onec_check_bsl skips when rustBslEnabled === false
    const bslTool = host1.tools.get('onec_check_bsl');
    const bslRes = await bslTool.execute({ code: 'Процедура Тест() КонецПроцедуры' });
    assert.equal(bslRes?.ok, true, `onec_check_bsl must return ok: true when disabled, got ${JSON.stringify(bslRes)}`);
    assert.equal(bslRes?.skipped, true, `onec_check_bsl must return skipped: true when disabled, got ${JSON.stringify(bslRes)}`);
  } finally {
    host1.dispose();
  }

  // --- Boot #2 on same tmpDir: verify sessionToggles reset to true + Slash Commands smoke ---
  const host2 = createMockCordisCtx(pluginInject);
  let baselineStatus = null;
  const slashSmokeCases = [
    { label: '/help-1c', name: 'help-1c', rawInput: '' },
    { label: '/bsl-guard status', name: 'bsl-guard', rawInput: 'status' },
    { label: '/pii status', name: 'pii', rawInput: 'status' },
    { label: '/1c-mode status', name: '1c-mode', rawInput: 'status' },
    { label: '/cr-profile', name: 'cr-profile', rawInput: '' },
    { label: '/receipt', name: 'receipt', rawInput: '' },
  ];
  const slashSummary = [];

  try {
    await apply(host2.ctx, bootConfig);

    const st2 = await invokeRoute(host2.routes, 'GET', '/open-1c-kit/status');
    assert.equal(st2.status, 200);
    baselineStatus = st2.json;
    assert.equal(
      baselineStatus?.sessionToggles?.rustBslEnabled,
      true,
      'sessionToggles.rustBslEnabled must reset to true on fresh boot (must not persist to disk)',
    );
    console.log(
      `[4/7] OK: isolated backend runtime gate passed (${host2.routes.size} routes, ${host2.tools.size} tools, ${host2.agentPresets.size} role presets, systemPrompt tools map & sessionToggles reboot reset verified)`,
    );

    assert.ok(
      host2.commands.size >= slashSmokeCases.length,
      `Expected at least ${slashSmokeCases.length} registered slash commands, got ${host2.commands.size}`,
    );

    for (const tc of slashSmokeCases) {
      const cmd = host2.commands.get(tc.name);
      const fn = cmd && (typeof cmd.handler === 'function' ? cmd.handler : cmd.execute);
      assert.ok(typeof fn === 'function', `Slash command "${tc.label}" was not registered during apply()`);
      let res;
      try {
        res = await fn({
          rawInput: tc.rawInput,
          args: tc.rawInput,
          session: { id: 'verify-slash-session' },
          agent: { session: { id: 'verify-slash-session' } },
        });
      } catch (err) {
        throw new Error(`Slash command "${tc.label}" threw an error: ${err?.stack || err}`);
      }
      const text = typeof res === 'string' ? res : String(res?.text || '');
      assert.ok(text.trim().length > 0, `Slash command "${tc.label}" returned empty text: ${JSON.stringify(res)}`);
      if (res && typeof res === 'object') {
        assert.notEqual(res.kind, 'error', `Slash command "${tc.label}" returned kind="error": ${text}`);
      }
      slashSummary.push(`${tc.label}(${text.trim().length}ch)`);
    }
    console.log(`[5/7] OK: slash commands smoke gate passed (${host2.commands.size} registered; verified ${slashSummary.join(', ')})`);
  } finally {
    host2.dispose();
  }

  return baselineStatus;
}

// ============================================================================
// [6/6] Headless Zero-Dep Mini-React Smoke Render
// ============================================================================
function createMiniReactRuntime() {
  const Fragment = Symbol.for('react.fragment');
  const hookStore = new Map();
  let currentInstanceKey = null;
  let hookCursor = 0;
  let pendingEffects = [];
  let stateChangeCount = 0;

  function getHooks(key) {
    let rec = hookStore.get(key);
    if (!rec) {
      rec = { slots: [], cleanups: [] };
      hookStore.set(key, rec);
    }
    return rec;
  }

  class Component {
    constructor(props) {
      this.props = props;
      this.state = {};
    }
    setState(partial) {
      const next = typeof partial === 'function' ? partial(this.state, this.props) : partial;
      this.state = { ...this.state, ...(next || {}) };
      stateChangeCount += 1;
    }
  }

  function createElement(type, props, ...children) {
    const flatChildren = children.length === 0 ? undefined : (children.length === 1 ? children[0] : children);
    return {
      $$typeof: Symbol.for('react.element'),
      type,
      props: { ...(props || {}), ...(flatChildren !== undefined ? { children: flatChildren } : {}) },
    };
  }

  function useState(initial) {
    const key = currentInstanceKey;
    const idx = hookCursor++;
    const rec = getHooks(key);
    if (rec.slots.length <= idx) {
      rec.slots[idx] = typeof initial === 'function' ? initial() : initial;
    }
    const setState = (next) => {
      const cur = rec.slots[idx];
      const resolved = typeof next === 'function' ? next(cur) : next;
      if (!Object.is(cur, resolved)) {
        rec.slots[idx] = resolved;
        stateChangeCount += 1;
      }
    };
    return [rec.slots[idx], setState];
  }

  function useRef(initial) {
    const key = currentInstanceKey;
    const idx = hookCursor++;
    const rec = getHooks(key);
    if (rec.slots.length <= idx) {
      rec.slots[idx] = { current: initial };
    }
    return rec.slots[idx];
  }

  function depsChanged(prev, next) {
    if (!prev || !next) return true;
    if (prev.length !== next.length) return true;
    for (let i = 0; i < prev.length; i += 1) {
      if (!Object.is(prev[i], next[i])) return true;
    }
    return false;
  }

  function useCallback(fn, deps) {
    const key = currentInstanceKey;
    const idx = hookCursor++;
    const rec = getHooks(key);
    const prev = rec.slots[idx];
    if (!prev || depsChanged(prev.deps, deps)) {
      rec.slots[idx] = { fn, deps };
    }
    return rec.slots[idx].fn;
  }

  function useEffect(effectFn, deps) {
    const key = currentInstanceKey;
    const idx = hookCursor++;
    const rec = getHooks(key);
    const prev = rec.slots[idx];
    if (!prev || depsChanged(prev.deps, deps)) {
      rec.slots[idx] = { deps, cleanup: prev?.cleanup || null };
      pendingEffects.push({ rec, idx, effectFn });
    }
  }

  function renderNode(node, path = 'root') {
    if (node === null || node === undefined || typeof node === 'boolean') return null;
    if (typeof node === 'string' || typeof node === 'number') return String(node);
    if (Array.isArray(node)) {
      return node.map((child, i) => renderNode(child, `${path}[${i}]`));
    }
    if (typeof node !== 'object' || !node.type) return null;

    const { type, props = {} } = node;

    if (type === Fragment) {
      return renderNode(props.children, `${path}.frag`);
    }

    if (typeof type === 'string') {
      return {
        tag: type,
        props,
        children: renderNode(props.children, `${path}.${type}`),
      };
    }

    if (typeof type === 'function') {
      const compName = type.name || 'Anonymous';
      const instKey = `${path}/${compName}${props.key !== undefined ? `#${props.key}` : ''}`;

      // Class component (including KitErrorBoundary): intentionally do NOT catch errors!
      if (type.prototype && typeof type.prototype.render === 'function') {
        const inst = new type(props);
        const rendered = inst.render();
        return renderNode(rendered, instKey);
      }

      const prevKey = currentInstanceKey;
      const prevCursor = hookCursor;
      currentInstanceKey = instKey;
      hookCursor = 0;
      let rendered;
      try {
        rendered = type(props);
      } finally {
        currentInstanceKey = prevKey;
        hookCursor = prevCursor;
      }
      return renderNode(rendered, instKey);
    }

    return null;
  }

  async function flushEffects() {
    const batch = pendingEffects;
    pendingEffects = [];
    for (const item of batch) {
      if (typeof item.rec.slots[item.idx]?.cleanup === 'function') {
        try { item.rec.slots[item.idx].cleanup(); } catch { /* ignore */ }
      }
      const cleanup = item.effectFn();
      if (typeof cleanup === 'function') {
        item.rec.slots[item.idx].cleanup = cleanup;
      }
    }
    for (let i = 0; i < 12; i += 1) {
      await Promise.resolve();
    }
  }

  function cleanupAllEffects() {
    for (const rec of hookStore.values()) {
      for (const slot of rec.slots) {
        if (slot && typeof slot.cleanup === 'function') {
          try { slot.cleanup(); } catch { /* ignore */ }
        }
      }
    }
    hookStore.clear();
    pendingEffects = [];
  }

  async function renderAndSettle(elementFactory, rootPath, maxPasses = 5) {
    let tree = null;
    for (let pass = 0; pass < maxPasses; pass += 1) {
      const before = stateChangeCount;
      tree = renderNode(elementFactory(), rootPath);
      await flushEffects();
      if (stateChangeCount === before && pendingEffects.length === 0) {
        break;
      }
    }
    return tree;
  }

  return {
    React: {
      Component,
      Fragment,
      createElement,
      useState,
      useEffect,
      useCallback,
      useRef,
    },
    renderNode,
    renderAndSettle,
    cleanupAllEffects,
  };
}

function collectNodes(tree, predicate, out = []) {
  if (!tree) return out;
  if (Array.isArray(tree)) {
    for (const item of tree) collectNodes(item, predicate, out);
    return out;
  }
  if (typeof tree === 'object') {
    if (predicate(tree)) out.push(tree);
    if (tree.children) collectNodes(tree.children, predicate, out);
  }
  return out;
}

function collectText(tree, out = []) {
  if (tree === null || tree === undefined || typeof tree === 'boolean') return out;
  if (typeof tree === 'string' || typeof tree === 'number') {
    out.push(String(tree));
    return out;
  }
  if (Array.isArray(tree)) {
    for (const item of tree) collectText(item, out);
    return out;
  }
  if (typeof tree === 'object' && tree.children !== undefined) {
    collectText(tree.children, out);
  }
  return out;
}

function buildPopulatedStatusPayload(baselineStatus) {
  const nowIso = new Date().toISOString();
  const activeCrProfileId = 'cr-ut-dev';
  const activeJob = {
    jobId: 'cr-job-smoke-1',
    profileId: activeCrProfileId,
    operation: 'sync_and_apply',
    inProgress: true,
    status: 'running',
    stageLabel: 'Экспорт XML из Базы А (ibcmd --sync)',
    summary: 'Синхронизация контура А → XML → Б',
    lastLog: 'Exporting Catalogs.Номенклатура (128 files)...',
  };

  return {
    ...(baselineStatus || {}),
    ok: true,
    pluginVersion: baselineStatus?.pluginVersion || '0.5.1',
    sandboxMode: true,
    roles: baselineStatus?.roles || {
      developer: { title: 'Разработчик 1С', description: 'Код BSL, CFE, отладка', skills: ['1c-implement-feature'], cc1cSkills: true },
      reviewer: { title: 'Ревьюер 1С', description: 'Аудит кода и CFE', skills: ['1c-code-review'] },
    },
    uiState: {
      ...(baselineStatus?.uiState || {}),
      roles: ['developer', 'reviewer'],
      projectRoot: 'C:\\Work\\1C\\UT_Demo',
      oneCLiteMode: 'local_stdio',
      bslEngine: 'auto',
      globalRules: { standards: 'Запрещены запросы в циклах', localDir: '', repoUrl: '', branch: 'main' },
      schedule: { intervalMinutes: 60, autoPullProjects: true, autoReindexOnecLite: true, autoPullProjectRules: false, autoPullRepos: false },
    },
    guards: {
      bomCrlf: true,
      searchGuard: true,
      postCompactRestore: true,
      toolLoopGuard: true,
      supportGuard: true,
      dynamicRules: true,
      rejectInvalidBsl: true,
      piiFilterEnabled: false,
      crRepoEnabled: true,
    },
    sessionToggles: {
      rustBslEnabled: true,
      externalLintEnabled: true,
    },
    scope: {
      onecContextMode: 'auto',
      sessionOverrides: {},
      activeSessionId: 'smoke-session-1',
    },
    dynamicRulesCatalog: {
      builtinCount: 10,
      builtinIds: ['managed-forms', 'queries', 'bsl-style', 'extensions-cfe'],
      customCount: 2,
      customDirs: ['.dsh/rules'],
      customIds: ['project-naming', 'custom-rls'],
    },
    unsafeActionProtection: {
      confPath: 'C:\\Program Files\\1cv8\\conf\\conf.cfg',
      exists: true,
      activeRegex: '.*(dev|test|sandbox).*',
      managed: true,
    },
    liteState: {
      version: 2,
      active: 'ut_main',
      fts_dir: 'C:\\Users\\dev\\.onec-lite\\fts',
      platform_help: [{ version: '8.3.27.1500', path: 'C:\\Program Files\\1cv8\\8.3.27.1500\\bin' }],
      workspaces: {
        ut_main: {
          root: 'C:\\Work\\1C\\UT_Demo\\src\\cf',
          ext_roots: ['C:\\Work\\1C\\UT_Demo\\src\\cfe\\DemoExt'],
          repo: 'https://git.example.org/1c/ut-demo.git',
          branch: 'main',
        },
        buh_demo: {
          root: 'C:\\Work\\1C\\Buh_Demo\\src\\cf',
          ext_roots: [],
        },
      },
    },
    workspaceMeta: {
      ut_main: { format: 'xml', projectRoot: 'C:\\Work\\1C\\UT_Demo' },
      buh_demo: { format: 'edt', projectRoot: 'C:\\Work\\1C\\Buh_Demo' },
    },
    fts: {
      ftsDir: 'C:\\Users\\dev\\.onec-lite\\fts',
      workspaces: {
        ut_main: { exists: true, sizeMb: 42.5, building: false },
        buh_demo: { exists: false, sizeMb: 0, building: false },
      },
      orphans: { count: 1, sizeMb: 12.3 },
    },
    orphanIndexes: { count: 1, sizeMb: 12.3 },
    disk: { path: 'C:\\', freeGb: 120, totalGb: 512 },
    platforms: [
      {
        version: '8.3.27.1500',
        path: 'C:\\Program Files\\1cv8\\8.3.27.1500\\bin',
        hbkCount: 4,
        hasThickClient: true,
        hasIbcmd: true,
        hasIbsrv: true,
      },
    ],
    stands: {
      default: 'ut_file_dev',
      stands: {
        ut_file_dev: {
          kind: 'file',
          file_path: 'C:\\1C_Bases\\ut_file_dev',
          role: 'dev',
          workspace: 'ut_main',
          user: 'Admin',
          password_env: 'ONEC_STAND_DEV_PWD',
          allow_write: false,
        },
        ut_srv_test: {
          kind: 'server',
          server: '1c-dev-app.local',
          ref: 'ut_test_db',
          role: 'test',
          workspace: 'ut_main',
          auth_mode: 'windows',
          allow_write: false,
        },
      },
    },
    standEnvStatus: {
      ut_file_dev: { envName: 'ONEC_STAND_DEV_PWD', isSet: true },
    },
    projectRulesByWorkspace: {
      ut_main: { devPrefix: 'ДОР_', configVersion: 'УТ 11.5', cfeOnly: true },
    },
    connected: {
      cordisPatchExists: true,
      cordisPatchPath: 'C:\\Users\\dev\\.dsh\\profiles\\web\\cordis.patch.yml',
      installedSkillsCount: 27,
      bslServer: { installed: true, engine: 'bsl-analyzer', version: '0.1.99', path: 'C:\\tools\\bsl-analyzer.exe' },
      mcpServers: [
        { name: 'onec_lite', status: 'ready', transport: 'stdio', resolvedCommand: 'onec-lite.exe' },
        { name: 'onec_bsl', status: 'ready', transport: 'stdio', resolvedCommand: 'onec-bsl-mcp.exe' },
        { name: 'onec_stand', status: 'ready', transport: 'stdio', resolvedCommand: 'onec-stand-mcp.exe' },
      ],
    },
    doctor: {
      tools: {
        uv: { ok: true },
        git: { ok: true },
        rg: { ok: true },
        'onec-lite': { ok: true },
        'onec-bsl-mcp': { ok: true },
        'onec-stand-mcp': { ok: true },
        platform_hbk: { ok: true },
      },
      repositories: {
        open_1c_ai_kit: { exists: true, branch: 'main', sha: 'abcdef1' },
        onec_lite: { exists: true, branch: 'main', sha: '1234567' },
        cc_1c_skills: { exists: true, branch: 'main', sha: '7654321' },
      },
      clients: { dsh: { profilePatched: true, pluginInstalled: true } },
    },
    cr: {
      activeProfileId: activeCrProfileId,
      profiles: [
        {
          id: activeCrProfileId,
          name: 'УТ 11 — Dev Хранилище',
          repoHost: 'cr-server.local',
          repoPort: 1542,
          repoName: 'UT_Dev',
          repoUser: 'dev_user',
          repoPasswordEnv: 'ONEC_CR_REPO_PASSWORD',
          lockPolicy: 'early',
          workspaceDir: 'C:\\Work\\1C\\UT_Demo\\src',
          standId: 'ut_srv_test',
          ibAuthMode: 'none',
          devBaseKind: 'file',
          devBasePath: 'C:\\1C_Bases\\ut_sandbox_b',
          devBaseAuthMode: 'none',
          bindings: [
            { id: 'cf', kind: 'cf', repoName: 'UT_Dev', enabled: true },
            { id: 'cfe_demo', kind: 'cfe', extensionName: 'DemoExt', repoName: 'UT_Dev_Ext', subdir: 'src/cfe/DemoExt', enabled: true },
          ],
          slots: [
            { id: 'slot-1', name: 'Слот 1', branch: 'feat/task-1', ibPath: 'C:\\1C_Bases\\slot1' },
            { id: 'slot-2', name: 'Слот 2', branch: 'feat/task-2', ibPath: 'C:\\1C_Bases\\slot2' },
          ],
          activeSlotId: 'slot-1',
        },
        {
          id: 'cr-buh-dev',
          name: 'БП 3.0 — Dev Хранилище',
          repoHost: 'cr-server.local',
          repoPort: 1542,
          repoName: 'BUH_Dev',
          repoUser: 'dev_user',
          workspaceDir: 'C:\\Work\\1C\\Buh_Demo\\src',
          devBaseKind: 'file',
          devBasePath: 'C:\\1C_Bases\\buh_sandbox_b',
        },
      ],
      lastRuns: {
        [activeCrProfileId]: {
          sync_and_apply: { ok: true, finishedAt: nowIso, durationSec: 85, summary: 'Контур синхронизирован' },
          sync_workspace: { ok: true, finishedAt: nowIso, durationSec: 42, summary: 'XML обновлён из ХР' },
          apply_dev: { ok: true, finishedAt: nowIso, durationSec: 18, summary: 'XML применён в Базу Б' },
          check_locks: { ok: true, finishedAt: nowIso, durationSec: 12, summary: 'Блокировок нет' },
        },
      },
      activeJobs: [activeJob],
    },
  };
}

async function runClientSmokeRenderGate(baselineStatus) {
  const clientPath = join(PLUGIN_DIR, 'client.js');
  const clientSrc = readFileSync(clientPath, 'utf8');
  const populatedStatus = buildPopulatedStatusPayload(baselineStatus);

  const miniReact = createMiniReactRuntime();
  const windowListeners = new Map();
  const documentListeners = new Map();
  const activeTimers = new Set();

  const makeEventTarget = (map) => ({
    addEventListener(type, fn) {
      if (!map.has(type)) map.set(type, new Set());
      map.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      map.get(type)?.delete(fn);
    },
    dispatchEvent(ev) {
      const handlers = [...(map.get(ev?.type) || [])];
      for (const fn of handlers) fn(ev);
      return true;
    },
  });

  class MockEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.bubbles = Boolean(init.bubbles);
    }
    preventDefault() {}
  }

  class MockCustomEvent extends MockEvent {
    constructor(type, init = {}) {
      super(type, init);
      this.detail = init.detail;
    }
  }

  const headChildren = [];
  const docStub = {
    ...makeEventTarget(documentListeners),
    hidden: false,
    head: {
      appendChild(el) {
        headChildren.push(el);
        return el;
      },
    },
    body: {
      dataset: {},
      classList: { contains: () => false },
    },
    getElementById(id) {
      return headChildren.find((el) => el.id === id) || null;
    },
    createElement(tag) {
      return { tagName: tag.toUpperCase(), id: '', textContent: '', style: {} };
    },
  };

  let loadedModule = null;
  const winStub = {
    ...makeEventTarget(windowListeners),
    document: docStub,
    location: { origin: 'http://127.0.0.1:3000', href: 'http://127.0.0.1:3000/' },
    navigator: { clipboard: { writeText: async () => {} }, userAgent: 'verify-plugin-release' },
    CustomEvent: MockCustomEvent,
    Event: MockEvent,
    confirm: () => true,
    alert() {},
    __ModuleLoader__: {
      load(mod) {
        loadedModule = mod;
      },
    },
  };
  winStub.window = winStub;
  winStub.self = winStub;

  const mockFetch = async (rawUrl) => {
    const url = String(rawUrl || '');
    let value = { ok: true };
    if (url.includes('/open-1c-kit/status')) {
      value = structuredClone(populatedStatus);
    } else if (url.includes('/open-1c-kit/cr/jobs')) {
      value = { ok: true, jobs: structuredClone(populatedStatus.cr.activeJobs) };
    } else if (url.includes('/open-1c-kit/op-status')) {
      value = { ok: true, op: { status: 'idle', steps: [], tail: [] } };
    } else if (url.includes('/open-1c-kit/agent-preview')) {
      value = {
        ok: true,
        totalBytes: 4096,
        pct: 6,
        files: [
          { label: 'AGENTS.md', path: 'C:\\Work\\1C\\UT_Demo\\AGENTS.md', exists: true, bytes: 2048 },
        ],
      };
    } else if (url.includes('/open-1c-kit/preset/export')) {
      value = { ok: true, preset: { version: 1, roles: ['developer'] } };
    } else if (url.includes('/open-1c-kit/ibases/scan')) {
      value = { ok: true, items: [] };
    }
    return {
      ok: true,
      status: 200,
      async json() {
        return value;
      },
      async text() {
        return JSON.stringify(value);
      },
    };
  };

  const sandbox = {
    window: winStub,
    self: winStub,
    document: docStub,
    navigator: winStub.navigator,
    fetch: mockFetch,
    Event: MockEvent,
    CustomEvent: MockCustomEvent,
    URL,
    URLSearchParams,
    console,
    setTimeout(fn, ms) {
      const id = setTimeout(() => {
        activeTimers.delete(id);
        try { fn(); } catch { /* ignore */ }
      }, Math.min(Number(ms) || 0, 60000));
      id.unref?.();
      activeTimers.add(id);
      return id;
    },
    clearTimeout(id) {
      activeTimers.delete(id);
      clearTimeout(id);
    },
    setInterval() {
      return 0;
    },
    clearInterval() {},
  };

  const fakeClick = { preventDefault() {}, stopPropagation() {} };

  try {
    vm.runInNewContext(clientSrc, sandbox, { filename: clientPath });
    assert.ok(loadedModule && typeof loadedModule.factory === 'function', 'client.js did not register a module factory');

    const plugin = loadedModule.factory((dep) => {
      if (dep === 'react') return miniReact.React;
      throw new Error(`Unexpected require("${dep}") in client.js`);
    });
    assert.ok(plugin && typeof plugin.apply === 'function', 'client.js factory must return { apply(ctx) }');

    const registeredSlots = [];
    const clientCtx = {
      slots: {
        inject(_name, fn) {
          fn();
        },
        register(meta, component) {
          registeredSlots.push({ meta, component });
          return () => {};
        },
      },
    };
    plugin.apply(clientCtx);

    const mainSlot = registeredSlots.find((s) => s.meta?.name === 'main');
    assert.ok(mainSlot, 'client.js did not register "main" slot');

    // 1. Mount main KitManagerPage (wrapped in KitErrorBoundary)
    let tree = await miniReact.renderAndSettle(() => mainSlot.component({}), 'main');
    const pageRoot = collectNodes(tree, (n) => n.props?.['data-testid'] === 'kit-manager-page');
    assert.ok(pageRoot.length > 0, 'KitManagerPage failed to render root container');

    // Verify CR card + active bg job + profile switcher on work tab
    assert.ok(
      collectNodes(tree, (n) => n.props?.['data-testid'] === 'cr-sandbox-card').length > 0,
      'CR sandbox card [data-testid="cr-sandbox-card"] did not render on work tab',
    );
    assert.ok(
      collectNodes(tree, (n) => n.props?.['data-testid'] === 'cr-bg-progress').length > 0,
      'CR background progress card [data-testid="cr-bg-progress"] did not render',
    );
    assert.ok(
      collectNodes(tree, (n) => n.props?.['data-testid'] === 'cr-profile-switcher').length > 0,
      'CR 1-click profile switcher [data-testid="cr-profile-switcher"] did not render for 2 profiles',
    );

    // 2. Click all 3 tabs (work, team, env) and verify rendering
    const renderedTabs = [];
    for (const tabId of ALL_TABS) {
      const tabBtn = collectNodes(tree, (n) => n.tag === 'button' && n.props?.['data-testid'] === `tab-${tabId}`)[0];
      assert.ok(tabBtn && typeof tabBtn.props?.onClick === 'function', `Tab button [data-testid="tab-${tabId}"] not found`);
      tabBtn.props.onClick(fakeClick);
      tree = await miniReact.renderAndSettle(() => mainSlot.component({}), 'main');
      const nodeCount = collectNodes(tree, () => true).length;
      assert.ok(nodeCount > 20, `Tab "${tabId}" rendered suspiciously few nodes (${nodeCount})`);
      if (tabId === 'env') {
        assert.ok(
          collectNodes(tree, (n) => n.props?.['data-testid'] === 'toggle-session-rust-bsl').length > 0,
          'Session BSL toggle [data-testid="toggle-session-rust-bsl"] not found on env tab',
        );
        assert.ok(
          collectNodes(tree, (n) => n.props?.['data-testid'] === 'select-onec-context-mode').length > 0,
          'Scope mode selector [data-testid="select-onec-context-mode"] not found on env tab',
        );
        assert.ok(
          collectNodes(tree, (n) => n.props?.['data-testid'] === 'dynamic-rules-badge').length > 0,
          'Dynamic rules catalog badge [data-testid="dynamic-rules-badge"] not found on env tab',
        );
      }
      renderedTabs.push(`${tabId}(${nodeCount})`);
    }

    // 3. Render auxiliary slots (sidebar icon, hero chip, composer chip, shell.overlay)
    const auxSlots = registeredSlots.filter((s) => s.meta?.name !== 'main');
    for (let i = 0; i < auxSlots.length; i += 1) {
      const slot = auxSlots[i];
      await miniReact.renderAndSettle(() => slot.component({}), `aux_slot_${i}`);
    }

    // 4. Hidden / conditional branches
    const branches = [];

    // 4a. ChatKitChip popover (1C mode switcher + CR ops with badges + CR profile switcher)
    const composerSlot = registeredSlots.find((s) => s.meta?.name === 'conversation.composer.dock');
    assert.ok(composerSlot, 'client.js did not register "conversation.composer.dock" slot');
    let chipTree = await miniReact.renderAndSettle(() => composerSlot.component({ sessionId: 'smoke-session-1' }), 'chat_chip');
    const chipBtn = collectNodes(chipTree, (n) => n.tag === 'button' && n.props?.['data-testid'] === 'kit-chat-chip-composer')[0];
    assert.ok(chipBtn && typeof chipBtn.props?.onClick === 'function', 'ChatKitChip button not found');
    chipBtn.props.onClick(fakeClick);
    chipTree = await miniReact.renderAndSettle(() => composerSlot.component({ sessionId: 'smoke-session-1' }), 'chat_chip');
    const popNode = collectNodes(chipTree, (n) => n.props?.['data-testid'] === 'kit-chat-popover')[0];
    assert.ok(popNode, 'ChatKitChip popover did not open');
    assert.ok(collectNodes(popNode, (n) => n.props?.['data-testid'] === 'chat-session-mode-on').length > 0, 'Session 1C mode switcher missing in popover');
    assert.ok(collectNodes(popNode, (n) => n.props?.['data-testid'] === 'chat-cr-op-sync_and_apply').length > 0, 'CR quick action missing in popover');
    assert.ok(collectNodes(popNode, (n) => n.props?.['data-testid'] === 'chat-cr-profile-cr-ut-dev').length > 0, 'CR profile switcher missing in popover');
    branches.push(`chat-popover(${collectNodes(popNode, () => true).length})`);

    // Return to work tab for drawer tests
    const workTabBtn = collectNodes(tree, (n) => n.tag === 'button' && n.props?.['data-testid'] === 'tab-work')[0];
    workTabBtn.props.onClick(fakeClick);
    tree = await miniReact.renderAndSettle(() => mainSlot.component({}), 'main');

    // 4b. Open Project drawer
    const addProjBtn = collectNodes(tree, (n) => n.tag === 'button' && n.props?.['data-testid'] === 'btn-add-project')[0];
    assert.ok(addProjBtn, 'Add project button not found');
    addProjBtn.props.onClick(fakeClick);
    tree = await miniReact.renderAndSettle(() => mainSlot.component({}), 'main');
    assert.ok(collectNodes(tree, (n) => n.props?.['data-testid'] === 'drawer-project').length > 0, 'Project drawer did not open');
    branches.push('drawer-project');

    // Close drawer
    collectNodes(tree, (n) => n.props?.['data-testid'] === 'drawer-close')[0].props.onClick(fakeClick);
    tree = await miniReact.renderAndSettle(() => mainSlot.component({}), 'main');

    // 4c. Open Stand drawer
    const addStandBtn = collectNodes(tree, (n) => n.tag === 'button' && n.props?.['data-testid'] === 'btn-add-stand')[0];
    assert.ok(addStandBtn, 'Add stand button not found');
    addStandBtn.props.onClick(fakeClick);
    tree = await miniReact.renderAndSettle(() => mainSlot.component({}), 'main');
    assert.ok(collectNodes(tree, (n) => n.props?.['data-testid'] === 'drawer-stand').length > 0, 'Stand drawer did not open');
    branches.push('drawer-stand');
    collectNodes(tree, (n) => n.props?.['data-testid'] === 'drawer-close')[0].props.onClick(fakeClick);
    tree = await miniReact.renderAndSettle(() => mainSlot.component({}), 'main');

    // 4d. Open CR profile edit drawer (CF + CFE + slots)
    const editCrBtn = collectNodes(tree, (n) => n.tag === 'button' && n.props?.['data-testid'] === 'cr-profile-edit-cr-ut-dev')[0];
    assert.ok(editCrBtn, 'CR profile edit button [data-testid="cr-profile-edit-cr-ut-dev"] not found');
    editCrBtn.props.onClick(fakeClick);
    tree = await miniReact.renderAndSettle(() => mainSlot.component({}), 'main');
    const crDrawer = collectNodes(tree, (n) => n.props?.['data-testid'] === 'drawer-cr-profile')[0];
    assert.ok(crDrawer, 'CR profile drawer did not open');
    const crDrawerText = collectText(crDrawer).join(' ');
    assert.ok(
      crDrawerText.includes('Редактирование профиля ХР') && crDrawerText.includes('Расширения CFE'),
      'CR profile drawer did not render expected headings',
    );
    const hasDemoExt = collectNodes(crDrawer, (n) => n.tag === 'input' && n.props?.value === 'DemoExt').length > 0;
    const hasSlot1 = collectNodes(crDrawer, (n) => n.tag === 'input' && n.props?.value === 'Слот 1').length > 0;
    assert.ok(hasDemoExt && hasSlot1, 'CR profile drawer did not render populated CFE (DemoExt) and slot (Слот 1)');
    branches.push('drawer-cr-profile');
    collectNodes(tree, (n) => n.props?.['data-testid'] === 'drawer-close')[0].props.onClick(fakeClick);
    tree = await miniReact.renderAndSettle(() => mainSlot.component({}), 'main');

    // 4e. Open Agent Preview drawer
    const previewBtn = collectNodes(tree, (n) => n.tag === 'button' && n.props?.['data-testid'] === 'btn-agent-preview')[0];
    assert.ok(previewBtn, 'Agent preview button not found');
    previewBtn.props.onClick(fakeClick);
    tree = await miniReact.renderAndSettle(() => mainSlot.component({}), 'main');
    assert.ok(collectNodes(tree, (n) => n.props?.['data-testid'] === 'drawer-agent-preview').length > 0, 'Agent preview drawer did not open');
    branches.push('drawer-agent-preview');

    // Exercise visibilitychange event to confirm hidden/visible catch-up never throws
    docStub.hidden = true;
    docStub.dispatchEvent(new MockEvent('visibilitychange'));
    docStub.hidden = false;
    docStub.dispatchEvent(new MockEvent('visibilitychange'));

    console.log(
      `[6/7] OK: headless client.js smoke render passed for ${ALL_TABS.length} tabs [${renderedTabs.join(', ')}] + ${auxSlots.length} auxiliary slots + ${branches.length} branches [${branches.join(', ')}]`,
    );
  } finally {
    miniReact.cleanupAllEffects();
    for (const id of activeTimers) clearTimeout(id);
    activeTimers.clear();
  }
}

async function runDsh03CompatGate(tmpDir) {
  const indexMod = await import(pathToFileURL(join(PLUGIN_DIR, 'index.js')).href);
  const nativeJobMod = await import(pathToFileURL(join(PLUGIN_DIR, 'native-job.js')).href);
  const platformMod = await import(pathToFileURL(join(PLUGIN_DIR, 'platform-tools.js')).href);
  const sandboxMod = await import(pathToFileURL(join(PLUGIN_DIR, 'cr-sandbox-sync.js')).href);

  // 1. Every registered HTTP route must declare auth: 'required' (DSH 0.3)
  const recordedRegs = [];
  const baseHost = createMockCordisCtx(indexMod.inject || ['webServer']);
  const origRegister = baseHost.ctx.webServer.register;
  baseHost.ctx.webServer.register = (reg) => {
    recordedRegs.push(reg);
    return origRegister(reg);
  };
  indexMod.apply(baseHost.ctx, {
    sandboxMode: true,
    onecLiteStatePath: join(tmpDir, 'dsh03-lite.json'),
    kitUiStatePath: join(tmpDir, 'dsh03-ui.json'),
    standsPath: join(tmpDir, 'dsh03-stands.json'),
    dshProfileDir: join(tmpDir, 'dsh03-profile'),
    globalSkillsDir: join(tmpDir, 'dsh03-skills'),
    runner: async () => ({ stdout: '{"ok":true}', stderr: '' }),
  });
  assert.ok(recordedRegs.length >= 35, `Expected >= 35 HTTP routes, got ${recordedRegs.length}`);
  const missingAuth = recordedRegs.filter((r) => r.auth !== 'required').map((r) => r.path);
  assert.deepEqual(missingAuth, [], `HTTP routes missing auth: 'required': ${missingAuth.join(', ')}`);
  baseHost.dispose();

  // 2. admitHttpRequest must fail closed on DSH 0.2 reject/throw and accept DSH 0.3 peer
  const makeRes = () => {
    const out = { status: 0, body: '' };
    return {
      out,
      writeHead(code) { out.status = code; },
      end(data) { out.body = String(data || ''); },
    };
  };
  const rPeer = makeRes();
  assert.equal(await indexMod.admitHttpRequest({ get: () => ({ admit: () => false }) }, {}, rPeer, { id: 'p1' }), true);
  const rDeny = makeRes();
  assert.equal(await indexMod.admitHttpRequest({ get: () => ({ admit: () => false }) }, {}, rDeny, undefined), false);
  assert.equal(rDeny.out.status, 403);
  const rThrow = makeRes();
  assert.equal(await indexMod.admitHttpRequest({ get: () => ({ admit: () => { throw new Error('boom'); } }) }, {}, rThrow, undefined), false);
  assert.equal(rThrow.out.status, 403);

  // 3. startNativeDshJob matches real @deepseek-ai/dsh-jobs contract (sync { cancel, done }, never rejects)
  let capturedSpec = null;
  let capturedHandle = null;
  const mockJobsSvc = {
    start(spec) {
      capturedSpec = spec;
      capturedHandle = spec.run({ id: 'job-03' });
      return 'job-03';
    },
  };
  const started = nativeJobMod.startNativeDshJob(mockJobsSvc, {
    kind: 'onec-cr',
    label: 'Smoke Job',
    owner: 'sess-1',
    toolCallId: 'call-1',
    work: async () => { throw new Error('simulated crash'); },
  });
  assert.equal(started.id, 'job-03');
  assert.equal(started.started, true);
  assert.deepEqual(capturedSpec.toolCall, { callId: 'call-1', rootCallId: 'call-1' });
  assert.equal(typeof capturedHandle.cancel, 'function');
  assert.equal(typeof capturedHandle.done?.then, 'function');
  const outcome = await capturedHandle.done;
  assert.equal(outcome.status, 'failed');

  // 4. toLosslessJsonValue strips undefined/NaN/BigInt safely
  const sanitized = indexMod.toLosslessJsonValue({ ok: true, undef: undefined, badNum: Number.NaN, big: 42n, nested: { drop: undefined, keep: 'x' } });
  assert.deepEqual(sanitized, { ok: true, badNum: null, big: '42', nested: { keep: 'x' } });
  assert.equal('undef' in sanitized, false);

  // 5. client.js uses credentials: 'same-origin' and has no raw fetch() outside apiFetch
  const clientSrc = readFileSync(join(PLUGIN_DIR, 'client.js'), 'utf8');
  assert.ok(clientSrc.includes("credentials: 'same-origin'"), 'client.js must pass credentials: same-origin');
  const rawFetchCount = (clientSrc.match(/\bfetch\s*\(/g) || []).length;
  assert.equal(rawFetchCount, 1, `client.js must route all fetches through apiFetch (found ${rawFetchCount} raw fetch calls)`);

  // 6. ibcmd 8.3.x compatibility: no --threads= on import/check
  const epfSteps = platformMod.buildIbcmdArgsForAction({ action: 'compile_epf', dbPath: tmpDir, sourcePath: join(tmpDir, 'x.xml'), outputPath: join(tmpDir, 'x.epf') });
  assert.ok(!epfSteps.flat().some((a) => String(a).startsWith('--threads=')), 'platform-tools ibcmd must not pass --threads=');
  const impArgs = sandboxMod.buildIbcmdSandboxImportArgs({ devBasePath: tmpDir, workspaceDir: tmpDir, dataDir: tmpDir, fullImport: true });
  assert.ok(!impArgs.importArgs.some((a) => String(a).startsWith('--threads=')), 'cr-sandbox-sync ibcmd import must not pass --threads=');

  // 7. package.json files parity (all top-level *.js runtime modules listed in package.json files)
  const pkg = JSON.parse(readFileSync(join(PLUGIN_DIR, 'package.json'), 'utf8'));
  assert.equal(pkg.version, indexMod.PLUGIN_VERSION, 'package.json version must match PLUGIN_VERSION');
  const runtimeJsFiles = readdirSync(PLUGIN_DIR).filter((f) => f.endsWith('.js'));
  const missingInPkg = runtimeJsFiles.filter((f) => !pkg.files.includes(f));
  assert.deepEqual(missingInPkg, [], `Runtime JS files missing from package.json files[]: ${missingInPkg.join(', ')}`);

  console.log(`[7/7] OK: DSH 0.3 compatibility & P0 regression gate passed (${recordedRegs.length} auth:required routes, fail-closed admit, native-job, lossless JSON, 8.3.x ibcmd, ${runtimeJsFiles.length} packaged JS modules)`);
}

async function main() {
  const startedAt = Date.now();
  let tmpDir = '';
  try {
    runSyntaxGate();
    runStaticHazardGate();

    tmpDir = mkdtempSync(join(tmpdir(), 'open1c-verify-'));
    await runApiContractGate(tmpDir);
    const baselineStatus = await runBackendAndSlashGates(tmpDir);
    await runClientSmokeRenderGate(baselineStatus);
    await runDsh03CompatGate(tmpDir);

    const elapsedMs = Date.now() - startedAt;
    console.log(`[PASS] All 7 @open-1c-ai/dsh-kit-manager pre-publish verification gates passed in ${elapsedMs}ms`);
    process.exit(0);
  } catch (err) {
    console.error(`[FAIL] @open-1c-ai/dsh-kit-manager pre-publish verification failed:\n${err?.stack || err}`);
    process.exit(1);
  } finally {
    if (tmpDir) {
      try {
        rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // ignore Windows handle race
      }
    }
  }
}

await main();
