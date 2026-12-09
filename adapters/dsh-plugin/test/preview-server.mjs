// Standalone isolated preview server for @open-1c-ai/dsh-kit-manager UI + mock backend.
import http from 'node:http';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { createKitManagerHandlers } from '../index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PLUGIN_DIR = join(__dirname, '..');
const PORT = Number(process.env.PREVIEW_PORT || 18499);

const sandbox = await mkdtemp(join(tmpdir(), 'dsh-kit-preview-'));
const cfgRoot = join(sandbox, 'demo_proj', 'cf');
const cfeRoot = join(sandbox, 'demo_proj', 'cfe', 'DemoExt');
const ftsDir = join(sandbox, 'fts');
const pfDir = join(sandbox, 'pf');
const bin1c = join(pfDir, '1cv8', '8.3.27.1500', 'bin');
await mkdir(cfgRoot, { recursive: true });
await mkdir(cfeRoot, { recursive: true });
await mkdir(ftsDir, { recursive: true });
await mkdir(bin1c, { recursive: true });
await writeFile(join(cfgRoot, 'Configuration.xml'), '<MetaDataObject><Configuration/></MetaDataObject>', 'utf8');
await writeFile(join(cfeRoot, 'Configuration.xml'), '<MetaDataObject><Configuration/></MetaDataObject>', 'utf8');
await writeFile(join(ftsDir, 'demo_ut.db'), 'sqlite-preview-dummy', 'utf8');
await writeFile(join(bin1c, '1cv8_ru.hbk'), 'hbk-dummy', 'utf8');
await writeFile(join(bin1c, '1cv8.exe'), 'exe-dummy', 'utf8');

const liteStatePath = join(sandbox, 'onec-lite', 'config.json');
await mkdir(dirname(liteStatePath), { recursive: true });
await writeFile(
  liteStatePath,
  JSON.stringify(
    {
      version: 2,
      active: 'demo_ut',
      fts_dir: ftsDir,
      rg_path: 'rg.exe',
      platform_help: [{ version: '8.3.27.1500', path: bin1c }],
      workspaces: {
        demo_ut: {
          root: cfgRoot,
          ext_roots: [cfeRoot],
          bsp_roots: [],
          repo: 'https://example.invalid/demo_ut.git',
          branch: 'main',
          update_on_start: 'off',
        },
      },
    },
    null,
    2,
  ),
  'utf8',
);

const uiStatePath = join(sandbox, 'kit-ui-state.json');

const handlers = createKitManagerHandlers({
  onecLiteStatePath: liteStatePath,
  kitUiStatePath: uiStatePath,
  programRoots: [pfDir],
  rgDestDir: join(sandbox, 'bin'),
  pickerFn: async (title) => ({ ok: true, cancelled: false, path: join(sandbox, 'picked_folder'), title }),
  fetchFn: async (url) => {
    const u = String(url);
    if (u.includes('admin.json')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ active: 'demo_ut', workspaces: { demo_ut: {}, demo_buh: {} } }),
      };
    }
    if (u.includes('/ping')) {
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  },
  execRunner: async (cmd, args) => {
    if (args.includes('doctor')) {
      return {
        stdout: JSON.stringify({
          tools: {
            uv: { ok: true },
            git: { ok: true },
            rg: { ok: true },
            java: { ok: true },
            'onec-lite': { ok: true },
            'onec-bsl-mcp': { ok: true },
            'onec-stand-mcp': { ok: true },
            platform_hbk: { ok: true },
          },
          repositories: {
            open_1c_ai_kit: { exists: true, branch: 'main', sha: '48a33a2', behind: 0 },
            onec_lite: { exists: true, branch: 'main', sha: '19ab33f', behind: 0 },
            cc_1c_skills: { exists: true, branch: 'main', sha: '88cc102', behind: 1 },
          },
          clients: {
            dsh: { profilePatched: true, pluginInstalled: true },
          },
        }),
        stderr: '',
      };
    }
    return { stdout: `Mock executed: ${cmd} ${args.join(' ')}`, stderr: '' };
  },
});

const HTML_SHELL = `<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <title>1C AI Kit — Preview</title>
  <style>
    :root {
      --dsw-alias-bg-base: #181c22;
      --dsw-alias-bg-layer-1: #1e232b;
      --dsw-alias-bg-layer-2: #12151a;
      --dsw-alias-border-l1: rgba(255,255,255,0.10);
      --dsw-alias-border-l2: rgba(255,255,255,0.18);
      --dsw-alias-label-primary: #e6ebf2;
      --dsw-alias-label-secondary: #9aa4b2;
    }
    body { margin: 0; background: var(--dsw-alias-bg-layer-2); color: var(--dsw-alias-label-primary); font-family: system-ui, -apple-system, sans-serif; }
    .shell { display: flex; min-height: 100vh; }
    .sidebar { width: 220px; border-right: 1px solid rgba(255,255,255,0.12); padding: 16px; background: #101318; }
    .nav-item { display: flex; align-items: center; gap: 8px; padding: 8px 10px; border-radius: 8px; background: rgba(43,108,176,0.22); font-size: 13px; font-weight: 600; }
    .main { flex: 1; overflow-y: auto; }
    input, textarea, select { color: #e6ebf2; background: #1a1f26; }
  </style>
</head>
<body>
  <div class="shell">
    <aside class="sidebar">
      <div style="font-size:11px;opacity:0.6;margin-bottom:10px;">DEEPSEEK HARNESS (PREVIEW)</div>
      <div id="nav-slot" class="nav-item"></div>
    </aside>
    <main id="root" class="main"></main>
  </div>
  <script>
    (function () {
      let hooks = [];
      let hookIdx = 0;
      let rootComp = null;
      let rootEl = null;
      let renderScheduled = false;
      let activeEffectCleanups = [];

      function scheduleRender() {
        if (renderScheduled) return;
        renderScheduled = true;
        queueMicrotask(() => {
          renderScheduled = false;
          renderApp();
        });
      }

      const ReactShim = {
        createElement(type, props, ...children) {
          return { type, props: props || {}, children: children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false) };
        },
        useState(init) {
          const idx = hookIdx++;
          if (!(idx in hooks)) hooks[idx] = typeof init === 'function' ? init() : init;
          const setState = (val) => {
            hooks[idx] = typeof val === 'function' ? val(hooks[idx]) : val;
            scheduleRender();
          };
          return [hooks[idx], setState];
        },
        useCallback(fn, deps) {
          const idx = hookIdx++;
          const prev = hooks[idx];
          const changed = !prev || !deps || !prev.deps || deps.some((d, i) => !Object.is(d, prev.deps[i]));
          if (changed) {
            hooks[idx] = { fn, deps };
          }
          return hooks[idx].fn;
        },
        useEffect(fn, deps) {
          const idx = hookIdx++;
          const prev = hooks[idx];
          const changed = !prev || !deps || !prev.deps || deps.some((d, i) => !Object.is(d, prev.deps[i]));
          hooks[idx] = { deps };
          if (changed) {
            queueMicrotask(() => {
              try {
                const cleanup = fn();
                if (typeof cleanup === 'function') activeEffectCleanups.push(cleanup);
              } catch (e) {
                console.error('useEffect error:', e);
              }
            });
          }
        },
      };

      const UNITLESS_STYLE = new Set(['opacity', 'fontWeight', 'zIndex', 'flex', 'lineHeight', 'order']);
      const SVG_TAGS = new Set(['svg', 'rect', 'path', 'circle']);

      function toDom(vnode) {
        if (typeof vnode === 'string' || typeof vnode === 'number') {
          return document.createTextNode(String(vnode));
        }
        if (typeof vnode.type === 'function') {
          return toDom(vnode.type({ ...vnode.props, children: vnode.children }));
        }
        const isSvg = SVG_TAGS.has(vnode.type);
        const el = isSvg
          ? document.createElementNS('http://www.w3.org/2000/svg', vnode.type)
          : document.createElement(vnode.type);
        let deferredValue = undefined;
        for (const [k, v] of Object.entries(vnode.props || {})) {
          if (k === 'key' || k === 'children') continue;
          if (k === 'style' && v && typeof v === 'object') {
            for (const [sk, sv] of Object.entries(v)) {
              if (sv === null || sv === undefined) continue;
              el.style[sk] = (typeof sv === 'number' && !UNITLESS_STYLE.has(sk)) ? (sv + 'px') : String(sv);
            }
          } else if (k.startsWith('on') && typeof v === 'function') {
            const ev = k.slice(2).toLowerCase();
            const isTextInput = (vnode.type === 'input' || vnode.type === 'textarea') && vnode.props.type !== 'checkbox' && vnode.props.type !== 'radio';
            el.addEventListener(ev === 'change' && isTextInput ? 'input' : ev, v);
          } else if (!isSvg && (k === 'checked' || k === 'disabled' || k === 'open')) {
            el[k] = Boolean(v);
          } else if (!isSvg && k === 'value') {
            deferredValue = String(v);
          } else {
            el.setAttribute(k, String(v));
          }
        }
        for (const child of vnode.children || []) {
          el.appendChild(toDom(child));
        }
        if (deferredValue !== undefined) {
          el.value = deferredValue;
        }
        return el;
      }

      function renderApp() {
        if (!rootComp || !rootEl) return;
        const activeEl = document.activeElement;
        const activeTag = activeEl && activeEl.tagName;
        const activePlaceholder = activeEl && activeEl.getAttribute && activeEl.getAttribute('placeholder');
        const activeTestId = activeEl && activeEl.getAttribute && activeEl.getAttribute('data-testid');
        const selStart = activeEl && typeof activeEl.selectionStart === 'number' ? activeEl.selectionStart : null;
        hookIdx = 0;
        try {
          const tree = toDom(ReactShim.createElement(rootComp, null));
          rootEl.replaceChildren(tree);
        } catch (err) {
          console.error('Render error:', err);
          rootEl.textContent = 'Render error: ' + (err && err.stack ? err.stack : String(err));
          return;
        }
        if (activeTestId) {
          rootEl.querySelector('[data-testid="' + activeTestId + '"]')?.focus();
        } else if ((activeTag === 'INPUT' || activeTag === 'TEXTAREA') && activePlaceholder) {
          const nextEl = rootEl.querySelector(activeTag.toLowerCase() + '[placeholder="' + activePlaceholder.replace(/"/g, '\\"') + '"]');
          if (nextEl) {
            nextEl.focus();
            if (selStart !== null && typeof nextEl.setSelectionRange === 'function') {
              try { nextEl.setSelectionRange(selStart, selStart); } catch {}
            }
          }
        }
      }

      window.__ModuleLoader__ = {
        load(mod) {
          const plugin = mod.factory((name) => {
            if (name === 'react') return ReactShim;
            throw new Error('Unknown require: ' + name);
          });
          const slots = {
            inject(_, fn) { fn(); },
            register(meta, comp) {
              if (meta.name === 'sidebar.panellist') {
                const nav = document.getElementById('nav-slot');
                nav.replaceChildren(toDom(ReactShim.createElement(comp, { size: 18 })), document.createTextNode(meta.label));
              } else if (meta.name === 'main') {
                rootComp = comp;
                rootEl = document.getElementById('root');
                renderApp();
              }
            },
          };
          plugin.apply({ slots });
        },
      };
    })();
  </script>
  <script src="/client.js"></script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  const path = new URL(req.url || '/', `http://127.0.0.1:${PORT}`).pathname;
  if (path === '/' || path === '/index.html') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(HTML_SHELL);
    return;
  }
  if (path === '/client.js') {
    const js = await readFile(join(PLUGIN_DIR, 'client.js'), 'utf8');
    res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
    res.end(js);
    return;
  }
  if (handlers[path]) {
    await handlers[path](req, res);
    return;
  }
  res.writeHead(404, { 'content-type': 'text/plain' });
  res.end('Not found');
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`PREVIEW_READY http://127.0.0.1:${PORT}`);
});

const cleanup = async () => {
  server.close();
  await rm(sandbox, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  process.exit(0);
};
process.on('SIGINT', cleanup);
process.on('SIGTERM', cleanup);
