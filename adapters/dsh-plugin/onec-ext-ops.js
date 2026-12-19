// Clean-room MIT shared 1C extension operations for YAxUnit and Vanessa Automation runners:
// 1cv8/1cv8c execution with /Out logs and /@ parameter files, ibcmd extension flag management,
// split LoadCfg + UpdateDBCfg loading, and safe server-base flag toggling via DumpIB -> ibcmd -> RestoreIB.
import { spawn as nodeSpawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import {
  buildConnectionArgs,
  canAgentInstallYaxunit,
  findIbcmdNear,
  isExclusiveLockError,
  parseExtensionFlags,
  parseExtensionList,
} from './yaxunit-runner.js';

export const standAddress = (stand) => (
  stand?.kind === 'server'
    ? `${stand.server}\\${stand.ref}`
    : stand?.filePath || stand?.file_path || stand?.id || ''
);

/** Terminate a child process tree (Windows: taskkill /T to terminate nested 1C clients). */
export function killProcessTree(child) {
  try {
    if (process.platform === 'win32' && child?.pid) {
      const killer = nodeSpawn('taskkill', ['/F', '/T', '/PID', String(child.pid)], { windowsHide: true, stdio: 'ignore' });
      killer.on?.('error', () => { try { child.kill('SIGTERM'); } catch { /* ignore */ } });
      killer.on?.('close', (kc) => { if (kc !== 0) { try { child.kill('SIGTERM'); } catch { /* ignore */ } } });
    } else {
      child.kill('SIGTERM');
    }
  } catch { try { child.kill('SIGTERM'); } catch { /* ignore */ } }
}

/**
 * Operations helper bound to a single 1C infobase. Every executed step is appended to `steps`.
 */
export function createOnecOps({
  exePath,
  stand,
  password = '',
  dir,
  steps = [],
  timeoutMs = 900000,
  precheckTimeoutMs = 180000,
  isBaseB = false,
  canRewriteBase = null,
} = {}, deps = {}) {
  const spawnFn = deps.spawnFn || nodeSpawn;
  const writeParamFile = deps.writeParamFile || null;
  const decodeLog = deps.decodeLog || ((buf) => String(buf || ''));
  const conn = buildConnectionArgs(stand, { password });
  const logLabels = new Set();

  /** Launch 1cv8/1cv8c with /Out log; pass /P strictly via /@ parameter file when present. */
  const run1c = (argsRaw, label, stepTimeoutMs = timeoutMs, opts = {}) => new Promise((resolveStep) => {
    logLabels.add(label);
    const outFile = join(dir, `${label}.out.log`);
    const fullArgs = [...argsRaw, '/DisableStartupDialogs', '/DisableStartupMessages', '/Out', outFile];
    let paramFile = '';
    const spawnArgs = fullArgs.includes('/P') && writeParamFile
      ? ['/@', (paramFile = writeParamFile(fullArgs))]
      : fullArgs;
    const cleanup = () => { if (paramFile) { try { rmSync(paramFile, { force: true }); } catch { /* ignore */ } } };
    let child;
    try {
      child = spawnFn(opts.exe || exePath, spawnArgs, { windowsHide: true });
    } catch (err) {
      cleanup();
      resolveStep({ step: label, ok: false, exitCode: -1, error: String(err?.message || err), log: '' });
      return;
    }
    if (typeof opts.onSpawn === 'function') { try { opts.onSpawn(child); } catch { /* ignore */ } }
    let timedOut = false;
    let stalledAtStartup = false;
    const timer = setTimeout(() => { timedOut = true; killProcessTree(child); }, stepTimeoutMs);

    const probe = opts.startupProbe;
    let probeTimer = null;
    if (probe && typeof probe.isReady === 'function' && probe.timeoutMs > 0 && probe.timeoutMs < stepTimeoutMs) {
      const startedAt = Date.now();
      probeTimer = setInterval(() => {
        let ready = false;
        try { ready = Boolean(probe.isReady()); } catch { /* ignore */ }
        if (ready) { clearInterval(probeTimer); probeTimer = null; return; }
        if (Date.now() - startedAt >= probe.timeoutMs) {
          clearInterval(probeTimer);
          probeTimer = null;
          stalledAtStartup = true;
          timedOut = true;
          killProcessTree(child);
        }
      }, Math.max(10, Number(probe.pollMs) || 2000));
    }
    const stopProbe = () => { if (probeTimer) { clearInterval(probeTimer); probeTimer = null; } };
    child.on('error', (err) => {
      stopProbe();
      clearTimeout(timer);
      cleanup();
      resolveStep({ step: label, ok: false, exitCode: -1, error: String(err?.message || err), log: '' });
    });
    child.on('close', (code) => {
      stopProbe();
      clearTimeout(timer);
      cleanup();
      let fullLog = '';
      try { if (existsSync(outFile)) fullLog = decodeLog(readFileSync(outFile)).trim(); } catch { /* ignore */ }
      resolveStep({
        step: label,
        ok: !timedOut && code === 0,
        exitCode: code,
        timedOut,
        ...(stalledAtStartup ? { stalledAtStartup: true } : {}),
        log: fullLog.slice(0, 4000),
        fullLog,
      });
    });
  });

  const runIbcmd = (ibcmdPath, args, stepTimeoutMs, extraOpts = {}) => new Promise((resolveStep) => {
    let child;
    try {
      child = spawnFn(ibcmdPath, args, { windowsHide: true, ...extraOpts });
    } catch (err) {
      resolveStep({ ok: false, exitCode: -1, error: String(err?.message || err), log: '' });
      return;
    }
    const chunks = [];
    child.stdout?.on?.('data', (d) => chunks.push(Buffer.from(d)));
    child.stderr?.on?.('data', (d) => chunks.push(Buffer.from(d)));
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; try { child.kill('SIGTERM'); } catch { /* ignore */ } }, stepTimeoutMs);
    child.on('error', (err) => { clearTimeout(timer); resolveStep({ ok: false, exitCode: -1, error: String(err?.message || err), log: '' }); });
    child.on('close', (code) => {
      clearTimeout(timer);
      let log = '';
      try { log = decodeLog(Buffer.concat(chunks)).trim(); } catch { /* ignore */ }
      resolveStep({ ok: !timedOut && code === 0, exitCode: code, timedOut, log: log.slice(0, 2000) });
    });
  });

  const listExtensions = async (label) => {
    const listRes = await run1c(['DESIGNER', ...conn, '/DumpDBCfgList', '-AllExtensions'], label, precheckTimeoutMs);
    return { listRes, installed: listRes.ok ? parseExtensionList(listRes.fullLog ?? listRes.log) : [] };
  };

  /** Load extension and update DB in two sequential Designer invocations (8.3.27 compatibility). */
  const loadExtensionAndUpdate = async (loadArgs, extName, label) => {
    const load = await run1c(['DESIGNER', ...conn, ...loadArgs], label);
    if (!load.ok) return load;
    const upd = await run1c(['DESIGNER', ...conn, '/UpdateDBCfg', '-Extension', extName], `${label}-update`);
    if (!upd.ok) return { ...upd, step: label, phaseDetail: 'UpdateDBCfg' };
    return { ...load, log: [load.log, upd.log].filter(Boolean).join('\n').slice(0, 4000) };
  };

  const ibcmdAuthArgs = () => [
    ...(stand.authMode !== 'os' && stand.auth_mode !== 'windows' && stand.user ? [`--user=${stand.user}`] : []),
    ...(stand.authMode !== 'os' && stand.auth_mode !== 'windows' && password ? [`--password=${password}`] : []),
  ];
  const findIbcmd = () => (deps.findIbcmd ? deps.findIbcmd(exePath) : findIbcmdNear(exePath));

  const fixFlagsInFileDb = async (ibcmdPath, dbPath, names, labelPrefix) => {
    const flags = {};
    const changed = [];
    const missing = [];
    const auth = ibcmdAuthArgs();
    for (const name of names) {
      const info = await runIbcmd(ibcmdPath, ['infobase', 'config', 'extension', 'info', `--name=${name}`, `--db-path=${dbPath}`, ...auth], precheckTimeoutMs);
      const before = info.ok ? parseExtensionFlags(info.log) : null;
      if (!before) {
        if (/не найден|not found/i.test(info.log || '')) { missing.push(name); continue; }
        steps.push({ step: `${labelPrefix}-read`, ok: false, extension: name, exitCode: info.exitCode, log: info.log, error: info.error });
        return {
          ok: false,
          flags,
          changed,
          missing,
          error: `ibcmd не прочитал флаги расширения ${name} (код ${info.exitCode}${info.timedOut ? ', таймаут' : ''})${info.log ? `: ${info.log.slice(0, 300)}` : ''}`,
        };
      }
      flags[name] = { before };
      if (!before.safeMode && !before.unsafeActionProtection) { flags[name].after = before; continue; }
      const upd = await runIbcmd(ibcmdPath, ['infobase', 'config', 'extension', 'update', `--name=${name}`, '--safe-mode=no', '--unsafe-action-protection=no', `--db-path=${dbPath}`, ...auth], precheckTimeoutMs);
      const again = upd.ok ? await runIbcmd(ibcmdPath, ['infobase', 'config', 'extension', 'info', `--name=${name}`, `--db-path=${dbPath}`, ...auth], precheckTimeoutMs) : null;
      const after = again?.ok ? parseExtensionFlags(again.log) : null;
      flags[name].after = after;
      if (!upd.ok || !after || after.safeMode || after.unsafeActionProtection) {
        steps.push({ step: `${labelPrefix}-update`, ok: false, extension: name, exitCode: upd.exitCode, log: upd.log || again?.log || '', error: upd.error });
        return {
          ok: false,
          flagsOn: true,
          flags,
          changed,
          missing,
          error: `ibcmd не снял флаги у расширения ${name} (код ${upd.exitCode}${after ? `, после записи safe-mode=${after.safeMode ? 'yes' : 'no'}, unsafe-action-protection=${after.unsafeActionProtection ? 'yes' : 'no'}` : ''})`,
        };
      }
      changed.push(name);
    }
    return { ok: true, flags, changed, missing };
  };

  const fixExtensionFlags = async (names) => {
    const filePath = stand.filePath || stand.file_path || '';
    if (stand.kind === 'file') {
      const ibcmdPath = findIbcmd();
      if (!ibcmdPath) return { ok: false, method: 'ibcmd', error: `ibcmd рядом с ${exePath} не найден: снять флаги расширений нельзя.` };
      const r = await fixFlagsInFileDb(ibcmdPath, filePath, names, 'ext-flags');
      steps.push({ step: 'ext-flags-check', ok: r.ok, command: 'ibcmd infobase config extension info/update', changed: r.changed, flags: r.flags });
      return { ...r, method: 'ibcmd' };
    }
    // Never overwrite a whole server infobase via DumpIB -> RestoreIB (risk of silent concurrent data loss).
    const extList = Array.isArray(names) && names.length ? names.join(', ') : '(расширение)';
    return {
      ok: false,
      code: 'SERVER_FLAGS_MANUAL_REQUIRED',
      flagsOn: true,
      method: 'manual',
      error: `Автоматическая перезапись серверной базы «${stand.name || stand.id}» (${standAddress(stand)}) через DumpIB/RestoreIB отключена ради защиты данных. Снимите флаги «Безопасный режим» и «Защита от опасных действий» у ${extList} вручную в Конфигураторе/Предприятии (или используйте extensionFlagsVia="com" на Windows).`,
    };
  };

  const removeLogs = () => {
    for (const label of logLabels) {
      try { rmSync(join(dir, `${label}.out.log`), { force: true }); } catch { /* ignore */ }
    }
  };

  return { conn, run1c, runIbcmd, listExtensions, loadExtensionAndUpdate, fixExtensionFlags, removeLogs };
}
