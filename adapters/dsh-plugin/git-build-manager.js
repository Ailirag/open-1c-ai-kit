// Clean-room MIT Local Git -> `build/` delivery manager for 1C configurations and extensions.
// Works on top of a local Git clone or worktree without mutating developer infobases,
// packages reproducible builds under `%USERPROFILE%/Documents/open-1c-builds/<taskId>/<YYYYMMDD>-<sha>-<seq>/`
// with `artifact/`, `changes.patch`, `manifest.json` (SHA-256), `checks/`, and `README.md`.
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  copyFileSync,
  createReadStream,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { promisify } from 'node:util';
import { extractGitHeadFiles } from './git-head-reader.js';
import { checkDiskHeadroom, classify1cOperationError } from './sandbox-hardening.js';
import {
  listGitHeadTree,
  materializeTreeOverlay,
  readGitHeadBuffer,
  resolveFallbackRepoDir,
} from './stub-cf-builder.js';

const execFileAsync = promisify(execFile);

export const DEFAULT_BUILD_ROOT = join(homedir(), 'Documents', 'open-1c-builds');
export const TASK_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
export const VALID_ARTIFACT_KINDS = Object.freeze(['patch_xml', 'stub_cf', 'epf', 'erf', 'cfe', 'cf']);

export function resolveDefaultBuildRoot(customBuildRoot) {
  const raw = typeof customBuildRoot === 'string' ? customBuildRoot.trim() : '';
  return raw ? resolve(raw) : resolve(DEFAULT_BUILD_ROOT);
}

export function sanitizeTaskId(raw) {
  const clean = String(raw || '').trim();
  if (!clean || !TASK_ID_RE.test(clean) || clean.includes('..') || clean === '.' || clean === '..') {
    const err = new Error(`Некорректный taskId "${clean}": допустимы только латиница, цифры, ".", "_", "-" (1–64 символа, без "..").`);
    err.code = 'INVALID_TASK_ID';
    throw err;
  }
  return clean;
}

export function isPathInsideRoot(candidatePath, rootPath) {
  const absCandidate = resolve(String(candidatePath || ''));
  const absRoot = resolve(String(rootPath || ''));
  const rel = relative(absRoot, absCandidate);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

function defaultRedact(text) {
  return String(text || '')
    .replace(/(--password(?:=|\s+))(\S+)/gi, '$1***')
    .replace(/(\/P\s*)(?:"[^"]*"|\S+)/gi, '$1***')
    .replace(/(password|token|secret|api[_-]?key)\s*[:=]\s*[^\s,;]+/gi, '$1=***');
}

function sha256File(filePath) {
  return new Promise((resolvePromise, rejectPromise) => {
    const h = createHash('sha256');
    const stream = createReadStream(filePath);
    stream.on('data', (chunk) => h.update(chunk));
    stream.on('end', () => resolvePromise(h.digest('hex')));
    stream.on('error', rejectPromise);
  });
}

function collectDirFilesSorted(rootDir, curDir = rootDir, out = []) {
  for (const entry of readdirSync(curDir, { withFileTypes: true })) {
    const abs = join(curDir, entry.name);
    if (entry.isDirectory()) collectDirFilesSorted(rootDir, abs, out);
    else if (entry.isFile()) out.push(relative(rootDir, abs).replace(/\\/g, '/'));
  }
  if (curDir === rootDir) out.sort();
  return out;
}

async function computeDirFileHashes(rootDir) {
  const relFiles = collectDirFilesSorted(rootDir);
  const fileHashes = {};
  const digestLines = [];
  for (const relPath of relFiles) {
    const h = await sha256File(join(rootDir, relPath));
    fileHashes[relPath] = h;
    digestLines.push(`${relPath}\0${h}\n`);
  }
  const aggregateSha256 = sha256Text(digestLines.join(''));
  return { fileHashes, aggregateSha256 };
}

function formatUntrackedUnifiedDiff(absRepo, relFile) {
  const norm = String(relFile || '').replace(/\\/g, '/').replace(/^\/+/, '');
  const absFile = join(absRepo, relFile);
  try {
    if (!existsSync(absFile) || statSync(absFile).isDirectory()) return '';
    const buf = readFileSync(absFile);
    const probeLen = Math.min(buf.length, 8192);
    let isBinary = false;
    for (let i = 0; i < probeLen; i += 1) {
      if (buf[i] === 0) { isBinary = true; break; }
    }
    if (isBinary) {
      return `diff --git a/${norm} b/${norm}\nnew file mode 100644\nBinary files /dev/null and b/${norm} differ`;
    }
    const text = buf.toString('utf8');
    const lines = text.length === 0 ? [] : text.replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n');
    const hunkHeader = lines.length === 0 ? '@@ -0,0 +0,0 @@' : `@@ -0,0 +1,${lines.length} @@`;
    const body = lines.map((l) => `+${l}`).join('\n');
    return [
      `diff --git a/${norm} b/${norm}`,
      'new file mode 100644',
      '--- /dev/null',
      `+++ b/${norm}`,
      hunkHeader,
      ...(body ? [body] : []),
    ].join('\n');
  } catch {
    return `diff --git a/${norm} b/${norm}\nnew file mode 100644\n# Unable to read untracked file content`;
  }
}

function copyDirRecursiveSafe(srcDir, dstDir) {
  mkdirSync(dstDir, { recursive: true });
  for (const entry of readdirSync(srcDir, { withFileTypes: true })) {
    const s = join(srcDir, entry.name);
    const d = join(dstDir, entry.name);
    if (entry.isDirectory()) copyDirRecursiveSafe(s, d);
    else if (entry.isFile()) copyFileSync(s, d);
  }
}

function isPidAlive(pid) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 0) return false;
  try {
    process.kill(n, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

function sha256Text(text) {
  return createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

async function runGit(repoDir, args, { gitRunner, timeoutMs = 120_000, env = null } = {}) {
  if (typeof gitRunner === 'function') {
    return gitRunner(repoDir, args, env ? { timeoutMs, env } : { timeoutMs });
  }
  try {
    const { stdout, stderr } = await execFileAsync('git', ['-c', 'core.quotepath=false', '-C', repoDir, ...args], {
      timeout: timeoutMs,
      windowsHide: true,
      maxBuffer: 32 * 1024 * 1024,
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0', ...(env || {}) },
    });
    return { ok: true, stdout: String(stdout || ''), stderr: String(stderr || '') };
  } catch (err) {
    return {
      ok: false,
      code: err?.code,
      stdout: String(err?.stdout || ''),
      stderr: String(err?.stderr || err?.message || err),
    };
  }
}

function ensureBuildRootExcludedFromGit(repoDir, buildRoot) {
  try {
    if (!isPathInsideRoot(buildRoot, repoDir)) return;
    const rel = relative(resolve(repoDir), resolve(buildRoot)).replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    if (!rel || rel.startsWith('..')) return;
    const excludeFile = join(repoDir, '.git', 'info', 'exclude');
    if (!existsSync(dirname(excludeFile))) return;
    const existing = existsSync(excludeFile) ? readFileSync(excludeFile, 'utf8') : '';
    const pattern = `/${rel}/`;
    if (!existing.split(/\r?\n/).includes(pattern)) {
      appendFileSync(excludeFile, `${existing.endsWith('\n') || !existing ? '' : '\n'}${pattern}\n`, 'utf8');
    }
  } catch {
    // ignore non-critical git exclude update
  }
}

function extract1cObjectNames(relFiles) {
  const objs = new Set();
  for (const f of relFiles) {
    const norm = String(f || '').replace(/\\/g, '/');
    const m = norm.match(/(?:^|\/)(CommonModules|Documents|Catalogs|InformationRegisters|AccumulationRegisters|DataProcessors|Reports|Enums|Constants|Subsystems|Roles|ExchangePlans|ScheduledJobs|HTTPServices|WebServices|EventSubscriptions|ChartsOfCharacteristicTypes|ChartsOfAccounts)\/([^/]+)/);
    if (m) objs.add(`${m[1]}.${m[2].replace(/\.xml$/i, '')}`);
  }
  return [...objs].sort();
}

function parsePorcelainStatus(stdout) {
  const raw = String(stdout || '');
  const modified = [];
  const untracked = [];
  const deleted = [];

  if (raw.includes('\0')) {
    const tokens = raw.split('\0');
    for (let i = 0; i < tokens.length; i += 1) {
      const entry = tokens[i];
      if (!entry || entry.length < 4) continue;
      const code = entry.slice(0, 2);
      const filePath = entry.slice(3);
      if (code.includes('R') || code.includes('C')) {
        const origPath = tokens[i + 1] || '';
        i += 1;
        if (code.includes('R') && origPath) deleted.push(origPath);
      }
      if (!filePath) continue;
      if (code === '??') untracked.push(filePath);
      else if (code.includes('D')) deleted.push(filePath);
      else modified.push(filePath);
    }
    return { modified, untracked, deleted, total: modified.length + untracked.length + deleted.length };
  }

  const lines = raw.split(/\r?\n/).filter(Boolean);
  for (const line of lines) {
    const code = line.slice(0, 2);
    const filePath = line.slice(3).trim().replace(/^"|"$/g, '');
    if (!filePath) continue;
    if (code === '??') untracked.push(filePath);
    else if (code.includes('D')) deleted.push(filePath);
    else modified.push(filePath);
  }
  return { modified, untracked, deleted, total: modified.length + untracked.length + deleted.length };
}

function makeRepoSlug(rawIdOrPath, fallbackIndex = 1) {
  const clean = String(rawIdOrPath || '').trim().replace(/\.git$/i, '').replace(/[\\/]+$/, '');
  const base = basename(clean) || `repo-${fallbackIndex}`;
  return base.replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 64) || `repo-${fallbackIndex}`;
}

/**
 * Normalize `gitBuild` settings (supports multi-repo config as well as legacy single `repoDir`).
 */
export function normalizeGitBuildConfig(rawGb = {}) {
  const gb = rawGb && typeof rawGb === 'object' ? rawGb : {};
  const legacyRepoDir = String(gb.repoDir || '').trim();
  const legacyRemoteUrl = String(gb.remoteUrl || '').trim();
  const legacyBranch = String(gb.branch || 'main').trim() || 'main';
  const legacySyncMode = gb.syncMode === 'auto' ? 'auto' : 'manual';
  const rawRepos = Array.isArray(gb.repos) ? gb.repos : [];
  const seenIds = new Set();
  const repos = [];

  for (let i = 0; i < rawRepos.length; i += 1) {
    const r = rawRepos[i];
    if (!r || typeof r !== 'object') continue;
    const dir = String(r.repoDir || '').trim();
    const remoteUrl = String(r.remoteUrl || '').trim();
    if (!dir && !remoteUrl) continue;
    let id = String(r.id || '').trim() || makeRepoSlug(dir || remoteUrl, i + 1);
    while (seenIds.has(id)) id = `${id}_${i + 1}`;
    seenIds.add(id);
    repos.push({
      id,
      name: String(r.name || '').trim() || makeRepoSlug(dir || remoteUrl, i + 1),
      repoDir: dir,
      remoteUrl,
      branch: String(r.branch || 'main').trim() || 'main',
      syncMode: r.syncMode === 'auto' ? 'auto' : 'manual',
      targetStandId: String(r.targetStandId || '').trim(),
    });
  }

  if (repos.length === 0 && (legacyRepoDir || legacyRemoteUrl)) {
    const id = makeRepoSlug(legacyRepoDir || legacyRemoteUrl, 1);
    repos.push({
      id,
      name: makeRepoSlug(legacyRepoDir || legacyRemoteUrl, 1),
      repoDir: legacyRepoDir,
      remoteUrl: legacyRemoteUrl,
      branch: legacyBranch,
      syncMode: legacySyncMode,
      targetStandId: String(gb.targetStandId || '').trim(),
    });
  }

  let activeRepoId = String(gb.activeRepoId || '').trim();
  if (!repos.some((r) => r.id === activeRepoId)) {
    activeRepoId = repos[0]?.id || '';
  }
  const activeRepo = repos.find((r) => r.id === activeRepoId) || null;
  const storesyncRoot = String(gb.storesyncRoot || gb.reposRoot || '').trim()
    || (activeRepo?.repoDir ? dirname(activeRepo.repoDir) : '');

  return {
    storesyncRoot,
    repoDir: activeRepo?.repoDir || legacyRepoDir,
    remoteUrl: activeRepo?.remoteUrl || legacyRemoteUrl,
    branch: activeRepo?.branch || legacyBranch,
    syncMode: activeRepo?.syncMode || legacySyncMode,
    buildRoot: String(gb.buildRoot || DEFAULT_BUILD_ROOT).trim() || DEFAULT_BUILD_ROOT,
    defaultArtifactKind: VALID_ARTIFACT_KINDS.includes(String(gb.defaultArtifactKind || 'patch_xml'))
      ? String(gb.defaultArtifactKind || 'patch_xml')
      : 'patch_xml',
    cfeBuildStandId: String(gb.cfeBuildStandId || '').trim(),
    buildStubCf: gb.buildStubCf !== false,
    activeRepoId,
    repos,
  };
}

/**
 * Detect an interrupted `git clone` (`HEAD` pointing to `refs/heads/.invalid`).
 */
export function detectIncompleteClone(repoDir) {
  const gitDir = join(resolve(String(repoDir || '')), '.git');
  try {
    if (!statSync(gitDir).isDirectory()) return '';
  } catch {
    return '';
  }
  let head = '';
  try {
    head = readFileSync(join(gitDir, 'HEAD'), 'utf8').trim();
  } catch {
    return 'нет файла .git/HEAD';
  }
  if (/^ref:\s*refs\/heads\/\.invalid$/.test(head)) return 'HEAD указывает на refs/heads/.invalid';
  return '';
}

async function safeResolveAuthEnv(resolveAuthEnv, url) {
  // Send auth headers strictly over HTTPS (never plaintext http://).
  if (typeof resolveAuthEnv !== 'function' || !/^https:\/\//i.test(String(url || ''))) return null;
  try {
    const env = await resolveAuthEnv(String(url));
    return env && typeof env === 'object' && Object.keys(env).length ? env : null;
  } catch {
    return null;
  }
}

/**
 * Clone a remote Git repository (preferring blobless partial clone, never `--depth 1`)
 * or safely fast-forward an existing clone (`git pull --ff-only`).
 */
export async function cloneOrSyncGitBuildRepo({
  remoteUrl = '',
  repoDir = '',
  branch = '',
  strategy = 'ff_only',
  gitRunner,
  resolveAuthEnv = null,
  now = Date.now(),
} = {}) {
  const cleanUrl = String(remoteUrl || '').trim();
  const cleanDir = String(repoDir || '').trim();
  const cleanBranch = String(branch || '').trim();

  if (!cleanDir) {
    return { ok: false, code: 'REPO_DIR_REQUIRED', error: 'Укажите локальную папку, в которую нужно клонировать репозиторий.' };
  }
  const absRepo = resolve(cleanDir);
  const hasGitDir = existsSync(join(absRepo, '.git'));

  if (hasGitDir) {
    const incomplete = detectIncompleteClone(absRepo);
    if (incomplete) {
      return {
        ok: false,
        code: 'CLONE_INCOMPLETE',
        action: 'clone_incomplete',
        repoDir: absRepo,
        remoteUrl: cleanUrl,
        error: `Каталог ${absRepo} — незавершённый git clone (${incomplete}). Удалите папку ${absRepo} и повторите onec_git_build(operation="clone").`,
      };
    }
    const pulled = await pullGitBuildSource({ repoDir: absRepo, strategy, gitRunner, resolveAuthEnv, now });
    return { ...pulled, action: 'pulled', repoDir: absRepo, remoteUrl: cleanUrl };
  }

  if (!cleanUrl) {
    return {
      ok: false,
      code: 'REMOTE_URL_REQUIRED',
      repoDir: absRepo,
      error: `Каталог ${absRepo} ещё не является Git-клоном. Укажите URL Git-репозитория для клонирования.`,
    };
  }

  if (existsSync(absRepo)) {
    try {
      const existingEntries = readdirSync(absRepo);
      if (existingEntries.length > 0) {
        return {
          ok: false,
          code: 'TARGET_DIR_NOT_EMPTY',
          repoDir: absRepo,
          error: `Целевая папка ${absRepo} уже существует и не пуста (и не содержит .git). Укажите пустую папку.`,
        };
      }
    } catch { /* ignore */ }
  }

  mkdirSync(dirname(absRepo), { recursive: true });
  const authEnv = await safeResolveAuthEnv(resolveAuthEnv, cleanUrl);
  const runCloneAttempt = async (extraFlags = []) => {
    const cloneArgs = ['clone', ...extraFlags];
    if (cleanBranch) cloneArgs.push('--branch', cleanBranch);
    cloneArgs.push(cleanUrl, absRepo);
    if (typeof gitRunner === 'function') {
      return gitRunner(dirname(absRepo), cloneArgs, authEnv ? { timeoutMs: 600_000, env: authEnv } : { timeoutMs: 600_000 });
    }
    try {
      const { stdout, stderr } = await execFileAsync('git', ['-c', 'core.quotepath=false', ...cloneArgs], {
        timeout: 600_000,
        windowsHide: true,
        maxBuffer: 32 * 1024 * 1024,
        env: { ...process.env, GIT_TERMINAL_PROMPT: '0', ...(authEnv || {}) },
      });
      return { ok: true, stdout: String(stdout || ''), stderr: String(stderr || '') };
    } catch (err) {
      return {
        ok: false,
        code: err?.code,
        stdout: String(err?.stdout || ''),
        stderr: defaultRedact(String(err?.stderr || err?.message || err)),
      };
    }
  };

  let cloneMode = 'blobless';
  let cloneRes = await runCloneAttempt(['--filter=blob:none']);
  if (!cloneRes.ok) {
    try {
      if (existsSync(absRepo) && !existsSync(join(absRepo, '.git'))) {
        rmSync(absRepo, { recursive: true, force: true });
      }
    } catch { /* ignore */ }
    cloneMode = 'full';
    cloneRes = await runCloneAttempt([]);
  }

  if (!cloneRes.ok) {
    const cls = classify1cOperationError(cloneRes.stderr);
    return {
      ok: false,
      code: 'GIT_CLONE_FAILED',
      repoDir: absRepo,
      remoteUrl: cleanUrl,
      error: `Не удалось клонировать репозиторий: ${cls.firstLine || String(cloneRes.stderr || '').slice(0, 300)}`,
    };
  }

  const [shaRes, dateRes, branchRes] = await Promise.all([
    runGit(absRepo, ['rev-parse', 'HEAD'], { gitRunner }),
    runGit(absRepo, ['log', '-1', '--format=%cI'], { gitRunner }),
    runGit(absRepo, ['rev-parse', '--abbrev-ref', 'HEAD'], { gitRunner }),
  ]);
  const newSha = shaRes.ok ? shaRes.stdout.trim() : '';
  const headDate = dateRes.ok ? dateRes.stdout.trim() : '';
  const parsedDate = headDate ? Date.parse(headDate) : NaN;

  return {
    ok: true,
    action: 'cloned',
    cloneMode,
    isShallow: false,
    repoDir: absRepo,
    remoteUrl: cleanUrl,
    branch: branchRes.ok ? branchRes.stdout.trim() : cleanBranch,
    newSha,
    shortSha: newSha.slice(0, 8),
    updated: true,
    headDate,
    mirrorAgeMin: Number.isFinite(parsedDate) ? Math.max(0, Math.round((now - parsedDate) / 60_000)) : null,
    mirrorFreshness: 'verified',
  };
}

/**
 * Scan a root directory containing local 1C Git clones (each with `.git` or `Configuration.xml`).
 */
export function scanLocalGitRepos(reposRoot) {
  const root = String(reposRoot || '').trim();
  if (!root || !existsSync(root)) {
    return { ok: false, code: 'REPOS_ROOT_NOT_FOUND', storesyncRoot: root, repos: [], error: `Каталог Git-клонов не найден: ${root || '(не указан)'}` };
  }
  const absRoot = resolve(root);
  const found = [];
  let entries = [];
  try {
    entries = readdirSync(absRoot, { withFileTypes: true });
  } catch (err) {
    return { ok: false, code: 'SCAN_FAILED', storesyncRoot: absRoot, repos: [], error: String(err?.message || err) };
  }

  for (const ent of entries) {
    if (!ent.isDirectory() || ent.name.startsWith('.')) continue;
    const subDir = join(absRoot, ent.name);
    const hasGit = existsSync(join(subDir, '.git'));
    const srcCfg = join(subDir, 'src', 'Configuration.xml');
    const rootCfg = join(subDir, 'Configuration.xml');
    const cfgPath = existsSync(srcCfg) ? srcCfg : (existsSync(rootCfg) ? rootCfg : '');
    if (!hasGit && !cfgPath) continue;

    let cfgName = '';
    if (cfgPath) {
      try {
        const head = readFileSync(cfgPath, 'utf8').slice(0, 4096);
        const m = head.match(/<Name>([^<]+)<\/Name>/);
        if (m) cfgName = m[1].trim();
      } catch { /* ignore */ }
    }
    const id = makeRepoSlug(ent.name, found.length + 1);
    const label = cfgName && cfgName.toLowerCase() !== ent.name.toLowerCase()
      ? `${cfgName} (${ent.name})`
      : ent.name;
    found.push({
      id,
      name: label,
      repoDir: subDir,
      branch: 'main',
      hasGit,
      hasConfigXml: Boolean(cfgPath),
      targetStandId: '',
    });
  }

  found.sort((a, b) => a.name.localeCompare(b.name, 'ru'));
  return { ok: true, storesyncRoot: absRoot, repos: found };
}

export const scanStoresyncRepos = scanLocalGitRepos;

/**
 * Inspect local Git clone status, mirror freshness, disk headroom, and latest build.
 */
export async function getGitBuildStatus({
  repoDir,
  buildRoot,
  gitRunner,
  statfsImpl,
  now = Date.now(),
} = {}) {
  const resolvedBuildRoot = resolveDefaultBuildRoot(buildRoot);
  const absRepo = String(repoDir || '').trim() ? resolve(String(repoDir).trim()) : '';
  if (!absRepo || !existsSync(absRepo)) {
    return {
      ok: false,
      code: 'REPO_NOT_FOUND',
      repoDir: absRepo,
      buildRoot: resolvedBuildRoot,
      error: `Локальный клон Git не найден: ${absRepo || '(не указан)'}.`,
    };
  }

  const topRes = await runGit(absRepo, ['rev-parse', '--is-inside-work-tree'], { gitRunner });
  if (!topRes.ok || topRes.stdout.trim() !== 'true') {
    const classified = classify1cOperationError(topRes.stderr);
    return {
      ok: false,
      code: classified.code === 'GIT_OWNERSHIP_OR_STATE' ? 'GIT_DUBIOUS_OWNERSHIP' : 'NOT_A_GIT_REPO',
      repoDir: absRepo,
      buildRoot: resolvedBuildRoot,
      error: `Каталог не является доступным Git-репозиторием: ${classified.firstLine || absRepo}`,
    };
  }

  const [branchRes, shaRes, dateRes, statusRes, shallowRes] = await Promise.all([
    runGit(absRepo, ['rev-parse', '--abbrev-ref', 'HEAD'], { gitRunner }),
    runGit(absRepo, ['rev-parse', 'HEAD'], { gitRunner }),
    runGit(absRepo, ['log', '-1', '--format=%cI'], { gitRunner }),
    runGit(absRepo, ['status', '--porcelain=v1', '-z', '--untracked-files=all'], { gitRunner }),
    runGit(absRepo, ['rev-parse', '--is-shallow-repository'], { gitRunner }),
  ]);

  const branch = branchRes.ok ? branchRes.stdout.trim() : '';
  const headSha = shaRes.ok ? shaRes.stdout.trim() : '';
  const headDate = dateRes.ok ? dateRes.stdout.trim() : '';
  const parsedDate = headDate ? Date.parse(headDate) : NaN;
  const mirrorAgeMin = Number.isFinite(parsedDate) ? Math.max(0, Math.round((now - parsedDate) / 60_000)) : null;
  const porcelain = parsePorcelainStatus(statusRes.stdout);
  const isShallow = shallowRes.ok && shallowRes.stdout.trim() === 'true';

  const disk = checkDiskHeadroom([
    { label: 'repo', path: absRepo, minFreeGb: 2 },
    { label: 'buildRoot', path: resolvedBuildRoot, minFreeGb: 2 },
    { label: 'TEMP', path: tmpdir(), minFreeGb: 2 },
  ], { statfsImpl });

  const recentBuilds = listGitBuilds({ buildRoot: resolvedBuildRoot, limit: 1 });
  return {
    ok: true,
    repoDir: absRepo,
    buildRoot: resolvedBuildRoot,
    branch,
    headSha,
    shortSha: headSha.slice(0, 8),
    headDate,
    mirrorAgeMin,
    isShallow,
    ...(isShallow ? {
      shallowWarning: 'SHALLOW_REPO_NOT_FOR_REVIEW: клон обрезан (--depth). Выполните git fetch --unshallow.',
    } : {}),
    dirtyFilesCount: porcelain.total,
    dirtySummary: porcelain,
    diskOk: disk.ok,
    diskChecks: disk.checks,
    lastBuild: recentBuilds[0] || null,
  };
}

/**
 * Safely fast-forward local Git clone (`git fetch` + `git pull --ff-only`; never `reset --hard`).
 */
export async function pullGitBuildSource({
  repoDir,
  strategy = 'ff_only',
  gitRunner,
  resolveAuthEnv = null,
  now = Date.now(),
} = {}) {
  const absRepo = String(repoDir || '').trim() ? resolve(String(repoDir).trim()) : '';
  if (!absRepo || !existsSync(absRepo)) {
    return { ok: false, code: 'REPO_NOT_FOUND', error: `Локальный клон Git не найден: ${absRepo || '(не указан)'}` };
  }

  const prevShaRes = await runGit(absRepo, ['rev-parse', 'HEAD'], { gitRunner });
  const prevSha = prevShaRes.ok ? prevShaRes.stdout.trim() : '';

  const statusRes = await runGit(absRepo, ['status', '--porcelain=v1', '-z', '--untracked-files=all'], { gitRunner });
  if (!statusRes.ok) {
    const cls = classify1cOperationError(statusRes.stderr);
    return { ok: false, code: cls.code === 'GIT_OWNERSHIP_OR_STATE' ? 'GIT_DUBIOUS_OWNERSHIP' : cls.code, error: cls.hint };
  }
  const dirty = parsePorcelainStatus(statusRes.stdout);

  let authEnv = null;
  if (typeof resolveAuthEnv === 'function') {
    const originRes = await runGit(absRepo, ['remote', 'get-url', 'origin'], { gitRunner });
    authEnv = await safeResolveAuthEnv(resolveAuthEnv, originRes.ok ? originRes.stdout.trim() : '');
  }
  const remoteEnv = authEnv ? { env: authEnv, timeoutMs: 600_000 } : {};
  const fetchRes = await runGit(absRepo, ['fetch', '--prune', 'origin'], { gitRunner, ...remoteEnv });
  if (!fetchRes.ok) {
    return {
      ok: false,
      code: 'GIT_REMOTE_UNAVAILABLE',
      prevSha,
      mirrorFreshness: 'offline_unverified',
      error: `Удалённый репозиторий недоступен (локальный снимок доступен с пометкой offline_unverified): ${classify1cOperationError(fetchRes.stderr).firstLine}`,
    };
  }

  if (strategy === 'fetch_only') {
    const dateRes = await runGit(absRepo, ['log', '-1', '--format=%cI'], { gitRunner });
    const headDate = dateRes.ok ? dateRes.stdout.trim() : '';
    const parsedDate = headDate ? Date.parse(headDate) : NaN;
    return {
      ok: true,
      strategy,
      prevSha,
      newSha: prevSha,
      updated: false,
      dirtyFilesCount: dirty.total,
      headDate,
      mirrorAgeMin: Number.isFinite(parsedDate) ? Math.max(0, Math.round((now - parsedDate) / 60_000)) : null,
    };
  }

  if (dirty.total > 0) {
    return {
      ok: false,
      code: 'DIRTY_WORKTREE',
      prevSha,
      dirtyFilesCount: dirty.total,
      error: `В локальном клоне есть незакоммиченные изменения (${dirty.total} ф.). Автоматический сброс запрещён — зафиксируйте правки или создайте worktree через prepare_worktree.`,
    };
  }

  const pullRes = await runGit(absRepo, ['pull', '--ff-only'], { gitRunner, ...remoteEnv });
  if (!pullRes.ok) {
    return {
      ok: false,
      code: 'DIVERGED_BRANCH',
      prevSha,
      error: `Ветка разошлась с origin (fast-forward невозможен). Используйте prepare_worktree от origin/main. Детали: ${classify1cOperationError(pullRes.stderr).firstLine}`,
    };
  }

  const [newShaRes, dateRes] = await Promise.all([
    runGit(absRepo, ['rev-parse', 'HEAD'], { gitRunner }),
    runGit(absRepo, ['log', '-1', '--format=%cI'], { gitRunner }),
  ]);
  const newSha = newShaRes.ok ? newShaRes.stdout.trim() : prevSha;
  const headDate = dateRes.ok ? dateRes.stdout.trim() : '';
  const parsedDate = headDate ? Date.parse(headDate) : NaN;

  return {
    ok: true,
    strategy: 'ff_only',
    prevSha,
    newSha,
    shortSha: newSha.slice(0, 8),
    updated: Boolean(newSha && newSha !== prevSha),
    headDate,
    mirrorAgeMin: Number.isFinite(parsedDate) ? Math.max(0, Math.round((now - parsedDate) / 60_000)) : null,
    mirrorFreshness: 'verified',
  };
}

/**
 * Create an isolated Git worktree for a task without modifying the main working copy.
 */
export async function prepareGitBuildWorktree({
  repoDir,
  taskId,
  baseRef = 'HEAD',
  worktreesRoot,
  gitRunner,
} = {}) {
  const cleanTaskId = sanitizeTaskId(taskId);
  const absRepo = resolve(String(repoDir || ''));
  if (!existsSync(absRepo)) {
    return { ok: false, code: 'REPO_NOT_FOUND', error: `Локальный клон Git не найден: ${absRepo}` };
  }
  const wtRoot = worktreesRoot ? resolve(String(worktreesRoot)) : join(DEFAULT_BUILD_ROOT, '_worktrees');
  mkdirSync(wtRoot, { recursive: true });
  const suffix = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
  const wtDir = join(wtRoot, `${cleanTaskId}-${suffix}`);
  const branchName = `onec-task/${cleanTaskId}-${suffix}`;

  const res = await runGit(absRepo, ['worktree', 'add', '-b', branchName, wtDir, String(baseRef || 'HEAD')], { gitRunner });
  if (!res.ok) {
    return { ok: false, code: 'WORKTREE_CREATE_FAILED', error: classify1cOperationError(res.stderr).firstLine || 'Не удалось создать worktree' };
  }
  return { ok: true, taskId: cleanTaskId, sourceRepoDir: absRepo, worktreeDir: wtDir, branch: branchName, baseRef: String(baseRef || 'HEAD') };
}

/**
 * Verify via `--git-common-dir` that `candidateDir` is a worktree of `baseRepoDir`.
 */
export async function isGitWorktreeOfRepo(candidateDir, baseRepoDir, { gitRunner } = {}) {
  if (typeof candidateDir !== 'string' || typeof baseRepoDir !== 'string') return false;
  const cand = candidateDir.trim();
  const base = baseRepoDir.trim();
  if (!cand || !base) return false;
  const absCand = resolve(cand);
  const absBase = resolve(base);
  if (!existsSync(absCand) || !existsSync(absBase)) return false;
  const [candRes, baseRes] = await Promise.all([
    runGit(absCand, ['rev-parse', '--git-common-dir'], { gitRunner }),
    runGit(absBase, ['rev-parse', '--git-common-dir'], { gitRunner }),
  ]);
  if (!candRes.ok || !baseRes.ok) return false;
  const candCommon = resolve(absCand, candRes.stdout.trim()).replace(/[\\/]+$/, '');
  const baseCommon = resolve(absBase, baseRes.stdout.trim()).replace(/[\\/]+$/, '');
  return process.platform === 'win32'
    ? candCommon.toLowerCase() === baseCommon.toLowerCase()
    : candCommon === baseCommon;
}

function nextBuildSequence(taskBuildRoot) {
  if (!existsSync(taskBuildRoot)) return 1;
  let maxSeq = 0;
  for (const ent of readdirSync(taskBuildRoot, { withFileTypes: true })) {
    if (!ent.isDirectory()) continue;
    const m = ent.name.match(/-(\d+)$/);
    if (m) maxSeq = Math.max(maxSeq, Number(m[1]) || 0);
  }
  return maxSeq + 1;
}

function safeStr(v) {
  return typeof v === 'string' ? v : '';
}

function normalizeRepoRelPath(absRepo, rawPath) {
  const s = safeStr(rawPath).trim();
  if (!s) return '';
  const absTarget = isAbsolute(s) ? resolve(s) : resolve(absRepo, s);
  const rel = relative(absRepo, absTarget);
  if (!rel || rel === '.' || rel.startsWith('..') || isAbsolute(rel)) return '';
  return rel.replace(/\\/g, '/').replace(/^\.\//, '');
}

function repoPathCompareKey(relPath) {
  const norm = safeStr(relPath).replace(/\\/g, '/').replace(/^\.\//, '');
  return process.platform === 'win32' ? norm.toLowerCase() : norm;
}

/**
 * Parses JSON text after safely stripping a leading UTF-8 BOM (`\uFEFF`).
 */
export function parseJsonStripBom(raw) {
  if (typeof raw !== 'string') {
    throw new SyntaxError('JSON input must be a string');
  }
  return JSON.parse(raw.replace(/^\uFEFF/, ''));
}

/**
 * Validates `manifest.json` structure before consumption (prevents raw TypeError on dirty inputs).
 */
export function validateGitBuildManifest(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    return { ok: false, code: 'INVALID_MANIFEST', error: 'Манифест сборки повреждён (ожидался JSON-объект).' };
  }
  if (manifest.schemaVersion !== undefined) {
    if (typeof manifest.schemaVersion !== 'number' || !Number.isInteger(manifest.schemaVersion) || manifest.schemaVersion < 1) {
      return { ok: false, code: 'INVALID_MANIFEST', error: 'Поле manifest.schemaVersion должно быть целым числом >= 1.' };
    }
  }
  if (manifest.changedFiles !== undefined) {
    if (!Array.isArray(manifest.changedFiles) || manifest.changedFiles.some((f) => typeof f !== 'string')) {
      return { ok: false, code: 'INVALID_MANIFEST', error: 'Поле manifest.changedFiles должно быть массивом строк.' };
    }
    for (const rel of manifest.changedFiles) {
      const norm = rel.replace(/\\/g, '/');
      if (rel.includes('\0') || isAbsolute(rel) || /^[A-Za-z]:/.test(rel) || norm.split('/').includes('..')) {
        return { ok: false, code: 'INVALID_MANIFEST', error: `Небезопасный путь в manifest.changedFiles: "${rel.slice(0, 120)}".` };
      }
    }
  }
  if (manifest.deletedFiles !== undefined) {
    if (!Array.isArray(manifest.deletedFiles) || manifest.deletedFiles.some((f) => typeof f !== 'string')) {
      return { ok: false, code: 'INVALID_MANIFEST', error: 'Поле manifest.deletedFiles должно быть массивом строк.' };
    }
    for (const rel of manifest.deletedFiles) {
      const norm = rel.replace(/\\/g, '/');
      if (rel.includes('\0') || isAbsolute(rel) || /^[A-Za-z]:/.test(rel) || norm.split('/').includes('..')) {
        return { ok: false, code: 'INVALID_MANIFEST', error: `Небезопасный путь в manifest.deletedFiles: "${rel.slice(0, 120)}".` };
      }
    }
  }
  if (manifest.fullExtensionSnapshots !== undefined) {
    if (!Array.isArray(manifest.fullExtensionSnapshots) || manifest.fullExtensionSnapshots.some((f) => typeof f !== 'string')) {
      return { ok: false, code: 'INVALID_MANIFEST', error: 'Поле manifest.fullExtensionSnapshots должно быть массивом строк.' };
    }
  }
  if (manifest.source !== undefined && manifest.source !== null) {
    if (typeof manifest.source !== 'object' || Array.isArray(manifest.source)) {
      return { ok: false, code: 'INVALID_MANIFEST', error: 'Поле manifest.source должно быть объектом.' };
    }
    if (manifest.source.repoDir !== undefined && typeof manifest.source.repoDir !== 'string') {
      return { ok: false, code: 'INVALID_MANIFEST', error: 'Поле manifest.source.repoDir должно быть строкой.' };
    }
  }
  if (manifest.createdAt !== undefined && typeof manifest.createdAt !== 'string') {
    return { ok: false, code: 'INVALID_MANIFEST', error: 'Поле manifest.createdAt должно быть строкой.' };
  }
  if (manifest.checksSummary !== undefined && manifest.checksSummary !== null) {
    if (typeof manifest.checksSummary !== 'object' || Array.isArray(manifest.checksSummary)) {
      return { ok: false, code: 'INVALID_MANIFEST', error: 'Поле manifest.checksSummary должно быть объектом.' };
    }
    for (const k of ['total', 'passed', 'failed', 'unverified', 'skipped']) {
      const v = manifest.checksSummary[k];
      if (v !== undefined && (typeof v !== 'number' || !Number.isFinite(v))) {
        return { ok: false, code: 'INVALID_MANIFEST', error: `Поле manifest.checksSummary.${k} должно быть конечным числом.` };
      }
    }
  }
  return { ok: true };
}

/**
 * 1C service dump files that MUST NEVER be passed to `/LoadConfigFromFiles -listFile`.
 */
export function isServiceDumpFile(relPath) {
  const norm = safeStr(relPath).replace(/\\/g, '/').trim();
  return /(?:^|\/)ConfigDumpInfo\.xml$/i.test(norm);
}

function collectRelFilesUnderDir(rootDir, relSubDir, out) {
  const absSub = join(rootDir, relSubDir);
  if (!existsSync(absSub)) return;
  let st;
  try { st = statSync(absSub); } catch { return; }
  if (!st.isDirectory()) return;
  for (const ent of readdirSync(absSub, { withFileTypes: true })) {
    const childRel = `${relSubDir}/${ent.name}`;
    if (ent.isDirectory()) {
      collectRelFilesUnderDir(rootDir, childRel, out);
    } else if (ent.isFile()) {
      out.push(childRel);
    }
  }
}

/**
 * For any 1C form path (`.../Forms/<FormName>.xml`, `.../Forms/<FormName>/...`,
 * `.../CommonForms/<FormName>.xml`, `.../CommonForms/<FormName>/...`), expands all existing
 * companion files of that form (`<Form>.xml`, `Ext/Form.xml`, `Ext/Form/Module.bsl`, `Help`, etc.)
 * so partial 1C XML loads never clear the form module.
 */
export function expandFormBundleRelPaths(relFiles = [], searchRoots = [], { deletedFiles = [], gitRepoDir = '' } = {}) {
  const roots = (Array.isArray(searchRoots) ? searchRoots : [searchRoots])
    .map((r) => safeStr(r).trim())
    .filter((r) => Boolean(r) && existsSync(r));
  const cleanGitRepo = safeStr(gitRepoDir).trim();
  const deletedKeys = new Set(
    (Array.isArray(deletedFiles) ? deletedFiles : [])
      .filter((f) => typeof f === 'string')
      .map((f) => repoPathCompareKey(f))
      .filter(Boolean),
  );
  const byKey = new Map();
  const addPath = (p) => {
    const norm = safeStr(p).replace(/\\/g, '/').replace(/^\/+/, '');
    if (!norm) return;
    const key = repoPathCompareKey(norm);
    if (deletedKeys.has(key)) return;
    if (!byKey.has(key)) byKey.set(key, norm);
  };

  const formPrefixes = new Set();
  for (const raw of Array.isArray(relFiles) ? relFiles : []) {
    const norm = safeStr(raw).replace(/\\/g, '/').replace(/^\/+/, '');
    if (!norm) continue;
    addPath(norm);
    const m = norm.match(/^(.*\/)?(Forms|CommonForms)\/([^/]+?)(?:\.xml|\/.*)$/i);
    if (m) {
      const basePrefix = `${m[1] || ''}${m[2]}/${m[3]}`;
      formPrefixes.add(basePrefix);
    }
  }

  for (const basePrefix of formPrefixes) {
    const descriptorRel = `${basePrefix}.xml`;
    for (const root of roots) {
      const absDesc = join(root, descriptorRel);
      if (existsSync(absDesc)) {
        try {
          if (statSync(absDesc).isFile()) addPath(descriptorRel);
        } catch { /* ignore */ }
      }
      const discovered = [];
      collectRelFilesUnderDir(root, basePrefix, discovered);
      for (const f of discovered) addPath(f);
    }
    if (cleanGitRepo && existsSync(cleanGitRepo)) {
      const headTree = listGitHeadTree(cleanGitRepo, basePrefix);
      if (headTree === null) {
        throw new Error(`Не удалось получить состав формы "${basePrefix}" из git HEAD (${cleanGitRepo}).`);
      }
      if (readGitHeadBuffer(cleanGitRepo, descriptorRel) !== null) {
        addPath(descriptorRel);
      }
      for (const gp of headTree) {
        addPath(gp);
      }
    }
  }

  return [...byKey.values()].sort();
}

/**
 * Package a reproducible delivery build in `<buildRoot>/<taskId>/<YYYYMMDD>-<shortSha>-<seq>/`.
 */
export async function packageGitBuildArtifact({
  taskId,
  repoDir,
  fallbackRepoDir = '',
  buildRoot,
  baseRef = '',
  artifactKind = 'patch_xml',
  extensionName = '',
  allowBinaryCf = false,
  buildStubCf = true,
  binaryBuilder = null,
  checks = [],
  skippedChecks = [],
  autoCheckRunner = null,
  skipAutoChecks = false,
  compiledArtifactPath = '',
  sessionChangedFiles = null,
  targetFiles = null,
  mirrorFreshness = 'verified',
  platformVersion = '',
  gitRunner,
  statfsImpl,
  redactFn = defaultRedact,
  now = Date.now(),
} = {}) {
  let cleanTaskId;
  try {
    cleanTaskId = sanitizeTaskId(safeStr(taskId));
  } catch (err) {
    return { ok: false, code: err.code || 'INVALID_TASK_ID', error: err.message };
  }

  const kind = (safeStr(artifactKind).trim() || 'patch_xml').toLowerCase();
  if (!VALID_ARTIFACT_KINDS.includes(kind)) {
    return { ok: false, code: 'INVALID_ARTIFACT_KIND', error: `Неизвестный тип артефакта "${kind}". Допустимо: ${VALID_ARTIFACT_KINDS.join(', ')}.` };
  }
  if (kind === 'cf' && allowBinaryCf !== true) {
    return {
      ok: false,
      code: 'BINARY_CF_CONFIRM_REQUIRED',
      error: 'Сборка полного бинарного .cf отключена по умолчанию. Используйте artifactKind="patch_xml" или передайте allowBinaryCf: true явно.',
    };
  }
  const cleanCompiledPath = safeStr(compiledArtifactPath).trim();
  if (cleanCompiledPath && !existsSync(cleanCompiledPath)) {
    return {
      ok: false,
      code: 'COMPILED_ARTIFACT_NOT_FOUND',
      error: `Переданный compiledArtifactPath не найден: ${cleanCompiledPath}.`,
    };
  }
  if ((kind === 'epf' || kind === 'erf' || kind === 'cf') && !cleanCompiledPath) {
    return {
      ok: false,
      code: 'ARTIFACT_KIND_UNSUPPORTED',
      artifactKind: kind,
      error: `Сборка артефакта типа "${kind}" без готового compiledArtifactPath не поддерживается в onec_git_build. Для сборки автономного .epf/.erf/.cf используйте onec_build_artifact или передайте compiledArtifactPath; для XML-дельты, Stub-CF или расширения используйте artifactKind="patch_xml", "stub_cf" или "cfe".`,
    };
  }

  const absRepo = safeStr(repoDir).trim() ? resolve(safeStr(repoDir).trim()) : '';
  if (!absRepo || !existsSync(absRepo)) {
    return { ok: false, code: 'REPO_NOT_FOUND', error: `Локальный клон Git не найден: ${absRepo || '(не указан)'}` };
  }

  const resolvedBuildRoot = resolveDefaultBuildRoot(buildRoot);
  const minFreeGb = kind === 'cf' ? 6 : 2;
  const disk = checkDiskHeadroom([
    { label: 'buildRoot', path: resolvedBuildRoot, minFreeGb },
    { label: 'TEMP', path: tmpdir(), minFreeGb },
  ], { statfsImpl });
  if (!disk.ok) {
    return { ok: false, code: disk.code, diskChecks: disk.checks, error: disk.error };
  }

  ensureBuildRootExcludedFromGit(absRepo, resolvedBuildRoot);

  const locksDir = join(resolvedBuildRoot, '.locks');
  mkdirSync(locksDir, { recursive: true });
  const lockFile = join(locksDir, `${cleanTaskId}.lock`);
  const lockOwnerToken = `${process.pid}-${now}-${Math.random().toString(36).slice(2, 8)}`;
  const lockPayload = JSON.stringify({ pid: process.pid, ownerToken: lockOwnerToken, at: new Date(now).toISOString() });
  try {
    writeFileSync(lockFile, lockPayload, { flag: 'wx' });
  } catch (lockErr) {
    if (lockErr?.code !== 'EEXIST') {
      return { ok: false, code: 'BUILD_LOCK_FS_ERROR', error: `Ошибка создания lock-файла (${lockFile}): ${lockErr?.message || lockErr}` };
    }
    let recovered = false;
    const recoverLock = `${lockFile}.recover`;
    try {
      writeFileSync(recoverLock, String(process.pid), { flag: 'wx' });
      try {
        const meta = parseJsonStripBom(readFileSync(lockFile, 'utf8'));
        if (!isPidAlive(meta?.pid)) {
          rmSync(lockFile, { force: true });
          writeFileSync(lockFile, lockPayload, { flag: 'wx' });
          recovered = true;
        }
      } finally {
        try { rmSync(recoverLock, { force: true }); } catch { /* ignore */ }
      }
    } catch { /* another writer won */ }
    if (!recovered) {
      return {
        ok: false,
        code: 'BUILD_IN_PROGRESS',
        error: `Сборка для задачи ${cleanTaskId} уже выполняется (lock: ${lockFile}).`,
      };
    }
  }

  try {
    const cleanBaseRef = String(baseRef || '').trim();
    const diffTarget = cleanBaseRef && cleanBaseRef !== 'HEAD' ? cleanBaseRef : 'HEAD';
    const [shaRes, dateRes, branchRes, statusRes, diffRes, committedStatusRes] = await Promise.all([
      runGit(absRepo, ['rev-parse', 'HEAD'], { gitRunner }),
      runGit(absRepo, ['log', '-1', '--format=%cI'], { gitRunner }),
      runGit(absRepo, ['rev-parse', '--abbrev-ref', 'HEAD'], { gitRunner }),
      runGit(absRepo, ['status', '--porcelain=v1', '-z', '--untracked-files=all'], { gitRunner }),
      runGit(absRepo, ['diff', diffTarget], { gitRunner }),
      diffTarget !== 'HEAD'
        ? runGit(absRepo, ['diff', '--name-status', '-z', `${diffTarget}...HEAD`], { gitRunner })
        : Promise.resolve({ ok: true, stdout: '' }),
    ]);

    if (!statusRes.ok) {
      const cls = classify1cOperationError(statusRes.stderr);
      return {
        ok: false,
        code: 'GIT_STATUS_FAILED',
        error: `git status завершился с ошибкой: ${cls.firstLine || String(statusRes.stderr || '').slice(0, 300)}`,
      };
    }
    if (!diffRes.ok) {
      const cls = classify1cOperationError(diffRes.stderr);
      return {
        ok: false,
        code: 'GIT_DIFF_FAILED',
        error: `git diff ${diffTarget} завершился с ошибкой: ${cls.firstLine || String(diffRes.stderr || '').slice(0, 300)}`,
      };
    }
    if (!committedStatusRes.ok) {
      const cls = classify1cOperationError(committedStatusRes.stderr);
      return {
        ok: false,
        code: 'GIT_DIFF_FAILED',
        error: `git diff --name-status ${diffTarget}...HEAD завершился с ошибкой: ${cls.firstLine || String(committedStatusRes.stderr || '').slice(0, 300)}`,
      };
    }
    if (!shaRes.ok) {
      const cls = classify1cOperationError(shaRes.stderr);
      return {
        ok: false,
        code: 'GIT_HEAD_FAILED',
        error: `git rev-parse HEAD завершился с ошибкой: ${cls.firstLine || String(shaRes.stderr || '').slice(0, 300)}`,
      };
    }

    const baseSha = shaRes.stdout.trim();
    const shortSha = baseSha.slice(0, 8) || 'unknown';
    const mirrorCommitDate = dateRes.ok ? dateRes.stdout.trim() : '';
    const branch = branchRes.ok ? branchRes.stdout.trim() : '';
    const porcelain = parsePorcelainStatus(statusRes.stdout);
    const diffText = diffRes.stdout;
    const committedFiles = [];
    const committedDeleted = [];
    if (committedStatusRes.stdout) {
      const tokens = committedStatusRes.stdout.split('\0');
      for (let i = 0; i < tokens.length; i += 1) {
        const status = tokens[i];
        if (!status) continue;
        if (/^[RC]/.test(status)) {
          const oldPath = tokens[i + 1] || '';
          const newPath = tokens[i + 2] || '';
          i += 2;
          if (status.startsWith('R') && oldPath) committedDeleted.push(oldPath);
          if (newPath) committedFiles.push(newPath);
        } else {
          const filePath = tokens[i + 1] || '';
          i += 1;
          if (!filePath) continue;
          if (status === 'D') committedDeleted.push(filePath);
          else committedFiles.push(filePath);
        }
      }
    }

    const allDeletedFiles = [...new Set([...committedDeleted, ...porcelain.deleted])]
      .filter((relPath) => !existsSync(join(absRepo, relPath)))
      .sort();
    const changedFiles = [...new Set([...committedFiles, ...committedDeleted, ...porcelain.modified, ...porcelain.untracked, ...porcelain.deleted])].sort();
    const uncommittedFiles = [...new Set([...porcelain.modified, ...porcelain.untracked, ...porcelain.deleted])].sort();
    const filesToCopy = [...new Set([...committedFiles, ...porcelain.modified, ...porcelain.untracked])].sort();
    const changedBslFiles = changedFiles.filter((f) => /\.bsl$/i.test(String(f || '')));

    const normalizedSessionFiles = Array.isArray(sessionChangedFiles)
      ? [...new Set(sessionChangedFiles.map((f) => normalizeRepoRelPath(absRepo, f)).filter(Boolean))].sort()
      : null;
    const normalizedExplicitTargets = Array.isArray(targetFiles)
      ? [...new Set(targetFiles.map((f) => normalizeRepoRelPath(absRepo, f)).filter(Boolean))].sort()
      : null;
    const resolvedTargetFiles = normalizedExplicitTargets !== null
      ? normalizedExplicitTargets
      : (normalizedSessionFiles && normalizedSessionFiles.length > 0)
        ? normalizedSessionFiles
        : changedFiles;

    let foreignChangedFiles = [];
    if (uncommittedFiles.length > 0) {
      if (normalizedExplicitTargets !== null) {
        const expectedKeys = new Set(normalizedExplicitTargets.map(repoPathCompareKey));
        foreignChangedFiles = uncommittedFiles.filter((f) => !expectedKeys.has(repoPathCompareKey(f)));
      } else if (normalizedSessionFiles !== null) {
        const expectedKeys = new Set(normalizedSessionFiles.map(repoPathCompareKey));
        foreignChangedFiles = uncommittedFiles.filter((f) => !expectedKeys.has(repoPathCompareKey(f)));
      } else if (kind === 'cf' || Boolean(compiledArtifactPath)) {
        foreignChangedFiles = [...uncommittedFiles];
      }
    }
    let dirtyWorkspaceWarning = null;
    if (foreignChangedFiles.length > 0) {
      const preview = foreignChangedFiles.slice(0, 8).join(', ');
      const extra = foreignChangedFiles.length > 8 ? ` и ещё ${foreignChangedFiles.length - 8}` : '';
      dirtyWorkspaceWarning = `В рабочем клоне обнаружены посторонние незакоммиченные изменения (${foreignChangedFiles.length} ф.): ${preview}${extra}. Рекомендуется изолировать задачу через onec_git_build(operation="prepare_worktree").`;
    }

    if (changedFiles.length === 0 && !compiledArtifactPath) {
      return {
        ok: false,
        code: 'NO_CHANGES',
        error: `В репозитории ${absRepo} нет изменений относительно ${diffTarget} и не передан собранный артефакт.`,
      };
    }

    const taskBuildRoot = join(resolvedBuildRoot, cleanTaskId);
    const prevBuilds = listGitBuilds({ buildRoot: resolvedBuildRoot, taskId: cleanTaskId, limit: 1 });
    const previousBuildId = prevBuilds[0]?.buildId || null;

    const seq = nextBuildSequence(taskBuildRoot);
    const stamp = new Date(now).toISOString().slice(0, 10).replace(/-/g, '');
    const buildId = `${stamp}-${shortSha}-${seq}`;
    const buildDir = join(taskBuildRoot, buildId);
    const artifactDir = join(buildDir, 'artifact');
    const checksDir = join(buildDir, 'checks');
    mkdirSync(artifactDir, { recursive: true });
    mkdirSync(checksDir, { recursive: true });

    const patchParts = [];
    if (diffText.trim()) patchParts.push(diffText.trimEnd());
    for (const relUntracked of porcelain.untracked) {
      const chunk = formatUntrackedUnifiedDiff(absRepo, relUntracked);
      if (chunk) patchParts.push(chunk);
    }
    const patchContent = `${patchParts.join('\n\n')}\n`;
    const patchPath = join(buildDir, 'changes.patch');
    writeFileSync(patchPath, patchContent, 'utf8');
    const patchSha256 = sha256Text(patchContent);

    const resolvedFallbackRepo = resolveFallbackRepoDir(absRepo, fallbackRepoDir);
    const gitReadFailed = (err) => ({
      ok: false,
      code: 'GIT_READ_FAILED',
      buildDir,
      error: `Не удалось прочитать исходники из Git (${absRepo}): ${String(err?.message || err).slice(0, 400)}`,
    });

    let artifactPath = '';
    let artifactSha256 = '';
    let xmlDeltaSha256 = '';
    let fileHashes = {};
    const fullExtensionSnapshots = [];
    if (cleanCompiledPath) {
      const destFile = join(artifactDir, basename(cleanCompiledPath));
      copyFileSync(cleanCompiledPath, destFile);
      artifactPath = destFile;
      artifactSha256 = await sha256File(destFile);
    } else {
      const deltaDir = join(artifactDir, 'xml-delta');
      mkdirSync(deltaDir, { recursive: true });
      // Include complete form bundles (descriptor, Ext/Form.xml, Module.bsl, etc.) so partial apply never clears form modules.
      let expandedFilesToCopy;
      try {
        expandedFilesToCopy = expandFormBundleRelPaths(
          filesToCopy,
          [absRepo, resolvedFallbackRepo].filter(Boolean),
          { deletedFiles: allDeletedFiles, gitRepoDir: absRepo },
        );
      } catch (err) {
        return gitReadFailed(err);
      }
      const touchedExtDirs = new Set();
      for (const relFile of allDeletedFiles) {
        const extMatch = String(relFile).replace(/\\/g, '/').match(/^extensions\/([^/]+)\//i);
        if (extMatch) touchedExtDirs.add(extMatch[1]);
      }
      const fromHead = [];
      for (const relFile of expandedFilesToCopy) {
        const extMatch = String(relFile).replace(/\\/g, '/').match(/^extensions\/([^/]+)\//i);
        if (extMatch) touchedExtDirs.add(extMatch[1]);
        const dstFile = join(deltaDir, relFile);
        const srcFile = join(absRepo, relFile);
        if (existsSync(srcFile)) {
          if (statSync(srcFile).isDirectory()) continue;
          mkdirSync(dirname(dstFile), { recursive: true });
          copyFileSync(srcFile, dstFile);
          continue;
        }
        if (resolvedFallbackRepo) {
          const fbFile = join(resolvedFallbackRepo, relFile);
          if (existsSync(fbFile) && !statSync(fbFile).isDirectory()) {
            mkdirSync(dirname(dstFile), { recursive: true });
            copyFileSync(fbFile, dstFile);
            continue;
          }
        }
        fromHead.push({ gitPath: relFile, dst: dstFile });
      }
      try {
        await extractGitHeadFiles(absRepo, fromHead);
      } catch (err) {
        return gitReadFailed(err);
      }
      for (const extDirName of touchedExtDirs) {
        const directRel = `extensions/${extDirName}`;
        const nestedRel = `extensions/${extDirName}/src`;
        const hasDirect = existsSync(join(absRepo, directRel, 'Configuration.xml'))
          || (resolvedFallbackRepo && existsSync(join(resolvedFallbackRepo, directRel, 'Configuration.xml')))
          || readGitHeadBuffer(absRepo, `${directRel}/Configuration.xml`) !== null;
        const hasNested = !hasDirect && (
          existsSync(join(absRepo, nestedRel, 'Configuration.xml'))
          || (resolvedFallbackRepo && existsSync(join(resolvedFallbackRepo, nestedRel, 'Configuration.xml')))
          || readGitHeadBuffer(absRepo, `${nestedRel}/Configuration.xml`) !== null
        );
        const chosenRel = hasDirect ? directRel : (hasNested ? nestedRel : '');
        if (!chosenRel) continue;
        const dstExtDir = join(deltaDir, chosenRel);
        let mat;
        try {
          mat = await materializeTreeOverlay({
            repoDir: absRepo,
            relPrefix: chosenRel,
            dstDir: dstExtDir,
            fallbackRepoDir: resolvedFallbackRepo,
            deletedFiles: allDeletedFiles,
          });
        } catch (err) {
          return gitReadFailed(err);
        }
        if (mat.complete) {
          fullExtensionSnapshots.push(extDirName);
        }
      }
      const hashed = await computeDirFileHashes(deltaDir);
      fileHashes = hashed.fileHashes;
      xmlDeltaSha256 = hashed.aggregateSha256;
      artifactPath = deltaDir;
      artifactSha256 = xmlDeltaSha256;
    }

    const externalChecks = Array.isArray(checks) ? checks.map((c) => ({ ...(c && typeof c === 'object' ? c : {}), _checkSource: 'external' })) : [];
    const allChecks = [...externalChecks];
    const allSkippedChecks = Array.isArray(skippedChecks) ? [...skippedChecks] : [];
    const changedObjects = extract1cObjectNames(changedFiles);
    const xmlDeltaDir = join(artifactDir, 'xml-delta');
    const hasXmlDelta = existsSync(xmlDeltaDir);
    if (!skipAutoChecks && typeof autoCheckRunner === 'function') {
      try {
        const autoRes = await autoCheckRunner({
          repoDir: absRepo,
          deltaDir: hasXmlDelta ? xmlDeltaDir : '',
          hasXmlDelta,
          compiledArtifact: Boolean(compiledArtifactPath && existsSync(compiledArtifactPath)),
          changedFiles,
          changedBslFiles,
          changedObjects,
        });
        if (Array.isArray(autoRes?.checks)) {
          allChecks.push(...autoRes.checks.map((c) => ({ ...(c && typeof c === 'object' ? c : {}), _checkSource: 'auto' })));
        }
        if (Array.isArray(autoRes?.skippedChecks)) allSkippedChecks.push(...autoRes.skippedChecks);
      } catch (err) {
        allSkippedChecks.push(`auto-checks error: ${String(err?.message || err).slice(0, 160)}`);
      }
    }

    let binaryArtifacts = [];
    const binaryWarnings = [];
    let resolvedKind = kind;
    let resolvedExtensionName = String(extensionName || '');
    if (!compiledArtifactPath && buildStubCf !== false && typeof binaryBuilder === 'function') {
      try {
        const binRes = await binaryBuilder({
          repoDir: absRepo,
          fallbackRepoDir: resolvedFallbackRepo,
          changedFiles,
          deletedFiles: allDeletedFiles,
          artifactDir,
          buildDir,
          taskId: cleanTaskId,
          buildStubCfEnabled: buildStubCf !== false,
          platformVersion,
        });
        if (Array.isArray(binRes?.artifacts)) binaryArtifacts = binRes.artifacts;
        if (Array.isArray(binRes?.warnings)) binaryWarnings.push(...binRes.warnings);
        if (binaryArtifacts.length > 0) {
          const hasStubCf = binaryArtifacts.some((a) => a.kind === 'stub_cf');
          const cfeItems = binaryArtifacts.filter((a) => a.kind === 'cfe');
          if (hasStubCf && cfeItems.length > 0) {
            resolvedKind = 'stub_cf+cfe';
          } else if (cfeItems.length > 0) {
            resolvedKind = 'cfe';
            if (!resolvedExtensionName && cfeItems[0]?.extensionName) {
              resolvedExtensionName = cfeItems[0].extensionName;
            }
          } else if (hasStubCf) {
            resolvedKind = 'stub_cf';
          }
          const primaryBin = binaryArtifacts[0];
          if (primaryBin?.file) {
            artifactPath = join(buildDir, primaryBin.file);
            if (primaryBin.sha256) artifactSha256 = primaryBin.sha256;
          }
        }
      } catch (err) {
        binaryWarnings.push(`Ошибка сборки бинарного артефакта (сохранён xml-delta/ + changes.patch): ${String(err?.message || err).slice(0, 200)}`);
      }
    }
    if (!cleanCompiledPath && (kind === 'stub_cf' || kind === 'cfe')) {
      const hasRequestedBinary = binaryArtifacts.some((a) => a.kind === kind);
      if (!hasRequestedBinary) {
        return {
          ok: false,
          code: 'BINARY_ARTIFACT_BUILD_FAILED',
          artifactKind: kind,
          buildDir,
          binaryWarnings,
          error: `Запрошенный тип артефакта "${kind}" не был собран (${binaryWarnings.join('; ') || 'бинарный сборщик отключён или не вернул целевой артефакт'}).`,
        };
      }
    }

    const normalizedChecks = [];
    const checkSources = [];
    for (let i = 0; i < allChecks.length; i += 1) {
      const c = allChecks[i] && typeof allChecks[i] === 'object' ? allChecks[i] : {};
      const rawName = safeStr(c.name).trim() || `check-${i + 1}`;
      const name = rawName.replace(/[^A-Za-z0-9._-]+/g, '_');
      let status = (safeStr(c.status).trim() || 'PASS').toUpperCase();
      const hasFilesCheckedProp = c.filesChecked !== undefined;
      const validPositiveFilesChecked = Number.isInteger(c.filesChecked) && c.filesChecked > 0;
      const filesChecked = Number.isInteger(c.filesChecked) ? c.filesChecked : undefined;
      const isBslCheck = /bsl[-_]?analyzer/i.test(name);
      const checkVerified = c.verified === true && c.degraded !== true && c.bslCheckDegraded !== true;
      if (isBslCheck && status === 'PASS' && (!checkVerified || (changedBslFiles.length > 0 && hasFilesCheckedProp && !validPositiveFilesChecked))) {
        status = 'UNVERIFIED';
      }
      const details = redactFn(safeStr(c.details));
      const logFile = join(checksDir, `${name}.txt`);
      writeFileSync(logFile, details || status, 'utf8');
      normalizedChecks.push({
        name,
        status,
        ...(isBslCheck ? { verified: checkVerified && status === 'PASS' } : {}),
        ...(filesChecked !== undefined ? { filesChecked } : {}),
        durationMs: typeof c.durationMs === 'number' && Number.isFinite(c.durationMs) ? c.durationMs : 0,
        logFile: relative(buildDir, logFile).replace(/\\/g, '/'),
      });
      checkSources.push(c._checkSource || 'external');
    }

    const passedChecks = normalizedChecks.filter((c) => c.status === 'PASS').length;
    const failedChecks = normalizedChecks.filter((c) => c.status === 'FAIL' || c.status === 'FAILED').length;
    const unverifiedChecks = normalizedChecks.filter((c) => c.status === 'UNVERIFIED').length;
    const bslChecksWithSource = normalizedChecks
      .map((c, idx) => ({ c, src: checkSources[idx] }))
      .filter(({ c }) => /bsl[-_]?analyzer/i.test(c.name));
    let bslStatus = 'NOT_APPLICABLE';
    if (changedBslFiles.length > 0) {
      if (bslChecksWithSource.some(({ c }) => c.status === 'FAIL' || c.status === 'FAILED')) {
        bslStatus = 'FAILED';
      } else if (
        !skipAutoChecks
        && bslChecksWithSource.some(({ c, src }) => src === 'auto' && c.status === 'PASS' && c.verified === true && Number.isInteger(c.filesChecked) && c.filesChecked > 0)
      ) {
        bslStatus = 'PASS';
      } else {
        bslStatus = 'UNVERIFIED';
      }
    } else if (bslChecksWithSource.some(({ c }) => c.status === 'FAIL' || c.status === 'FAILED')) {
      bslStatus = 'FAILED';
    } else if (bslChecksWithSource.some(({ c }) => c.status === 'PASS')) {
      bslStatus = 'PASS';
    }
    const hasUnverifiedBsl = changedBslFiles.length > 0 && bslStatus === 'UNVERIFIED';
    const verified = failedChecks === 0 && unverifiedChecks === 0 && !hasUnverifiedBsl;
    const checksSummary = {
      total: normalizedChecks.length,
      passed: passedChecks,
      failed: failedChecks,
      unverified: unverifiedChecks,
      skipped: allSkippedChecks.length,
      bslStatus,
      verified,
      allPassed: verified,
    };

    const manifest = {
      schemaVersion: 1,
      buildId,
      taskId: cleanTaskId,
      sequence: seq,
      previousBuildId,
      createdAt: new Date(now).toISOString(),
      source: {
        repoDir: absRepo,
        branch,
        baseSha,
        shortSha,
        mirrorCommitDate,
        mirrorFreshness,
      },
      platformVersion: String(platformVersion || ''),
      artifactKind: resolvedKind,
      extensionName: resolvedExtensionName,
      artifactPath: relative(buildDir, artifactPath).replace(/\\/g, '/'),
      artifactSha256,
      ...(xmlDeltaSha256 ? { xmlDeltaSha256 } : {}),
      fileHashes,
      patchSha256,
      buildStubCfEnabled: buildStubCf !== false,
      binaryArtifacts,
      binaryWarnings,
      fullExtensionSnapshots,
      changedFilesCount: changedFiles.length,
      targetFiles: resolvedTargetFiles,
      changedFiles,
      deletedFiles: allDeletedFiles,
      foreignChangedFiles,
      dirtyWorkspaceWarning,
      changedObjects,
      checks: normalizedChecks,
      checksSummary,
      skippedChecks: allSkippedChecks.map(String),
    };
    const manifestPath = join(buildDir, 'manifest.json');
    writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

    const stubCfItem = binaryArtifacts.find((a) => a.kind === 'stub_cf');
    const cfeItems = binaryArtifacts.filter((a) => a.kind === 'cfe');
    const applyInstructions = [];
    if (stubCfItem) {
      applyInstructions.push(
        `1. **Основная конфигурация (Stub-CF):** в Конфигураторе откройте «Конфигурация → Сравнить, объединить с конфигурацией из файла…» и выберите \`${stubCfItem.file}\`.`,
        `2. В окне сравнения нажмите **«Действия → Загрузить настройки из файла…»** и выберите \`${stubCfItem.mergeSettingsFile}\` — галки с заглушек снимутся автоматически, останутся только целевые объекты.`,
      );
    }
    if (cfeItems.length > 0) {
      applyInstructions.push(
        `${applyInstructions.length + 1}. **Расширения (.cfe):** в Конфигураторе откройте список расширений и загрузите из файла: ${cfeItems.map((c) => `\`${c.file}\``).join(', ')}.`,
      );
    }
    if (applyInstructions.length === 0) {
      applyInstructions.push(
        resolvedKind === 'epf' || resolvedKind === 'erf'
          ? '1. Откройте файл из `artifact/` в 1С:Предприятие в удобный момент и выполните проверку.'
          : resolvedKind === 'cfe' && compiledArtifactPath
            ? '1. В Конфигураторе откройте список расширений и загрузите `.cfe` из `artifact/`.'
            : '1. В Конфигураторе выполните «Сравнить, объединить с конфигурацией из файлов» для каталога `artifact/xml-delta/` (или примените `changes.patch` к рабочей копии) и обновите БД.',
      );
    }
    applyInstructions.push(`${applyInstructions.length + 1}. При обнаружении замечаний передайте текст ошибки агенту — следующая сборка будет создана в новом каталоге без перезаписи текущей.`);

    const readmeLines = [
      `# Сборка ${cleanTaskId} · #${seq} (${buildId})`,
      '',
      `- **Базовый коммит:** \`${shortSha}\` (ветка \`${branch || 'HEAD'}\`, дата зеркала: ${mirrorCommitDate || 'неизвестна'}, свежесть: \`${mirrorFreshness}\`)`,
      `- **Тип артефакта:** \`${resolvedKind}\`${resolvedExtensionName ? ` (расширение \`${resolvedExtensionName}\`)` : ''}`,
      `- **Артефакт:** \`${manifest.artifactPath}\` (SHA-256: \`${artifactSha256}\`)`,
      ...(stubCfItem ? [`- **Настройки объединения:** \`${stubCfItem.mergeSettingsFile}\` (целей: ${stubCfItem.targets?.length ?? 0}, заглушек: ${stubCfItem.stubsCount ?? 0})`] : []),
      ...cfeItems.map((c) => `- **Расширение (.cfe):** \`${c.file}\` (\`${c.extensionName}\`, SHA-256: \`${c.sha256}\`)`),
      `- **Патч:** \`changes.patch\` (SHA-256: \`${patchSha256}\`)`,
      previousBuildId ? `- **Предыдущая сборка:** \`${previousBuildId}\`` : null,
      '',
      '## Изменённые объекты 1С',
      ...(changedObjects.length > 0 ? changedObjects.map((o) => `- \`${o}\``) : changedFiles.slice(0, 30).map((f) => `- \`${f}\``)),
      '',
      '## Проверки',
      ...(normalizedChecks.length > 0
        ? normalizedChecks.map((c) => `- **${c.name}**: \`${c.status}\` (${c.durationMs} мс) — \`${c.logFile}\``)
        : ['- Проверки не передавались в пакет сборки.']),
      ...(manifest.skippedChecks.length > 0
        ? ['', '### Пропущенные проверки', ...manifest.skippedChecks.map((s) => `- ${s}`)]
        : []),
      ...(binaryWarnings.length > 0
        ? ['', '### Предупреждения бинарной сборки', ...binaryWarnings.map((w) => `- ${w}`)]
        : []),
      ...(dirtyWorkspaceWarning
        ? ['', '### Предупреждение о состоянии рабочего клона', `- ${dirtyWorkspaceWarning}`]
        : []),
      '',
      '## Порядок ручного применения в личной ИБ',
      ...applyInstructions,
    ].filter((l) => l !== null);
    writeFileSync(join(buildDir, 'README.md'), `${redactFn(readmeLines.join('\n'))}\n`, 'utf8');

    return {
      ok: true,
      buildId,
      taskId: cleanTaskId,
      sequence: seq,
      buildDir,
      artifactPath,
      sha256: artifactSha256,
      manifestPath,
      manifest,
      binaryArtifacts,
      binaryWarnings,
      foreignChangedFiles,
      dirtyWorkspaceWarning,
      checks: normalizedChecks,
      checksSummary,
      bslStatus,
      verified,
      previousBuildId,
    };
  } finally {
    try {
      const meta = parseJsonStripBom(readFileSync(lockFile, 'utf8'));
      if (!meta?.ownerToken || meta.ownerToken === lockOwnerToken) {
        rmSync(lockFile, { force: true });
      }
    } catch { /* ignore */ }
  }
}

/**
 * List packaged builds under `<buildRoot>` sorted newest first.
 */
export function listGitBuilds({ buildRoot, taskId = '', limit = 20 } = {}) {
  const resolvedBuildRoot = resolveDefaultBuildRoot(buildRoot);
  if (!existsSync(resolvedBuildRoot)) return [];
  const cap = Math.max(1, Math.min(200, (typeof limit === 'number' && Number.isFinite(limit) ? limit : 20)));
  const out = [];

  const cleanTask = typeof taskId === 'string' ? taskId.trim() : '';
  const taskDirs = cleanTask
    ? [join(resolvedBuildRoot, cleanTask)]
    : readdirSync(resolvedBuildRoot, { withFileTypes: true })
        .filter((d) => d.isDirectory() && !d.name.startsWith('_') && !d.name.startsWith('.'))
        .map((d) => join(resolvedBuildRoot, d.name));

  for (const tDir of taskDirs) {
    if (!existsSync(tDir)) continue;
    let runs = [];
    try { runs = readdirSync(tDir, { withFileTypes: true }); } catch { continue; }
    for (const run of runs) {
      if (!run.isDirectory()) continue;
      const runDir = join(tDir, run.name);
      const manifestPath = join(runDir, 'manifest.json');
      if (!existsSync(manifestPath)) continue;
      try {
        const m = parseJsonStripBom(readFileSync(manifestPath, 'utf8'));
        if (!validateGitBuildManifest(m).ok) continue;
        out.push({
          buildId: typeof m.buildId === 'string' && m.buildId ? m.buildId : run.name,
          taskId: typeof m.taskId === 'string' && m.taskId ? m.taskId : basename(tDir),
          sequence: typeof m.sequence === 'number' && Number.isFinite(m.sequence) ? m.sequence : 0,
          createdAt: typeof m.createdAt === 'string' ? m.createdAt : '',
          artifactKind: typeof m.artifactKind === 'string' && m.artifactKind ? m.artifactKind : 'patch_xml',
          artifactPath: typeof m.artifactPath === 'string' ? m.artifactPath : '',
          artifactSha256: typeof m.artifactSha256 === 'string' ? m.artifactSha256 : '',
          shortSha: typeof m.source?.shortSha === 'string' ? m.source.shortSha : '',
          mirrorFreshness: typeof m.source?.mirrorFreshness === 'string' ? m.source.mirrorFreshness : 'unknown',
          changedFilesCount: typeof m.changedFilesCount === 'number' && Number.isFinite(m.changedFilesCount) ? m.changedFilesCount : 0,
          changedObjects: Array.isArray(m.changedObjects) ? m.changedObjects.filter((x) => typeof x === 'string') : [],
          checks: Array.isArray(m.checks) ? m.checks : [],
          previousBuildId: typeof m.previousBuildId === 'string' ? m.previousBuildId : null,
          buildDir: runDir,
        });
      } catch {
        // skip unreadable manifest
      }
    }
  }

  out.sort((a, b) => (typeof b.createdAt === 'string' ? b.createdAt : '').localeCompare(typeof a.createdAt === 'string' ? a.createdAt : ''));
  return out.slice(0, cap);
}

/**
 * Remove old build directories older than `maxAgeDays` (default 14 days).
 */
export function pruneOldGitBuilds({ buildRoot, maxAgeDays = 14, now = Date.now() } = {}) {
  const resolvedBuildRoot = resolveDefaultBuildRoot(buildRoot);
  const res = { scanned: 0, removed: 0, failed: 0 };
  if (!existsSync(resolvedBuildRoot)) return res;
  const cutoff = now - Math.max(1, Number(maxAgeDays) || 14) * 24 * 60 * 60 * 1000;

  for (const taskEnt of readdirSync(resolvedBuildRoot, { withFileTypes: true })) {
    if (!taskEnt.isDirectory() || taskEnt.name.startsWith('.') || taskEnt.name.startsWith('_')) continue;
    const tDir = join(resolvedBuildRoot, taskEnt.name);
    for (const runEnt of readdirSync(tDir, { withFileTypes: true })) {
      if (!runEnt.isDirectory()) continue;
      res.scanned += 1;
      const runDir = join(tDir, runEnt.name);
      const mPath = join(runDir, 'manifest.json');
      if (!existsSync(mPath)) continue;
      try {
        const m = parseJsonStripBom(readFileSync(mPath, 'utf8'));
        if (m?.schemaVersion !== 1 || m?.taskId !== taskEnt.name || m?.buildId !== runEnt.name) continue;
        const st = statSync(runDir);
        if (st.mtimeMs > cutoff) continue;
        rmSync(runDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 150 });
        if (existsSync(runDir)) res.failed += 1;
        else res.removed += 1;
      } catch {
        res.failed += 1;
      }
    }
  }
  return res;
}

export const CR_SANDBOX_WRITE_OPERATIONS = Object.freeze([
  'sync_workspace', 'sync_and_apply', 'apply_dev', 'pull_from_dev', 'prepare_cr_push',
  'lock_objects', 'unlock_objects', 'release_base_a', 'dump_cf', 'activate_ibcmd_auth', 'manage_slot',
]);

export const CR_REPO_WRITE_OPERATIONS = Object.freeze([
  'lock', 'update', 'commit', 'unlock', 'dump', 'dump-files', 'load-files', 'update-db',
]);

/**
 * Resolve active delivery mode (`git_build` vs `cr_two_base`).
 * `strictGitBuild` is true when user explicitly works via Local Git -> `build/` with a configured clone.
 */
export function resolveDeliveryContext(devKit = null) {
  const dk = devKit && typeof devKit === 'object' ? devKit : {};
  const gb = normalizeGitBuildConfig(dk.gitBuild);
  const mode = dk.deliveryMode === 'cr_two_base' ? 'cr_two_base' : 'git_build';
  const activeRepo = gb.repos.find((r) => r.id === gb.activeRepoId) || gb.repos[0] || null;
  const hasCr = Boolean(dk.crRepo?.enabled || (Array.isArray(dk.crProfiles) && dk.crProfiles.length > 0));
  const strictGitBuild = mode === 'git_build' && Boolean(activeRepo) && (dk.deliveryMode === 'git_build' || !hasCr);
  return { mode, strictGitBuild, activeRepo, hasCr, reposCount: gb.repos.length };
}

/** Prompt lines describing the active 1C delivery mode. */
export function describeDeliveryModeForPrompt(delivery) {
  const d = delivery || {};
  if (d.strictGitBuild) {
    const repo = d.activeRepo || {};
    return [
      `- Режим доставки 1С: «Локальный Git → build/» (git_build). Активный клон: ${repo.name || repo.id || '—'}${repo.repoDir ? ` (${repo.repoDir})` : ''}${repo.targetStandId ? `, тестовая база клона: ${repo.targetStandId}` : ''}. Проверить актуальный статус: \`onec_git_build(operation="status")\` или \`onec_kit_help(section="full")\`.`,
      '- В режиме `git_build` работай через локальный Git и `onec_git_build`: `status` → `pull` (`--ff-only`) → `prepare_worktree` → правки → проверки → `build` → `apply_partial` (только в dev-базу с `allowAgentPartialLoad`). Не переходи на Хранилище 1С (`onec_cr_sandbox_sync` / `onec_cr_repo_ops`) без прямой просьбы пользователя (`userRequestedCr=true`).',
      '- Не сбрасывай основной клон (`git reset --hard`, `git clean`) и не делай повторных полных клонов; изолируй задачи через `prepare_worktree` и собирай дельту через `build`.',
    ];
  }
  if (d.mode === 'cr_two_base') {
    return ['- Режим доставки 1С: «Хранилище и две базы» (cr_two_base): Хранилище → База А → XML/Git → База Б через `onec_cr_sandbox_sync`.'];
  }
  return [];
}

/**
 * Block mutating CR operations in strict `git_build` mode unless `userRequestedCr === true`.
 */
export function checkGitBuildCrGuard(devKit, tool, args = {}) {
  const op = String(args?.operation || '').trim();
  const list = tool === 'repo_ops' ? CR_REPO_WRITE_OPERATIONS : CR_SANDBOX_WRITE_OPERATIONS;
  if (!list.includes(op)) return null;
  if (args?.userRequestedCr === true) return null;
  const delivery = resolveDeliveryContext(devKit);
  if (!delivery.strictGitBuild) return null;
  const repo = delivery.activeRepo || {};
  return {
    ok: false,
    code: 'DELIVERY_MODE_GIT_BUILD',
    operation: op,
    deliveryMode: 'git_build',
    activeRepoId: repo.id || '',
    error: `Выбран режим доставки «Локальный Git → build/» (активный клон: ${repo.name || repo.id || '—'}). Операция Хранилища 1С «${op}» заблокирована: используйте onec_git_build (status, pull, prepare_worktree, build, apply_partial). Если пользователь прямо попросил работать с Хранилищем, повторите вызов с userRequestedCr=true.`,
  };
}
