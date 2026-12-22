// Host half for @open-1c-ai/dsh-kit-manager v0.6.1 (zero external npm deps).
import { execFile, execFileSync, spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  AutoSyncScheduler,
  autoConnectPlatformHelp,
  buildAgentPreview,
  buildCrRuntimeState,
  defaultKitUiStatePath,
  defaultOnecLiteStatePath,
  defaultStandsFilePath,
  detectInstalledPlatforms,
  detectOnecLiteInstallations,
  detectSafeProjectRoot,
  detectWorkspaceFormat,
  discoverExtensions,
  downloadRipgrepFromGitHub,
  exportTeamPreset,
  getAugmentedPath,
  importTeamPreset,
  inspectBslServer,
  inspectConnectedState,
  inspectDiskSpace,
  inspectFtsStatuses,
  normalizeBaseStandUrl,
  normalizeCrState,
  normalizeScopeConfig,
  openPathPickerDialog,
  probeRemoteOnecLite,
  pruneOrphanFtsIndexes,
  readOnecLiteState,
  readStandsRegistry,
  readUiState,
  recordCrLastRun,
  removeCrProfile,
  removeStand,
  removeWorkspace,
  resolveOnecLiteRuntime,
  resolveToolExecutable,
  scanIbasesV8i,
  setActiveWorkspace,
  setDefaultStand,
  setGlobalOnecLiteSettings,
  switchCrProfile,
  syncGlobalTeamRules,
  syncProjectRules,
  syncV8ProjectJson,
  updateUiState,
  upsertCrProfile,
  upsertStand,
  upsertWorkspace,
  validateCleanHttpUrl,
  validateEnvVarName,
} from './kit-state.js';
import { findActiveJobForWorkspace, killTrackedProcess, resolveDetachedJobOutcome } from './cr-job-tracker.js';
import { executeCrRepoOperation, validateCrRepoOperation } from './cr-repo-manager.js';
import { cleanupStaleWorkbenchTempEntries, executeCrSandboxSync } from './cr-sandbox-sync.js';
import { readOfficeOrPdfDocument } from './document-reader.js';
import { EvidenceLedger, evaluateToolEvidence, writeEvidenceReceiptHtml } from './evidence-receipt.js';
import { startNativeDshJob } from './native-job.js';
import { installNetworkWorkspaceAclGuard } from './network-workspace-acl.js';
import { installMcpSecretRedactor } from './mcp-secret-redactor.js';
import { createSessionTaskTitler } from './session-task-title.js';
import { inspectBuildOutput } from './build-output-check.js';
import { parseExplicitLines, parseBslMethods } from './bsl-change-scope.js';
import {
  checkGitBuildCrGuard,
  cloneOrSyncGitBuildRepo,
  describeDeliveryModeForPrompt,
  getGitBuildStatus,
  isGitWorktreeOfRepo,
  listGitBuilds,
  normalizeGitBuildConfig,
  packageGitBuildArtifact,
  parseJsonStripBom,
  prepareGitBuildWorktree,
  pruneOldGitBuilds,
  pullGitBuildSource,
  resolveDefaultBuildRoot,
  resolveDeliveryContext,
  scanLocalGitRepos,
  validateGitBuildManifest,
} from './git-build-manager.js';
import { getPhysicalInfobaseKey } from './infobase-lock.js';
import {
  CODE_LINKS_PROMPT,
  CODE_LINKS_SECTION_NAME,
  CODE_LINKS_SECTION_ORDER,
  invokeHostOnecLiteTool,
  snapshotOnecSource,
} from './onec-source-cache.js';
import { applyPartialChangesToStand } from './partial-apply-manager.js';
import { repairSessionHistories } from './session-history-repair.js';
import { JobStatusThrottle } from './sandbox-hardening.js';
import { buildBinaryArtifactsForGitBuild, buildExtensionCfe, resolveFallbackRepoDir } from './stub-cf-builder.js';
import { normalizeVanessaConfig } from './vanessa-defaults.js';
import { resolveFeaturesDir, runVanessaTests } from './vanessa-runner.js';
import { findIbcmdNear, runYaxunitTests } from './yaxunit-runner.js';
import {
  DEFAULT_GUARDS_CONFIG,
  METADATA_XML_GUARD_MODES,
  check1cXmlSourceIntegrity as checkXmlUuidsFallback,
  checkBslOrQuerySnippet,
  checkBslPathWithRustAnalyzer,
  detectOnecWorkspace,
  installOnecGuards,
  normalizeGuardsConfig,
  normalizeMetadataXmlGuardMode,
} from './onec-guards.js';
import { installPiiGuardMiddleware } from './pii-guard.js';
import {
  DEFAULT_UNSAFE_ACTION_PROTECTION_REGEX,
  build1cExternalArtifact,
  check1cXmlSourceIntegrity,
  inspect1cClientConfCfg,
  parse1cCheckConfigProblems,
  resolveDefault1cClientConfPath,
  resolvePreferred1cExecutable,
  resolvePreferredIbcmd,
  selectPreferredPlatformEntry,
  syncUnsafeActionProtectionConfCfg,
  validateUnsafeActionRegex,
} from './platform-tools.js';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_KIT_ROOT = resolve(__dirname, '..', '..');

export const PLUGIN_VERSION = '0.6.1';
export const name = '@open-1c-ai/dsh-kit-manager';
export const inject = ['webServer'];

export const UNIVERSAL_1C_SYNTAX_POLICY = [
  '## Политика разработки и проверки 1С (open-1c-ai-kit)',
  '- **Справка платформы (.hbk):** сверяй синтаксис встроенного языка, языка запросов и методов платформы по справке активной версии (`platform_versions` -> `platform_search` / `platform_get_document` / `platform_docinfo`), не пиши по памяти.',
  '- **СТОП-правило для асинхронных коллбэков:** перед записью `Начать*`, `Показать*`, `ОписаниеОповещения`, `ОповещениеПриЗакрытии`, `Обещание` проверь в `.hbk` точное число параметров обработчика и обязательно добавь модификатор `Экспорт`.',
  '- **Метаданные (`onec_lite`):** проверяй реальные реквизиты, длины `CodeLength`/`DescriptionLength`, индексы и перехваты (`get_object`, `get_metadata_indexes`, `read_routine`).',
  '- **Проверка BSL (`onec_check_bsl`):** прогоняй сгенерированные сниппеты/запросы (`code`) и изменённые `.bsl` файлы (`path`) через локальный Rust `bsl-analyzer` до сдачи ответа.',
].join('\n');

export const ENGINEERING_CYCLE_POLICY = [
  '## Инженерный цикл разработки 1С (opt-in)',
  '- **До кода:** зафиксируй границы изменений и контракты (скиллы `1c-minimal-change` / `1c-openspec-flow`), проверь все точки входа и перехваты CFE.',
  '- **Реализация:** вноси минимальный обратимый diff без попутного рефакторинга; сначала воспроизводи дефект/контракт тестом (`onec_run_tests` / `onec_run_vanessa`).',
  '- **Доказательная сдача:** не заявляй «готово» без свежего вывода `onec_check_bsl` (полный файл), `onec_check_xml_integrity`, `onec_git_build` / автотестов и акта `/receipt` после последней правки.',
].join('\n');

export async function executeSyncAndApplyFlow(runSandboxOp, args = {}, onProgress = null) {
  onProgress?.({ stage: 'sync_workspace', stageLabel: 'Шаг 1/2: Выгрузка из Хранилища (sync_workspace)' });
  const syncRes = await runSandboxOp({ ...args, operation: 'sync_workspace' });
  const syncDryRun = Boolean(args.dryRun === true || syncRes?.dryRun === true);
  if (!syncRes?.ok || syncRes?.inProgress) {
    if (syncRes?.inProgress) {
      return {
        ...syncRes,
        ok: true,
        inProgress: true,
        applyDevPending: true,
        ...(syncDryRun ? { dryRun: true, baseBUpdated: false } : { baseBUpdated: false }),
        operation: 'sync_and_apply',
        syncResult: syncRes,
        summary: `${syncRes.summary || 'Выгрузка sync_workspace продолжается в фоне.'} Шаг apply_dev ещё НЕ выполнен — дождитесь завершения выгрузки (job_status), затем вызовите apply_dev.`,
      };
    }
    return {
      ...syncRes,
      ...(syncDryRun ? { dryRun: true, baseBUpdated: false } : { baseBUpdated: false }),
      operation: 'sync_and_apply',
      syncResult: syncRes,
    };
  }
  const applyFullImport = Boolean(args.fullImport || syncRes.initialFullDump);
  onProgress?.({ stage: 'apply_dev', stageLabel: 'Шаг 2/2: Заливка в Базу Б (apply_dev)' });
  const applyRes = await runSandboxOp({ ...args, operation: 'apply_dev', fullImport: applyFullImport });
  const isDryRun = Boolean(syncDryRun || applyRes?.dryRun === true);
  const applySkipped = Boolean(applyRes?.skipped);
  if (isDryRun) {
    return {
      ok: Boolean(applyRes?.ok),
      dryRun: true,
      operation: 'sync_and_apply',
      fullImport: applyFullImport,
      baseBUpdated: false,
      syncResult: syncRes,
      applyResult: applyRes,
      summary: applyRes?.ok
        ? `[DRY-RUN] sync_workspace + apply_dev не выполняли запись в диск или Базу Б. ${applyRes.summary || ''}`.trim()
        : (applyRes?.error || 'Ошибка на этапе apply_dev (dryRun)'),
      ...(applyRes?.ok ? {} : { error: applyRes?.error || 'Ошибка на этапе apply_dev (dryRun)' }),
    };
  }
  return {
    ok: Boolean(applyRes?.ok),
    operation: 'sync_and_apply',
    fullImport: applyFullImport,
    ...(applySkipped ? { skipped: true, baseBUpdated: false } : { baseBUpdated: Boolean(applyRes?.ok) }),
    syncResult: syncRes,
    applyResult: applyRes,
    summary: applyRes?.ok
      ? (applySkipped
        ? `sync_workspace завершён; apply_dev пропущен (изменений для Базы Б нет). ${applyRes.summary || ''}`.trim()
        : `sync_workspace + apply_dev завершены успешно. ${applyRes.summary || ''}`.trim())
      : (applyRes?.error || 'Ошибка на этапе apply_dev'),
    ...(applyRes?.ok ? {} : { error: applyRes?.error || 'Ошибка на этапе apply_dev' }),
  };
}

export function mapBslCheckToBuildCheck(bslRes = {}, durationMs = 0) {
  const rawErrorsCount = bslRes?.errorsCount;
  const hasValidErrorsCount = typeof rawErrorsCount === 'number' && Number.isInteger(rawErrorsCount) && rawErrorsCount >= 0;
  const errorsCount = hasValidErrorsCount ? rawErrorsCount : null;
  const failed = hasValidErrorsCount && (errorsCount > 0 || bslRes?.ok === false);
  const explicitlyVerified = Boolean(
    hasValidErrorsCount
    && errorsCount === 0
    && bslRes?.ok !== false
    && bslRes?.verified === true
    && !bslRes?.skipped
    && !bslRes?.blocked
    && !bslRes?.bslCheckDegraded
    && !bslRes?.degraded,
  );
  const status = !hasValidErrorsCount ? 'UNVERIFIED' : (failed ? 'FAIL' : (explicitlyVerified ? 'PASS' : 'UNVERIFIED'));
  return {
    name: 'bsl-analyzer',
    status,
    verified: explicitlyVerified && !failed,
    filesChecked: typeof bslRes?.filesChecked === 'number' && Number.isInteger(bslRes.filesChecked) && bslRes.filesChecked >= 0 ? bslRes.filesChecked : 0,
    durationMs,
    details: JSON.stringify({
      ok: bslRes?.ok,
      verified: explicitlyVerified && !failed,
      bslCheckDegraded: Boolean(bslRes?.bslCheckDegraded),
      errorsCount,
      warningsCount: bslRes?.warningsCount,
      errors: (bslRes?.errors || []).slice(0, 30),
    }, null, 2),
  };
}

export function classifyStandCrRoles(stand, crState = null, standsRegistry = null) {
  if (!stand || typeof stand !== 'object') return { isBaseA: false, isBaseB: false };
  const targetKey = getPhysicalInfobaseKey(stand);
  const targetStandId = String(stand.id || '').trim().toLowerCase();
  const standsMap = standsRegistry?.stands && typeof standsRegistry.stands === 'object'
    ? standsRegistry.stands
    : {};
  const keyOfStandId = (sid) => {
    const clean = String(sid || '').trim();
    if (!clean || !standsMap[clean]) return '';
    return getPhysicalInfobaseKey({ id: clean, ...standsMap[clean] });
  };
  const matchesStandRef = (candidateStandId = '') => {
    const clean = String(candidateStandId || '').trim();
    if (!clean) return false;
    if (targetStandId && clean.toLowerCase() === targetStandId) return true;
    const kById = keyOfStandId(clean);
    return Boolean(kById && kById !== 'unknown' && kById === targetKey);
  };
  const matchesPhysicalObj = (candidateObj) => {
    if (!candidateObj) return false;
    const hasTargetFields = Boolean(
      candidateObj.filePath || candidateObj.file_path
      || (candidateObj.server && candidateObj.ref)
      || (candidateObj.dbServer && candidateObj.dbName),
    );
    return hasTargetFields && getPhysicalInfobaseKey(candidateObj) === targetKey;
  };
  const buildStrictBaseBDescriptor = (src) => {
    if (!src || typeof src !== 'object') return null;
    const explicitKind = String(src.devBaseKind || '').trim().toLowerCase();
    if (explicitKind === 'server') {
      return {
        kind: 'server',
        server: src.devBaseServer || '',
        ref: src.devBaseRef || '',
        dbServer: src.devBaseDbServer || '',
        dbName: src.devBaseDbName || '',
      };
    }
    if (explicitKind === 'file') {
      return {
        kind: 'file',
        filePath: src.devBasePath || '',
      };
    }
    if (src.devBaseServer && src.devBaseRef) {
      return { kind: 'server', server: src.devBaseServer, ref: src.devBaseRef };
    }
    if (src.devBaseDbServer && src.devBaseDbName) {
      return { kind: 'server', dbServer: src.devBaseDbServer, dbName: src.devBaseDbName };
    }
    if (src.devBasePath) {
      return { kind: 'file', filePath: src.devBasePath };
    }
    return null;
  };

  let isBaseA = false;
  let isBaseB = false;
  const profiles = Array.isArray(crState?.profiles) ? crState.profiles : [];
  for (const p of profiles) {
    if (!p || typeof p !== 'object') continue;
    // Base A (deny-conservative): match linked standId OR configured Base A file/server/dbms target
    if (matchesStandRef(p.standId)) isBaseA = true;
    if (p.ibFilePath && matchesPhysicalObj({ kind: 'file', filePath: p.ibFilePath })) isBaseA = true;
    if (p.ibServer && p.ibRef && matchesPhysicalObj({ kind: 'server', server: p.ibServer, ref: p.ibRef })) isBaseA = true;
    if (p.ibDbServer && p.ibDbName && matchesPhysicalObj({ kind: 'server', dbServer: p.ibDbServer, dbName: p.ibDbName })) isBaseA = true;

    // Base B (write-authorizing -> strict!): linked devBaseStandId takes precedence; explicit devBaseKind ignores stale other-kind fields
    if (String(p.devBaseStandId || '').trim()) {
      if (matchesStandRef(p.devBaseStandId)) isBaseB = true;
    } else if (matchesPhysicalObj(buildStrictBaseBDescriptor(p))) {
      isBaseB = true;
    }

    for (const s of Array.isArray(p.slots) ? p.slots : []) {
      if (!s || typeof s !== 'object') continue;
      if (String(s.devBaseStandId || '').trim()) {
        if (matchesStandRef(s.devBaseStandId)) isBaseB = true;
      } else if (matchesPhysicalObj(buildStrictBaseBDescriptor(s))) {
        isBaseB = true;
      }
    }
  }
  return { isBaseA, isBaseB: isBaseA ? false : isBaseB };
}

export const ONEC_TOOLS_MAP_BLOCK = [
  '## Карта инструментов 1С (open-1c-ai-kit)',
  '- **DSH-инструменты (13):** `onec_check_bsl` (проверка `.bsl`/сниппетов/запросов через Rust `bsl-analyzer`), `onec_check_xml_integrity` (конфликты Git, missing/orphan и дубли UUID XML), `onec_parse_check_log` (разбор логов `CheckConfig`/`ibcmd`), `onec_build_artifact` (сборка/выгрузка `.epf`/`.erf`/`.cf`/`.cfe` через `ibcmd`/`1cv8`), `onec_git_build` (режим «Локальный Git → build/»: worktree, `delta.cf` + `merge-settings.xml`, `.cfe`, `apply_partial`), `onec_run_tests` (прогон модульных тестов YAxUnit с JUnit XML), `onec_run_vanessa` (прогон BDD-сценариев Vanessa Automation, opt-in), `onec_source_snapshot` (локальная копия модуля из удалённого `onec_lite` для кликабельных `#L`-ссылок), `onec_cr_sandbox_sync` (двухбазовая песочница ХР База А <-> Git XML <-> База Б), `onec_cr_repo_ops` (операции Хранилища 1С), `onec_read_document` (офлайн-чтение `.docx`/`.xlsx`/`.pptx`/`.odt`/`.pdf`), `onec_kit_help` (живая zero-secret диагностика), `onec_kit_configure` (безопасная настройка рабочего места без секретов).',
  '- **MCP-серверы (3):** `onec_lite` (метаданные, `.hbk` справка, FTS5, перехваты, права), `onec_bsl` (`bsl_check_diff`, `bsl_check_snippet`, `bsl_scan_overrides`, `bsl_baseline_capture`, `bsl_doctor`), `onec_stand` (`stand_list`, `stand_health`, `stand_query`, `stand_exec_bsl`, `stand_eventlog_tail`, `stand_publish_odata`).',
  '- **Slash-команды:** `/help-1c`, `/receipt`, `/1c-mode`, `/cr-profile`, `/opsx-propose`, `/pii`, `/bsl-guard`.',
].join('\n');

const HARNESS_TOOL_BUILDERS = {
  shell: () => (process.platform === 'win32'
    ? [{ name: '@deepseek-ai/dsh-tool-pwsh' }]
    : [{ name: '@deepseek-ai/dsh-tool-bash' }]),
  files: () => [{ name: '@deepseek-ai/dsh-tool-fs', config: { applyPatch: false } }],
  search: () => [{ name: '@deepseek-ai/dsh-tool-fs-search', config: { sampleOverCapGlobResults: false } }],
  jobs: () => [{ name: '@deepseek-ai/dsh-tool-jobs' }],
  schedule: () => [{ name: '@deepseek-ai/dsh-tool-schedule' }],
  skills: () => [
    { name: '@deepseek-ai/dsh-skill-filesystem' },
    { name: '@deepseek-ai/dsh-tool-skill', config: { catalogDescriptionMaxLength: 200 } },
  ],
  'ask-user': () => [{ name: '@deepseek-ai/dsh-tool-ask-user' }],
  todo: () => [{ name: '@deepseek-ai/dsh-tool-todo', config: { allowParallelInProgress: true } }],
  web: () => [{ name: '@deepseek-ai/dsh-tool-web', config: { fetch: true, searchTimeoutMs: 60000 } }],
  present: () => [{ name: '@deepseek-ai/dsh-tool-present' }],
};

const COMPACTION_GROUP = {
  name: 'cordis:group',
  group: true,
  isolate: { compaction: true, toolResultPruner: true },
  config: [
    { name: '@deepseek-ai/dsh-compaction-basic' },
    { name: '@deepseek-ai/dsh-command-compact' },
    {
      name: '@deepseek-ai/dsh-compaction-tool-result-pruner',
      config: { thresholdChars: 8192, headChars: 4096, tailChars: 1024 },
    },
  ],
};

export const STAND_DATA_ACCESS_POLICY = [
  '## Политика доступа к данным ИБ 1С',
  '- **НЕ запускай ad-hoc скрипты через `V83.COMConnector` или `1cv8 /Execute` для чтения данных справочников/документов/регистров из shell.**',
  '- Для запросов к живым данным стенда используй профильные инструменты `onec_stand` (`stand_list`, `stand_query`, `stand_eventlog_tail`, `stand_exec_bsl` с `rollback=true`) или OData-публикацию стенда.',
].join('\n');

const DEFAULT_ROLE_HARNESS_TOOLS = {
  'business-analyst': ['shell', 'files', 'search', 'skills', 'ask-user', 'todo', 'present'],
  'system-analyst': ['shell', 'files', 'search', 'skills', 'ask-user', 'todo', 'present'],
  architect: ['shell', 'files', 'search', 'skills', 'ask-user', 'todo', 'web', 'present'],
  developer: ['shell', 'files', 'search', 'jobs', 'skills', 'ask-user', 'todo', 'web', 'present'],
  reviewer: ['shell', 'files', 'search', 'skills', 'ask-user', 'todo', 'web', 'present'],
  qa: ['shell', 'files', 'search', 'jobs', 'skills', 'ask-user', 'todo', 'web', 'present'],
};

const DEFAULT_ROLE_TOOLS = {
  'business-analyst': ['onec_lite', 'onec_read_document', 'onec_kit_help'],
  'system-analyst': ['onec_lite', 'onec_stand', 'onec_read_document', 'onec_source_snapshot', 'onec_kit_help'],
  architect: ['onec_lite', 'onec_bsl', 'onec_check_bsl', 'onec_read_document', 'onec_source_snapshot'],
  developer: ['onec_lite', 'onec_bsl', 'onec_stand', 'onec_source_snapshot', 'onec_check_bsl', 'onec_check_xml_integrity', 'onec_build_artifact', 'onec_git_build', 'onec_run_tests', 'onec_run_vanessa', 'onec_parse_check_log', 'onec_cr_sandbox_sync', 'onec_cr_repo_ops', 'onec_kit_help', 'onec_kit_configure'],
  reviewer: ['onec_lite', 'onec_bsl', 'onec_check_bsl', 'onec_check_xml_integrity', 'onec_source_snapshot'],
  qa: ['onec_lite', 'onec_stand', 'onec_check_bsl', 'onec_parse_check_log', 'onec_run_tests', 'onec_run_vanessa', 'onec_source_snapshot', 'onec_read_document'],
};

export function loadRolesCatalog(rolesJsonPath) {
  let rawRoles = {};
  try {
    if (rolesJsonPath && existsSync(rolesJsonPath)) {
      const parsed = JSON.parse(readFileSync(rolesJsonPath, 'utf8').replace(/^\uFEFF/, ''));
      if (parsed?.roles && typeof parsed.roles === 'object') {
        rawRoles = parsed.roles;
      }
    }
  } catch {
    rawRoles = {};
  }
  const entries = Object.entries(rawRoles);
  return entries.map(([roleKey, role], idx) => {
    const r = role && typeof role === 'object' ? role : {};
    const presetId = String(r.presetId || `open-1c-${roleKey}`).trim();
    const title = String(r.title || roleKey).trim();
    const description = String(r.description || '').trim();
    const order = Number.isFinite(Number(r.order)) ? Number(r.order) : (idx + 1) * 10;
    const harnessTools = Array.isArray(r.harnessTools) && r.harnessTools.length > 0
      ? r.harnessTools.map((t) => String(t || '').trim()).filter(Boolean)
      : (DEFAULT_ROLE_HARNESS_TOOLS[roleKey] || ['files', 'search', 'skills', 'ask-user', 'todo', 'present']);
    const tools = Array.isArray(r.tools) && r.tools.length > 0
      ? r.tools.map((t) => String(t || '').trim()).filter(Boolean)
      : (DEFAULT_ROLE_TOOLS[roleKey] || ['onec_lite', 'onec_kit_help']);
    const systemPrompt = String(r.systemPrompt || '').trim()
      || `Ты — ${title} 1С. ${description}. Используй доступные инструменты: ${tools.join(', ')}.`;
    return {
      key: roleKey,
      presetId,
      title,
      description,
      order,
      harnessTools,
      tools,
      mcp: Array.isArray(r.mcp) ? r.mcp : [],
      skills: Array.isArray(r.skills) ? r.skills : [],
      systemPrompt,
    };
  }).sort((a, b) => a.order - b.order);
}

function buildRolePresetPlugins(role, extraContextLines = [], { includeOnecPolicy = true } = {}) {
  const prefixParts = includeOnecPolicy
    ? [role.systemPrompt, UNIVERSAL_1C_SYNTAX_POLICY, ...extraContextLines.filter(Boolean)]
    : [role.systemPrompt, ...extraContextLines.filter(Boolean)];
  const fullPrefix = prefixParts.filter(Boolean).join('\n\n');
  const plugins = [
    { name: '@deepseek-ai/dsh-persona', config: { prefix: fullPrefix } },
    { name: '@deepseek-ai/dsh-agent-instructions', config: { maxBytes: 65536 } },
    { name: '@deepseek-ai/dsh-time-context' },
  ];
  for (const toolId of (role.harnessTools || [])) {
    const builder = HARNESS_TOOL_BUILDERS[toolId];
    if (builder) plugins.push(...builder());
  }
  plugins.push(COMPACTION_GROUP);
  return plugins;
}

const ASYNC_SANDBOX_OPS = new Set([
  'sync_workspace',
  'sync_and_apply',
  'apply_dev',
  'pull_from_dev',
  'prepare_cr_push',
  'check_locks',
  'probe_cr_auth',
  'activate_ibcmd_auth',
]);

const HEAVY_REPO_OPS = new Set(['update', 'dump-files', 'load-files', 'dump', 'commit']);

const FORBIDDEN_SECRET_KEYS = new Set([
  'password', 'pwd', 'pass', 'secret', 'token', 'apikey', 'api_key',
  'repopwd', 'repopassword', 'ibpwd', 'ibpassword',
  'devbasepwd', 'devbasepassword', 'devbasedbpwd', 'devbasedbpassword',
  'ibdbpwd', 'ibdbpassword',
]);

const DOCTOR_TTL_MS = 60_000;

function killProcessTree(pid, child = null) {
  const numPid = Number(pid || 0);
  if (numPid > 0) {
    if (process.platform === 'win32') {
      try {
        execFileSync('taskkill.exe', ['/PID', String(numPid), '/T', '/F'], {
          windowsHide: true,
          timeout: 5000,
          stdio: 'ignore',
        });
        return;
      } catch {
        // fallback below
      }
      try {
        killTrackedProcess(numPid, /.*/);
        return;
      } catch {
        // fallback below
      }
    } else {
      try {
        process.kill(-numPid, 'SIGKILL');
        return;
      } catch {
        // fallback below
      }
      try {
        process.kill(numPid, 'SIGKILL');
        return;
      } catch {
        // fallback below
      }
    }
  }
  try {
    child?.kill?.('SIGKILL');
  } catch {
    // ignore
  }
}

async function defaultExec(cmd, args, opts = {}) {
  return execFileAsync(cmd, args, {
    timeout: opts.timeoutMs || 300000,
    windowsHide: true,
    maxBuffer: 8 * 1024 * 1024,
    encoding: 'utf8',
    cwd: opts.cwd,
    env: { ...process.env, PATH: getAugmentedPath(), PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8', ...(opts.env || {}) },
  });
}

export function spawnStreaming(cmd, args, opts = {}, onLine = null) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(cmd, args, {
      cwd: opts.cwd,
      windowsHide: true,
      detached: process.platform !== 'win32',
      env: { ...process.env, PATH: getAugmentedPath(), PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8', ...(opts.env || {}) },
    });
    const stdoutChunks = [];
    const stderrChunks = [];
    let lineBuf = '';
    let settled = false;

    const finishReject = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (opts.signal && onAbort) {
        try { opts.signal.removeEventListener('abort', onAbort); } catch { /* ignore */ }
      }
      rejectPromise(err);
    };

    const finishResolve = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (opts.signal && onAbort) {
        try { opts.signal.removeEventListener('abort', onAbort); } catch { /* ignore */ }
      }
      resolvePromise(val);
    };

    const timeoutMs = opts.timeoutMs || 300000;
    const timer = setTimeout(() => {
      killProcessTree(child.pid, child);
      finishReject(new Error(`Command timed out after ${timeoutMs}ms: ${cmd}`));
    }, timeoutMs);

    const onAbort = () => {
      killProcessTree(child.pid, child);
      finishReject(new Error(`Command aborted: ${cmd}`));
    };
    if (opts.signal) {
      if (opts.signal.aborted) {
        onAbort();
        return;
      }
      opts.signal.addEventListener('abort', onAbort, { once: true });
    }

    const handleText = (text) => {
      lineBuf += text;
      const parts = lineBuf.split(/\r?\n/);
      lineBuf = parts.pop() || '';
      if (onLine) {
        for (const p of parts) {
          if (p.trim()) onLine(p);
        }
      }
    };

    child.stdout?.on('data', (chunk) => {
      const s = chunk.toString('utf8');
      stdoutChunks.push(s);
      handleText(s);
    });
    child.stderr?.on('data', (chunk) => {
      const s = chunk.toString('utf8');
      stderrChunks.push(s);
      handleText(s);
    });
    child.on('error', (err) => {
      err.stdout = stdoutChunks.join('');
      err.stderr = stderrChunks.join('');
      finishReject(err);
    });
    child.on('close', (code) => {
      if (lineBuf.trim() && onLine) onLine(lineBuf);
      const stdout = stdoutChunks.join('');
      const stderr = stderrChunks.join('');
      if (code === 0) {
        finishResolve({ stdout, stderr });
      } else {
        const err = new Error(`Command exited with code ${code}: ${stderr.trim() || stdout.trim()}`);
        err.code = code;
        err.stdout = stdout;
        err.stderr = stderr;
        finishReject(err);
      }
    });
  });
}

/**
 * Resolve a tool file/directory path against agent cwd, active workspace, project root, and process cwd.
 */
export function resolveToolPath(rawPath, { execCtx = null, state = {}, mustExist = false, preferredBase = '' } = {}) {
  const input = String(rawPath || '').trim();
  if (!input) {
    return { ok: false, path: '', baseUsed: '', checkedBases: [], error: 'Путь не указан.' };
  }
  if (isAbsolute(input)) {
    const abs = resolve(input);
    const exists = existsSync(abs);
    return {
      ok: !mustExist || exists,
      path: abs,
      baseUsed: '',
      checkedBases: [abs],
      ...(mustExist && !exists ? { error: `Путь не найден: ${abs}` } : {}),
    };
  }

  const rawBases = [
    preferredBase,
    execCtx?.cwd,
    execCtx?.agent?.cwd,
    execCtx?.agent?.workspace?.root,
    state?.workspaceRoot,
    state?.projectRoot,
    process.cwd(),
  ];
  const bases = [];
  const seen = new Set();
  for (const b of rawBases) {
    const clean = String(b || '').trim();
    if (!clean) continue;
    const absB = resolve(clean);
    const key = process.platform === 'win32' ? absB.toLowerCase() : absB;
    if (!seen.has(key)) {
      seen.add(key);
      bases.push(absB);
    }
  }

  for (const base of bases) {
    const cand = resolve(base, input);
    if (existsSync(cand)) {
      return { ok: true, path: cand, baseUsed: base, checkedBases: bases };
    }
  }

  const fallbackBase = bases[0] || process.cwd();
  const fallbackPath = resolve(fallbackBase, input);
  if (mustExist) {
    return {
      ok: false,
      path: fallbackPath,
      baseUsed: fallbackBase,
      checkedBases: bases,
      error: `Файл или каталог «${input}» не найден. Проверены базы: ${bases.join(', ')}`,
    };
  }
  return { ok: true, path: fallbackPath, baseUsed: fallbackBase, checkedBases: bases };
}

export function attachBslCheckMeta(res = {}) {
  if (!res || typeof res !== 'object') return res;
  if (res.skipped) {
    return {
      ...res,
      checkLevel: res.checkLevel || 'skipped',
      bslCheckDegraded: false,
      fallbackReason: null,
    };
  }
  if (res.blocked || res.checkLevel === 'blocked_full_config') {
    return {
      ...res,
      checkLevel: 'blocked_full_config',
      bslCheckDegraded: false,
      fallbackReason: null,
    };
  }
  if (res.checkLevel) {
    return {
      ...res,
      bslCheckDegraded: Boolean(res.bslCheckDegraded),
      fallbackReason: res.fallbackReason ?? null,
    };
  }
  if (res.engine === 'rust_bsl_analyzer') {
    return {
      ...res,
      checkLevel: 'full',
      bslCheckDegraded: false,
      fallbackReason: null,
    };
  }
  if (res.engine === 'fast_cleanroom_fallback') {
    const inferred = /не найден|missing/i.test(String(res.warning || ''))
      ? 'binary_missing'
      : 'analyzer_failed';
    return {
      ...res,
      checkLevel: 'syntax_only',
      bslCheckDegraded: true,
      fallbackReason: res.fallbackReason || inferred,
    };
  }
  return {
    ...res,
    checkLevel: res.ok ? 'full' : 'degraded',
    bslCheckDegraded: Boolean(res.bslCheckDegraded),
    fallbackReason: res.fallbackReason ?? null,
  };
}

function findForbiddenSecretKey(obj, pathPrefix = '') {
  if (!obj || typeof obj !== 'object') return '';
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i += 1) {
      const hit = findForbiddenSecretKey(obj[i], `${pathPrefix}[${i}]`);
      if (hit) return hit;
    }
    return '';
  }
  for (const [k, v] of Object.entries(obj)) {
    const low = k.toLowerCase();
    const isEnvRef = low.endsWith('env') || low.endsWith('_env');
    if (!isEnvRef && FORBIDDEN_SECRET_KEYS.has(low) && v !== undefined && v !== null && String(v).trim() !== '') {
      return pathPrefix ? `${pathPrefix}.${k}` : k;
    }
    if (v && typeof v === 'object') {
      const hit = findForbiddenSecretKey(v, pathPrefix ? `${pathPrefix}.${k}` : k);
      if (hit) return hit;
    }
  }
  return '';
}

/**
 * Deeply converts any tool return value into a strictly lossless JSON-compatible value
 * (strips `undefined`/function/symbol object properties, normalizes `NaN`/`Infinity` -> `null`,
 * `BigInt` -> string, `Date` -> ISO string, `Map`/`Set` -> plain object/array) so DSH 0.3
 * `assertLosslessJsonValue` never rejects a tool result.
 */
export function toLosslessJsonValue(value, seen = new WeakSet()) {
  if (value === null || value === undefined) return null;
  const t = typeof value;
  if (t === 'boolean' || t === 'string') return value;
  if (t === 'number') return Number.isFinite(value) ? value : null;
  if (t === 'bigint') return String(value);
  if (t !== 'object') return null;
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value.toISOString();
  if (value instanceof Error) return { name: value.name, message: value.message };
  if (seen.has(value)) return '[Circular]';
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => toLosslessJsonValue(item, seen));
    }
    if (value instanceof Set) {
      return [...value].map((item) => toLosslessJsonValue(item, seen));
    }
    if (value instanceof Map) {
      const mapped = {};
      for (const [k, v] of value.entries()) {
        if (v === undefined || typeof v === 'function' || typeof v === 'symbol') continue;
        mapped[String(k)] = toLosslessJsonValue(v, seen);
      }
      return mapped;
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined || typeof v === 'function' || typeof v === 'symbol') continue;
      out[k] = toLosslessJsonValue(v, seen);
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

function sendJson(res, status, payload) {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(JSON.stringify(payload));
}

/**
 * Fail-closed HTTP admission check compatible with both DSH 0.3 (`auth: 'required'` + `peer`)
 * and DSH 0.2 (`ctx.get('connection').admit(req)`).
 */
export async function admitHttpRequest(ctx, req, res, peer) {
  if (peer) return true;
  let connSvc = null;
  try {
    if (typeof ctx?.get === 'function') connSvc = ctx.get('connection');
  } catch {
    connSvc = null;
  }
  if (connSvc && typeof connSvc.admit === 'function') {
    try {
      const allowed = await connSvc.admit(req);
      if (!allowed) {
        sendJson(res, 403, { ok: false, error: 'Forbidden' });
        return false;
      }
      return true;
    } catch {
      sendJson(res, 403, { ok: false, error: 'Forbidden' });
      return false;
    }
  }
  const remoteAddr = String(req?.socket?.remoteAddress || '').trim();
  if (remoteAddr && !/^(?:127\.0\.0\.1|::1|::ffff:127\.0\.0\.1|localhost)$/i.test(remoteAddr)) {
    sendJson(res, 403, { ok: false, error: 'Forbidden: non-loopback client' });
    return false;
  }
  return true;
}

const MAX_BODY_BYTES = 2 * 1024 * 1024;

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new Error('Request body exceeds 2 MB limit');
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

function isOnecAgentPreset(agent = null) {
  if (!agent || typeof agent !== 'object') return false;
  const fields = [agent.preset, agent.presetId, agent.role, agent.name, agent.profile];
  for (const f of fields) {
    const s = String(f || '').trim().toLowerCase();
    if (!s) continue;
    if (/^open-1c-|(?:^|[-_])(1c|1с|onec)(?:$|[-_])|^(?:business-analyst|system-analyst|developer|analyst|reviewer|qa|architect)$/i.test(s)) {
      return true;
    }
  }
  return false;
}

function normalizePathCmp(p = '') {
  const s = String(p || '').trim();
  if (!s) return '';
  const abs = resolve(s).replace(/[\\/]+$/, '');
  return process.platform === 'win32' ? abs.toLowerCase() : abs;
}

function isInsidePath(childPath = '', parentPath = '') {
  const c = normalizePathCmp(childPath);
  const p = normalizePathCmp(parentPath);
  if (!c || !p) return false;
  return c === p || c.startsWith(`${p}\\`) || c.startsWith(`${p}/`);
}

function slugifyOpenspecTitle(text = '') {
  const map = {
    а: 'a', б: 'b', в: 'v', г: 'g', д: 'd', е: 'e', ё: 'e', ж: 'zh', з: 'z',
    и: 'i', й: 'y', к: 'k', л: 'l', м: 'm', н: 'n', о: 'o', п: 'p', р: 'r',
    с: 's', т: 't', у: 'u', ф: 'f', х: 'h', ц: 'ts', ч: 'ch', ш: 'sh', щ: 'sch',
    ъ: '', ы: 'y', ь: '', э: 'e', ю: 'yu', я: 'ya',
  };
  const translit = String(text || '')
    .toLowerCase()
    .split('')
    .map((ch) => (Object.hasOwn(map, ch) ? map[ch] : ch))
    .join('');
  return translit
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48) || 'change';
}

function writeIfAbsent(filePath, content) {
  if (existsSync(filePath)) return false;
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, content, 'utf8');
  return true;
}

export function createKitManagerHandlers(options = {}) {
  const kitRoot = resolve(options.kitRoot || DEFAULT_KIT_ROOT);
  const installPs1 = join(kitRoot, 'scripts', 'install.ps1');
  const rolesJsonPath = join(kitRoot, 'kit', 'roles.json');
  const customRunner = options.execRunner || null;
  const runner = customRunner || defaultExec;
  const fetchFn = options.fetchFn || fetch;
  const pickerFn = options.pickerFn || openPathPickerDialog;
  const reposDir = options.reposDir || '';
  const dshProfileDir = options.dshProfileDir || '';
  const globalSkillsDir = options.globalSkillsDir || '';
  const onecLiteStatePath = resolve(options.onecLiteStatePath || defaultOnecLiteStatePath());
  const kitUiStatePath = resolve(options.kitUiStatePath || defaultKitUiStatePath());
  const rgDestDir = options.rgDestDir ? resolve(options.rgDestDir) : '';
  const standsPathOpt = options.standsPath ? resolve(options.standsPath) : '';
  const defaultInstallBase = options.installBaseDir ? resolve(options.installBaseDir) : '';
  const programRoots = options.programRoots || null;
  const sandboxMode = Boolean(options.sandboxMode);
  const ctxRef = options.ctx || null;

  const stateListeners = new Set();
  if (typeof options.onStateMutated === 'function') stateListeners.add(options.onStateMutated);
  const scopeListeners = new Set();
  if (typeof options.onScopeChanged === 'function') scopeListeners.add(options.onScopeChanged);
  let dynamicRulesCatalogProvider = typeof options.getDynamicRulesCatalog === 'function'
    ? options.getDynamicRulesCatalog
    : () => ({ builtinCount: 0, builtinIds: [], customCount: 0, customDirs: [], customIds: [] });

  const notifyStateMutated = () => {
    for (const fn of stateListeners) {
      try { void fn(); } catch { /* ignore */ }
    }
  };

  const notifyScopeChanged = (nextScope = null) => {
    for (const fn of scopeListeners) {
      try { void fn(nextScope); } catch { /* ignore */ }
    }
  };

  // P1.4 In-memory session toggles (NEVER written to disk, reset to true on every boot/apply)
  const sessionToggles = {
    rustBslEnabled: true,
    externalLintEnabled: true,
  };

  const getSessionToggles = () => ({
    rustBslEnabled: sessionToggles.rustBslEnabled,
    externalLintEnabled: sessionToggles.externalLintEnabled,
    devLintEnabled: sessionToggles.externalLintEnabled,
  });

  const getPublicSessionToggles = () => ({
    rustBslEnabled: sessionToggles.rustBslEnabled,
    externalLintEnabled: sessionToggles.externalLintEnabled,
  });

  const setSessionToggles = (patch = {}) => {
    if (patch.rustBslEnabled !== undefined) {
      sessionToggles.rustBslEnabled = Boolean(patch.rustBslEnabled);
    }
    if (patch.externalLintEnabled !== undefined) {
      sessionToggles.externalLintEnabled = Boolean(patch.externalLintEnabled);
    } else if (patch.devLintEnabled !== undefined) {
      sessionToggles.externalLintEnabled = Boolean(patch.devLintEnabled);
    }
    return getPublicSessionToggles();
  };

  // P1.6 Per-session 1C scope overrides ('on' | 'off')
  const sessionScopeOverrides = new Map();

  function setSessionScopeOverride(sessionId, override) {
    const sid = String(sessionId || 'default').trim() || 'default';
    const norm = override === null || override === undefined || String(override).trim().toLowerCase() === 'auto' || String(override).trim() === ''
      ? null
      : String(override).trim().toLowerCase();
    if (norm === 'on' || norm === 'off') {
      sessionScopeOverrides.set(sid, norm);
    } else {
      sessionScopeOverrides.delete(sid);
    }
    return sessionScopeOverrides.get(sid) || null;
  }

  function resolveOnecSessionContext({ sessionId = 'default', cwd = '', agent = null, uiState = null, liteState = null } = {}) {
    const sid = String(sessionId || 'default').trim() || 'default';
    const scope = normalizeScopeConfig(uiState?.scope || {});
    const override = sessionScopeOverrides.get(sid) || null;

    if (override === 'on') {
      return { active: true, mode: scope.onecContextMode, override, reason: 'session_override_on' };
    }
    if (override === 'off') {
      return { active: false, mode: scope.onecContextMode, override, reason: 'session_override_off' };
    }
    if (scope.onecContextMode === 'always') {
      return { active: true, mode: scope.onecContextMode, override: null, reason: 'mode_always' };
    }
    if (scope.onecContextMode === 'off') {
      return { active: false, mode: scope.onecContextMode, override: null, reason: 'mode_off' };
    }
    if (scope.onecContextMode === 'preset_only') {
      const hit = isOnecAgentPreset(agent);
      return {
        active: hit,
        mode: scope.onecContextMode,
        override: null,
        reason: hit ? 'preset_match' : 'preset_mismatch',
      };
    }

    // mode === 'auto'
    const cleanCwd = String(cwd || agent?.cwd || agent?.workspace?.root || '').trim();
    if (cleanCwd) {
      if (detectOnecWorkspace(cleanCwd)) {
        return { active: true, mode: 'auto', override: null, reason: 'auto_1c_workspace' };
      }
      for (const ws of Object.values(liteState?.workspaces || {})) {
        if (ws?.root && isInsidePath(cleanCwd, ws.root)) {
          return { active: true, mode: 'auto', override: null, reason: 'auto_configured_workspace' };
        }
      }
      const crProfiles = normalizeCrState(uiState?.cr || {}).profiles;
      for (const p of crProfiles) {
        if (p.workspaceDir && isInsidePath(cleanCwd, p.workspaceDir)) {
          return { active: true, mode: 'auto', override: null, reason: 'auto_cr_workspace' };
        }
      }
      if (isOnecAgentPreset(agent)) {
        return { active: true, mode: 'auto', override: null, reason: 'auto_1c_preset' };
      }
      return { active: false, mode: 'auto', override: null, reason: 'auto_non_1c_cwd' };
    }

    if (isOnecAgentPreset(agent)) {
      return { active: true, mode: 'auto', override: null, reason: 'auto_1c_preset' };
    }
    const activeWsRoot = liteState?.workspaces?.[liteState?.active]?.root || '';
    if (activeWsRoot) {
      return { active: true, mode: 'auto', override: null, reason: 'auto_active_workspace' };
    }
    return { active: true, mode: 'auto', override: null, reason: 'auto_default' };
  }

  // P1.3 Doctor TTL cache + inFlight dedup
  let doctorCache = { data: null, fetchedAt: 0 };
  let doctorInFlight = null;

  async function getDoctorCached({ force = false, checkUpdates = false } = {}) {
    const now = Date.now();
    if (!force && !checkUpdates && doctorCache.data && (now - doctorCache.fetchedAt) < DOCTOR_TTL_MS) {
      return doctorCache.data;
    }
    if (!force && !checkUpdates && doctorInFlight) {
      return doctorInFlight;
    }
    const args = ['-Command', 'doctor', '-Clients', 'dsh', '-Json'];
    if (checkUpdates) args.push('-CheckUpdates');
    const promise = (async () => {
      try {
        const { stdout } = await runPs(args, 60000);
        const parsed = JSON.parse(stdout);
        doctorCache = { data: parsed, fetchedAt: Date.now() };
        return parsed;
      } catch (err) {
        if (sandboxMode && !customRunner) {
          const fallback = { tools: {}, repositories: {}, clients: { dsh: {} }, sandboxFallback: true };
          doctorCache = { data: fallback, fetchedAt: Date.now() };
          return fallback;
        }
        throw err;
      } finally {
        if (doctorInFlight === promise) doctorInFlight = null;
      }
    })();
    if (!force && !checkUpdates) doctorInFlight = promise;
    return promise;
  }

  // P1.3 Native DSH ctx.jobs + CR Background Jobs Manager
  const crBgJobs = new Map();
  const jobStatusThrottle = new JobStatusThrottle();

  function serializeBgJob(job) {
    if (!job) return null;
    const endMs = job.finishedAt ? Date.parse(job.finishedAt) : Date.now();
    const startMs = Date.parse(job.startedAt) || endMs;
    return {
      jobId: job.jobId,
      operation: job.operation,
      profileId: job.profileId || '',
      slotId: job.slotId || '',
      status: job.status,
      inProgress: Boolean(job.inProgress),
      stage: job.stage || '',
      stageLabel: job.stageLabel || '',
      lastLog: job.lastLog || '',
      startedAt: job.startedAt,
      finishedAt: job.finishedAt || null,
      elapsedSec: Math.max(0, Math.round((endMs - startMs) / 1000)),
      detachedJobId: job.detachedJobId || '',
      dshJobId: job.dshJobId || '',
      ...(job.result !== undefined ? { result: job.result } : {}),
      ...(job.error ? { error: job.error } : {}),
    };
  }

  function listCrBgJobs() {
    return [...crBgJobs.values()]
      .sort((a, b) => String(b.startedAt).localeCompare(String(a.startedAt)))
      .slice(0, 30)
      .map(serializeBgJob);
  }

  function pruneOldCrBgJobs() {
    if (crBgJobs.size <= 30) return;
    const finished = [...crBgJobs.values()]
      .filter((j) => !j.inProgress)
      .sort((a, b) => String(a.startedAt).localeCompare(String(b.startedAt)));
    while (crBgJobs.size > 30 && finished.length > 0) {
      const oldest = finished.shift();
      if (oldest) crBgJobs.delete(oldest.jobId);
    }
  }

  async function wakeAgentWithText(sessionId, text) {
    const sid = String(sessionId || '').trim();
    const msg = String(text || '').trim();
    if (!sid || !msg || !ctxRef) return false;
    try {
      const agentsSvc = typeof ctxRef.get === 'function' ? ctxRef.get('agents') : ctxRef.agents;
      const agent = typeof agentsSvc?.get === 'function' ? agentsSvc.get(sid) : null;
      if (!agent) return false;
      const userMessage = {
        id: randomUUID(),
        role: 'user',
        content: [{ type: 'text', text: msg }],
        source: { kind: 'user' },
      };
      if (agent.status === 'idle' && typeof agent.followup === 'function') {
        await agent.followup(userMessage);
        return true;
      }
      if (typeof agent.inject === 'function') {
        await agent.inject(userMessage);
        return true;
      }
    } catch {
      // non-fatal wakeup failure
    }
    return false;
  }

  function stopDetachedJobPoller(job) {
    if (job?._detachedPollTimer) {
      clearInterval(job._detachedPollTimer);
      job._detachedPollTimer = null;
    }
  }

  function startDetachedJobPoller(job) {
    if (!job || !job.detachedJobId || job._detachedPollTimer || !job.inProgress) return;
    let tickBusy = false;
    const timer = setInterval(async () => {
      if (tickBusy || !job.inProgress || !job.detachedJobId) {
        if (!job.inProgress) stopDetachedJobPoller(job);
        return;
      }
      tickBusy = true;
      try {
        const { ui, effStandsPath } = await resolveInstallPaths();
        const standsReg = await readStandsRegistry(effStandsPath);
        const platforms = await detectInstalledPlatforms(programRoots);
        const detRes = await executeCrSandboxSync({
          args: { operation: 'job_status', jobId: job.detachedJobId, profileId: job.profileId, workspaceDir: job.workspaceDir },
          state: buildCrRuntimeState(ui, standsReg),
          detectedPlatforms: platforms,
        });
        const outcome = resolveDetachedJobOutcome({
          res: detRes,
          prevMisses: Number(job._detachedMisses || 0),
        });
        job._detachedMisses = outcome.misses;
        if (detRes?.progress?.filesCount !== undefined) {
          job.lastLog = `Файлов: ${detRes.progress.filesCount}, прошло ${detRes.elapsedSec || 0} с`;
        }
        if (outcome.action === 'finish') {
          stopDetachedJobPoller(job);
          await settleCrBgJob(job, {
            ok: Boolean(outcome.ok),
            result: detRes || { ok: false, error: outcome.error },
            error: outcome.error || detRes?.error || '',
          });
        }
      } catch (err) {
        const outcome = resolveDetachedJobOutcome({
          err,
          prevMisses: Number(job._detachedMisses || 0),
        });
        job._detachedMisses = outcome.misses;
        if (outcome.action === 'finish') {
          stopDetachedJobPoller(job);
          await settleCrBgJob(job, {
            ok: false,
            result: { ok: false, error: outcome.error },
            error: outcome.error,
          });
        }
      } finally {
        tickBusy = false;
      }
    }, 3000);
    if (typeof timer.unref === 'function') timer.unref();
    job._detachedPollTimer = timer;
  }

  function notifyJobWaiters(job) {
    if (!job || !Array.isArray(job._waiters) || job._waiters.length === 0) return;
    const waiters = job._waiters.splice(0, job._waiters.length);
    for (const resolveW of waiters) {
      try { resolveW(); } catch { /* ignore */ }
    }
  }

  async function settleCrBgJob(job, { ok, result = null, error = '', cancelled = false } = {}) {
    if (!job || !job.inProgress) return;
    stopDetachedJobPoller(job);
    jobStatusThrottle.clear(job.jobId);
    job.inProgress = false;
    job.status = cancelled ? 'cancelled' : (ok ? 'completed' : 'failed');
    job.finishedAt = new Date().toISOString();
    job.result = result;
    job.error = String(error || result?.error || '');
    if (result?.summary) job.lastLog = String(result.summary).slice(0, 400);
    else if (job.error) job.lastLog = job.error.slice(0, 400);

    const durationMs = Math.max(0, Date.now() - (Date.parse(job.startedAt) || Date.now()));
    try {
      await recordCrLastRun(kitUiStatePath, job.profileId || 'default', job.operation, {
        ok: Boolean(ok) && !cancelled,
        durationMs,
        summary: result?.summary || (cancelled ? 'Прервано пользователем' : ''),
        error: job.error,
      });
      notifyStateMutated();
    } catch {
      // ignore persistence error
    }

    // Never reject native DSH job `done` promise: resolve through startNativeDshJob adapter
    try { job._resolveDshJob?.(result); } catch { /* ignore */ }
    notifyJobWaiters(job);

    if (job.wentBackground && job.sessionId && !job.dshJobId) {
      const icon = cancelled ? '⏹' : (ok ? '✓' : '✗');
      const msg = `[CR ${job.operation}] ${icon} ${job.lastLog || job.status} (jobId: ${job.jobId})`;
      await wakeAgentWithText(job.sessionId, msg);
    }
    pruneOldCrBgJobs();
  }

  async function cancelCrBgJob(jobId) {
    const id = String(jobId || '').trim();
    const job = crBgJobs.get(id);
    if (!job) {
      return { ok: false, code: 'JOB_NOT_FOUND', error: `Фоновая задача CR «${id}» не найдена.` };
    }
    if (!job.inProgress) {
      return {
        ok: false,
        code: 'JOB_ALREADY_FINISHED',
        error: `Фоновая задача CR «${id}» уже завершена (статус: ${job.status}).`,
        jobId: id,
        job: serializeBgJob(job),
      };
    }
    stopDetachedJobPoller(job);
    try { job.abortController?.abort(); } catch { /* ignore */ }
    for (const pid of [...(job.childPids || [])]) {
      killProcessTree(pid);
    }
    if (job.workspaceDir && job.detachedJobId) {
      try {
        const active = findActiveJobForWorkspace(job.workspaceDir);
        if (active?.record?.jobId && String(active.record.jobId) === String(job.detachedJobId)) {
          if (active.record.platformPid) killTrackedProcess(active.record.platformPid, /1cv8|ibcmd|powershell/i);
          if (active.record.wrapperPid) killTrackedProcess(active.record.wrapperPid, /1cv8|ibcmd|powershell/i);
        }
      } catch { /* ignore */ }
    }
    if (job.detachedJobId) {
      try {
        const { ui, effStandsPath } = await resolveInstallPaths();
        const standsReg = await readStandsRegistry(effStandsPath);
        const platforms = await detectInstalledPlatforms(programRoots);
        await executeCrSandboxSync({
          args: { operation: 'job_cancel', jobId: job.detachedJobId, workspaceDir: job.workspaceDir, profileId: job.profileId },
          state: buildCrRuntimeState(ui, standsReg),
          detectedPlatforms: platforms,
        });
      } catch { /* ignore */ }
    }
    await settleCrBgJob(job, { ok: false, cancelled: true, error: 'Операция прервана пользователем' });
    return { ok: true, cancelled: true, jobId: id, job: serializeBgJob(job) };
  }

  function registerDshNativeJob(job, sessionId, toolCallId, rootCallId = '') {
    if (!ctxRef) return;
    const jobsSvc = typeof ctxRef.get === 'function' ? ctxRef.get('jobs') : ctxRef.jobs;
    if (typeof jobsSvc?.start !== 'function') return;
    const label = `1C CR: ${job.operation}${job.profileId ? ` (${job.profileId})` : ''}`;
    try {
      const { id } = startNativeDshJob(jobsSvc, {
        kind: 'onec-cr',
        label,
        owner: sessionId || undefined,
        toolCallId: toolCallId || '',
        rootCallId: rootCallId || toolCallId || '',
        cancel: () => { void cancelCrBgJob(job.jobId); },
        work: () => new Promise((resolveText) => {
          const finish = () => {
            const text = job.status === 'completed'
              ? (job.lastLog || job.result?.summary || `Операция «${job.operation}» завершена успешно (jobId=${job.jobId}).`)
              : `Ошибка: ${job.error || job.lastLog || `CR job ${job.operation} ${job.status}`} (jobId=${job.jobId})`;
            resolveText(text);
          };
          job._resolveDshJob = finish;
          if (!job.inProgress) finish();
        }),
      });
      if (id) job.dshJobId = String(id);
    } catch {
      // DSH runtime may not expose jobs service
    }
  }

  async function startOrRunCrOperation({
    args = {},
    sessionId = '',
    toolCallId = '',
    rootCallId = '',
    sessionCwd = '',
    signal = null,
    isRepoOp = false,
  } = {}) {
    const rawOp = String(args.operation || '').trim().toLowerCase();
    const { ui, effStandsPath } = await resolveInstallPaths();
    const standsReg = await readStandsRegistry(effStandsPath);
    const crState = buildCrRuntimeState(ui, standsReg);
    const platforms = await detectInstalledPlatforms(programRoots);
    const crLastRuns = normalizeCrState(ui.cr || {}).lastRuns;

    if (rawOp === 'list_jobs') {
      return { ok: true, operation: 'list_jobs', jobs: listCrBgJobs(), crLastRuns };
    }

    if (rawOp === 'job_cancel') {
      const targetId = String(args.jobId || '').trim();
      if (targetId && crBgJobs.has(targetId)) {
        return cancelCrBgJob(targetId);
      }
      if (targetId && targetId.startsWith('crbg-')) {
        return { ok: false, code: 'JOB_NOT_FOUND', error: `Фоновая задача CR «${targetId}» не найдена.` };
      }
      return executeCrSandboxSync({
        args,
        state: crState,
        detectedPlatforms: platforms,
        sessionCwd,
        signal,
      });
    }

    if (rawOp === 'job_status') {
      const targetId = String(args.jobId || '').trim();
      const waitSec = Math.max(0, Math.min(30, Number(args.waitSec || 0)));
      if (targetId && crBgJobs.has(targetId)) {
        const job = crBgJobs.get(targetId);
        if (waitSec === 0 && job.inProgress && job.dshJobId) {
          const thr = jobStatusThrottle.check(targetId, { hasNativePush: true, isTerminal: false });
          if (thr.throttled) {
            return {
              ok: true,
              throttled: true,
              retryAfterSec: thr.retryAfterSec,
              ...serializeBgJob(job),
              summary: thr.message,
              crLastRuns,
            };
          }
        }
        const deadline = Date.now() + waitSec * 1000;
        const initialStage = job.stage;
        while (job.inProgress) {
          if (job.detachedJobId) {
            try {
              const detRes = await executeCrSandboxSync({
                args: { operation: 'job_status', jobId: job.detachedJobId, profileId: job.profileId, workspaceDir: job.workspaceDir },
                state: crState,
                detectedPlatforms: platforms,
                sessionCwd,
              });
              const outcome = resolveDetachedJobOutcome({
                res: detRes,
                prevMisses: Number(job._detachedMisses || 0),
              });
              job._detachedMisses = outcome.misses;
              if (detRes?.progress?.filesCount !== undefined) {
                job.lastLog = `Файлов: ${detRes.progress.filesCount}, прошло ${detRes.elapsedSec || 0} с`;
              }
              if (outcome.action === 'finish') {
                await settleCrBgJob(job, {
                  ok: Boolean(outcome.ok),
                  result: detRes || { ok: false, error: outcome.error },
                  error: outcome.error || detRes?.error || '',
                });
                break;
              }
            } catch (err) {
              const outcome = resolveDetachedJobOutcome({
                err,
                prevMisses: Number(job._detachedMisses || 0),
              });
              job._detachedMisses = outcome.misses;
              if (outcome.action === 'finish') {
                await settleCrBgJob(job, { ok: false, result: { ok: false, error: outcome.error }, error: outcome.error });
                break;
              }
            }
          }
          const remaining = deadline - Date.now();
          if (remaining <= 0 || signal?.aborted) break;
          await new Promise((resolveWait) => {
            const t = setTimeout(resolveWait, Math.min(remaining, job.detachedJobId ? 1500 : remaining));
            const onAbortWait = () => { clearTimeout(t); resolveWait(); };
            if (signal) signal.addEventListener('abort', onAbortWait, { once: true });
            job._waiters.push(() => {
              clearTimeout(t);
              if (signal) signal.removeEventListener('abort', onAbortWait);
              resolveWait();
            });
          });
          if (job.stage !== initialStage) break;
        }
        const latestUi = await readUiState(kitUiStatePath);
        return {
          ok: true,
          ...serializeBgJob(job),
          crLastRuns: normalizeCrState(latestUi.cr || {}).lastRuns,
        };
      }
      // Detached tracker job_status with optional long-poll
      const deadline = Date.now() + waitSec * 1000;
      let res = await executeCrSandboxSync({ args, state: crState, detectedPlatforms: platforms, sessionCwd, signal });
      while (res?.inProgress && Date.now() < deadline && !signal?.aborted) {
        await new Promise((r) => setTimeout(r, Math.min(1500, Math.max(50, deadline - Date.now()))));
        res = await executeCrSandboxSync({ args, state: crState, detectedPlatforms: platforms, sessionCwd, signal });
      }
      return { ...res, crLastRuns };
    }

    const isAsyncEligible = isRepoOp ? HEAVY_REPO_OPS.has(rawOp) : ASYNC_SANDBOX_OPS.has(rawOp);
    const activeProfileId = String(args.profileId || ui.cr?.activeProfileId || '').trim();
    const activeProfile = (ui.cr?.profiles || []).find((p) => p.id === activeProfileId) || ui.cr?.profiles?.[0] || null;
    const resolvedProfileId = activeProfile?.id || activeProfileId || 'default';

    const runCore = async (job, runSignal) => {
      const onProgress = (prog = {}) => {
        if (!job) return;
        const prevStage = job.stage;
        if (prog.stage) job.stage = String(prog.stage);
        if (prog.stageLabel) job.stageLabel = String(prog.stageLabel);
        if (prog.outputPath && !job.workspaceDir) job.workspaceDir = String(prog.outputPath);
        const logLine = prog.stageLabel || prog.message || prog.stage || '';
        if (logLine) job.lastLog = String(logLine).slice(0, 400);
        if (job.stage && job.stage !== prevStage) {
          notifyJobWaiters(job);
          if (args.notifyStages && job.wentBackground && job.sessionId) {
            void wakeAgentWithText(job.sessionId, `[CR ${job.operation}] Этап: ${job.stageLabel || job.stage}`);
          }
        }
      };
      const onSpawnPid = (pid) => {
        if (job && Number(pid) > 0) job.childPids.add(Number(pid));
      };

      if (isRepoOp) {
        return executeCrRepoOperation({
          args,
          state: crState,
          detectedPlatforms: platforms,
          sessionCwd,
          signal: runSignal,
          onSpawnPid,
        });
      }

      if (rawOp === 'sync_and_apply') {
        return executeSyncAndApplyFlow(
          (stepArgs) => executeCrSandboxSync({
            args: stepArgs,
            state: crState,
            detectedPlatforms: platforms,
            sessionCwd,
            onProgress,
            signal: runSignal,
            onSpawnPid,
          }),
          args,
          onProgress,
        );
      }

      return executeCrSandboxSync({
        args,
        state: crState,
        detectedPlatforms: platforms,
        sessionCwd,
        onProgress,
        signal: runSignal,
        onSpawnPid,
      });
    };

    if (!isAsyncEligible) {
      const startedAt = Date.now();
      const res = await runCore(null, signal);
      const durationMs = Date.now() - startedAt;
      let latestRuns = crLastRuns;
      if (rawOp && rawOp !== 'status' && rawOp !== 'list_profiles') {
        latestRuns = (await recordCrLastRun(kitUiStatePath, resolvedProfileId, rawOp, {
          ok: Boolean(res?.ok),
          durationMs,
          summary: res?.summary || '',
          error: res?.error || '',
        })) || crLastRuns;
        notifyStateMutated();
      }
      return { ...res, crLastRuns: latestRuns };
    }

    // Async-eligible heavy CR operation with syncWaitSec (default 10s) -> background + ctx.jobs
    const jobId = `crbg-${Date.now()}-${randomUUID().slice(0, 8)}`;
    const abortController = new AbortController();
    if (signal) {
      if (signal.aborted) abortController.abort();
      else signal.addEventListener('abort', () => abortController.abort(), { once: true });
    }

    const job = {
      jobId,
      operation: rawOp,
      profileId: resolvedProfileId,
      slotId: String(args.slotId || activeProfile?.activeSlotId || ''),
      sessionId: String(sessionId || ''),
      status: 'running',
      inProgress: true,
      wentBackground: false,
      stage: rawOp,
      stageLabel: `Выполнение ${rawOp}…`,
      lastLog: '',
      startedAt: new Date().toISOString(),
      finishedAt: null,
      workspaceDir: String(args.workspaceDir || activeProfile?.workspaceDir || ''),
      detachedJobId: '',
      dshJobId: '',
      result: undefined,
      error: '',
      abortController,
      childPids: new Set(),
      _waiters: [],
      _resolveDshJob: null,
      _detachedMisses: 0,
      _detachedPollTimer: null,
    };
    crBgJobs.set(jobId, job);

    const execPromise = (async () => {
      try {
        const res = await runCore(job, abortController.signal);
        if (res?.inProgress && res?.jobId) {
          job.detachedJobId = String(res.jobId);
          job.lastLog = res.summary || `Фоновый процесс 1С (detached ${res.jobId})`;
          startDetachedJobPoller(job);
          return res;
        }
        await settleCrBgJob(job, {
          ok: Boolean(res?.ok),
          result: res,
          error: res?.error || '',
          cancelled: Boolean(res?.cancelled || abortController.signal.aborted),
        });
        return res;
      } catch (err) {
        const errMsg = String(err?.message ?? err);
        await settleCrBgJob(job, {
          ok: false,
          result: { ok: false, error: errMsg },
          error: errMsg,
          cancelled: abortController.signal.aborted,
        });
        return { ok: false, error: errMsg };
      }
    })();

    const syncWaitSec = args.background
      ? 0
      : Math.max(0, Math.min(60, args.syncWaitSec !== undefined ? Number(args.syncWaitSec) : 10));

    let finishedWithinWait = false;
    let syncResult = null;
    if (syncWaitSec > 0) {
      await Promise.race([
        execPromise.then((r) => { finishedWithinWait = true; syncResult = r; }),
        new Promise((r) => setTimeout(r, syncWaitSec * 1000)),
      ]);
    }

    if (finishedWithinWait && !syncResult?.inProgress) {
      const latestUi = await readUiState(kitUiStatePath);
      return {
        ...(syncResult || { ok: false, error: 'Empty CR result' }),
        jobId,
        crLastRuns: normalizeCrState(latestUi.cr || {}).lastRuns,
      };
    }

    job.wentBackground = true;
    registerDshNativeJob(job, sessionId, toolCallId, rootCallId || toolCallId);
    const latestUi = await readUiState(kitUiStatePath);
    return {
      ok: true,
      inProgress: true,
      ...(syncResult?.applyDevPending ? { applyDevPending: true } : {}),
      jobId: job.jobId,
      operation: job.operation,
      profileId: job.profileId,
      stage: job.stage,
      stageLabel: job.stageLabel,
      lastLog: job.lastLog,
      ...(job.detachedJobId ? { detachedJobId: job.detachedJobId } : {}),
      ...(job.dshJobId ? { dshJobId: job.dshJobId } : {}),
      crLastRuns: normalizeCrState(latestUi.cr || {}).lastRuns,
    };
  }

  async function resolveInstallPaths() {
    const ui = await readUiState(kitUiStatePath);
    const installBaseDir = String(ui.installBaseDir || defaultInstallBase || '').trim();
    const effReposDir = reposDir || (installBaseDir ? join(installBaseDir, 'repos') : '');
    const effRgDir = rgDestDir || (installBaseDir ? join(installBaseDir, 'bin') : join(homedir(), '.onec-ai', 'bin'));
    const effStandsPath = standsPathOpt || defaultStandsFilePath(installBaseDir || (sandboxMode ? dirname(kitUiStatePath) : ''));
    return { ui, installBaseDir, effReposDir, effRgDir, effStandsPath };
  }

  async function runOnecLiteReindex(wsName = '', { pull = false } = {}) {
    const { ui, installBaseDir, effReposDir } = await resolveInstallPaths();
    const liteCmd = String(ui.onecLitePath || '').trim() || 'onec-lite';
    const rt = customRunner
      ? { found: true, command: liteCmd, args: [], rawPath: liteCmd }
      : resolveOnecLiteRuntime({ explicitPath: ui.onecLitePath || '', installBaseDir, reposDir: effReposDir, subcommand: '' });
    const exe = customRunner
      ? liteCmd
      : (rt.found ? rt.rawPath : resolveCliOrThrow(liteCmd.endsWith('.exe') ? liteCmd : 'onec-lite', 'Сначала установите onec-lite или укажите путь к нему.'));
    const state = await readOnecLiteState(onecLiteStatePath);
    const targetNames = wsName ? [wsName] : Object.keys(state.workspaces || {});
    const env = { ONEC_LITE_STATE: onecLiteStatePath, ...(rt.env || {}) };
    if (state.fts_dir) env.ONEC_LITE_FTS_DIR = state.fts_dir;

    if (customRunner) {
      const rArgs = ['sync', ...(pull ? ['--pull'] : []), '--once', ...(wsName ? ['--workspace', wsName] : [])];
      return runner(exe, rArgs, { timeoutMs: 300000, env });
    }

    const logs = [];
    const anyRepo = targetNames.some((n) => {
      const w = state.workspaces?.[n];
      return Boolean(w?.repo || (w?.root && existsSync(join(w.root, '.git'))));
    });
    if (pull || anyRepo) {
      const syncArgs = ['sync', ...(pull ? ['--pull'] : []), '--once', ...(wsName ? ['--workspace', wsName] : [])];
      const sr = rt.wrappedCmd
        ? await spawnStreaming(rt.command, [...rt.args, ...syncArgs], { timeoutMs: 300000, env }, handleOpLine)
        : await spawnStreaming(exe, syncArgs, { timeoutMs: 300000, env }, handleOpLine);
      if (sr.stdout) logs.push(sr.stdout.trim());
    }

    const uvVenvPy = process.platform === 'win32'
      ? [
          join(dirname(exe), 'python.exe'),
          join(process.env.APPDATA || join(homedir(), 'AppData', 'Roaming'), 'uv', 'tools', 'onec-lite', 'Scripts', 'python.exe'),
          join(process.env.APPDATA || join(homedir(), 'AppData', 'Roaming'), 'uv', 'tools', 'onec-vecgraph', 'Scripts', 'python.exe'),
        ]
      : [
          join(dirname(exe), 'python'),
          join(homedir(), '.local', 'share', 'uv', 'tools', 'onec-lite', 'bin', 'python'),
        ];
    const pyExe = uvVenvPy.find((p) => existsSync(p)) || 'python';
    if (liteCmd && existsSync(join(liteCmd, 'src', 'onec_vecgraph'))) {
      env.PYTHONPATH = join(liteCmd, 'src');
    }
    const pyScript = [
      'import json, os, sys',
      'from pathlib import Path',
      'from onec_vecgraph.lite import admin, fts',
      'from onec_vecgraph.lite.workspace import Workspace',
      'wss, _ = admin.load_workspaces(admin.state_file())',
      'targets = [sys.argv[1]] if len(sys.argv) > 1 and sys.argv[1] else list(wss.keys())',
      'out = {}',
      'for n in targets:',
      '    e = wss.get(n)',
      '    if not e: continue',
      '    r = e.get("root") or ""',
      '    if not r and e.get("repo"):',
      '        m = admin.state_file().parent / "mirrors" / n',
      '        if m.is_dir(): r = str(m)',
      '    if not r: continue',
      '    ws = Workspace(r, ext_roots=tuple(e.get("ext_roots") or ()), bsp_roots=tuple(e.get("bsp_roots") or ()))',
      '    out[n] = fts.index_for(ws).build()',
      'print(json.dumps(out, ensure_ascii=False, indent=2))',
    ].join('\n');
    const res = await spawnStreaming(pyExe, ['-c', pyScript, wsName || ''], { timeoutMs: 300000, env }, handleOpLine);
    if (res.stdout) logs.push(res.stdout.trim());
    return { stdout: logs.join('\n'), stderr: res.stderr || '' };
  }

  let busyOp = null;
  let opCounter = 0;
  let opState = null;

  function resolveCliOrThrow(binName, missingHint) {
    if (customRunner) return binName;
    const resolved = resolveToolExecutable(binName);
    if (!resolved.found) {
      throw new Error(`${binName} не найден в PATH или ~/.local/bin. ${missingHint}`);
    }
    return resolved.path;
  }

  function initOpState(opName, title, plannedSteps = []) {
    opCounter += 1;
    opState = {
      id: opCounter,
      name: opName,
      title,
      status: 'running',
      startedAt: new Date().toISOString(),
      finishedAt: null,
      progressPct: plannedSteps.length ? 5 : 15,
      steps: plannedSteps.map((s, i) => ({
        id: s.id,
        label: s.label,
        status: i === 0 ? 'running' : 'pending',
      })),
      tail: [],
      error: '',
    };
  }

  function handleOpLine(line) {
    if (!opState) return;
    const trimmed = String(line || '').trim();
    if (!trimmed) return;
    const stepMatch = trimmed.match(/^::STEP::([^:]+)::(.*)$/);
    if (stepMatch) {
      const [, stepId, stepLabel] = stepMatch;
      const idx = opState.steps.findIndex((s) => s.id === stepId);
      if (idx >= 0) {
        opState.steps.forEach((s, i) => {
          if (i < idx) s.status = 'done';
          else if (i === idx) {
            s.status = stepId === 'done' ? 'done' : 'running';
            if (stepLabel) s.label = stepLabel;
          }
        });
        const doneCount = opState.steps.filter((s) => s.status === 'done').length;
        opState.progressPct = stepId === 'done'
          ? 100
          : Math.min(95, Math.max(10, Math.round(((idx + 0.35) / Math.max(1, opState.steps.length)) * 100)));
        if (doneCount === opState.steps.length) opState.progressPct = 100;
      }
      opState.tail = [...opState.tail.slice(-30), stepLabel || trimmed];
      return;
    }
    opState.tail = [...opState.tail.slice(-30), trimmed];
  }

  async function runPs(args, timeoutMs = 300000, { stream = false } = {}) {
    const fullArgs = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', installPs1, ...args];
    if (reposDir) fullArgs.push('-ReposDir', reposDir);
    if (dshProfileDir) fullArgs.push('-DshProfileDir', dshProfileDir);
    if (globalSkillsDir) fullArgs.push('-GlobalSkillsDir', globalSkillsDir);
    if (stream && !customRunner) {
      return spawnStreaming('powershell', fullArgs, { timeoutMs, cwd: kitRoot }, handleOpLine);
    }
    return runner('powershell', fullArgs, { timeoutMs, cwd: kitRoot });
  }

  const scheduler = new AutoSyncScheduler({}, async (cfg) => {
    if (busyOp) return { ok: false, skipped: true, reason: `busy:${busyOp}` };
    busyOp = 'scheduler';
    try {
      const logs = [];
      if (cfg.autoPullRepos) {
        const { stdout } = await runPs(['-Command', 'update', '-Clients', 'dsh'], 300000);
        logs.push({ step: 'update', stdout: stdout.slice(0, 1000) });
      }
      if (cfg.autoPullProjects && cfg.autoReindexOnecLite) {
        const { stdout } = await runOnecLiteReindex('', { pull: true });
        logs.push({ step: 'pull_and_reindex', stdout: stdout.slice(0, 1000) });
      } else if (cfg.autoPullProjects) {
        if (customRunner) {
          const { stdout } = await runOnecLiteReindex('', { pull: true });
          logs.push({ step: 'pull_projects', stdout: stdout.slice(0, 1000) });
        } else {
          const ui = await readUiState(kitUiStatePath);
          const liteCmd = String(ui.onecLitePath || '').trim() || 'onec-lite';
          const exe = resolveCliOrThrow(liteCmd.endsWith('.exe') ? liteCmd : 'onec-lite', 'Сначала установите onec-lite или укажите путь к нему.');
          const state = await readOnecLiteState(onecLiteStatePath);
          const env = { ONEC_LITE_STATE: onecLiteStatePath };
          if (state.fts_dir) env.ONEC_LITE_FTS_DIR = state.fts_dir;
          const { stdout } = await spawnStreaming(exe, ['sync', '--pull', '--once'], { timeoutMs: 300000, env }, handleOpLine);
          logs.push({ step: 'pull_projects', stdout: stdout.slice(0, 1000) });
        }
      } else if (cfg.autoReindexOnecLite) {
        const liteState = await readOnecLiteState(onecLiteStatePath);
        const ws = liteState.active;
        const { stdout } = await runOnecLiteReindex(ws, { pull: false });
        logs.push({ step: 'reindex', workspace: ws, stdout: stdout.slice(0, 1000) });
      }
      if (cfg.autoPullProjectRules) {
        const { ui, installBaseDir } = await resolveInstallPaths();
        const cacheRoot = join(installBaseDir || dirname(kitUiStatePath), 'repos', 'rules-cache');
        const agentsMdPath = globalSkillsDir ? join(dirname(resolve(globalSkillsDir)), 'AGENTS.md') : '';
        let teamReadme = '';
        if (ui?.globalRules) {
          const gRes = await syncGlobalTeamRules({
            installBaseDir: installBaseDir || dirname(kitUiStatePath),
            globalRules: ui.globalRules,
            rulesRepoCacheDir: cacheRoot,
            agentsMdPath,
            execRunner: runner,
          });
          teamReadme = gRes.readmePath || '';
          logs.push({ step: 'global_rules', ...gRes });
        }
        const liteSt = await readOnecLiteState(onecLiteStatePath);
        const byWs = ui?.projectRulesByWorkspace || {};
        for (const [wsName, pr] of Object.entries(byWs)) {
          const wsRoot = liteSt.workspaces?.[wsName]?.root || '';
          const pRoot = String(pr?.projectRoot || ui?.projectRootsByWorkspace?.[wsName] || detectSafeProjectRoot(wsRoot) || '').trim();
          if (pRoot && (pr?.repoUrl || pr?.sourceDir || pr?.devPrefix)) {
            const resPr = await syncProjectRules({
              projectRoot: pRoot,
              projectRules: pr,
              workspaceFormat: detectWorkspaceFormat(wsRoot),
              teamRulesReadmePath: teamReadme,
              rulesRepoCacheDir: cacheRoot,
              execRunner: runner,
            });
            logs.push({ step: `project_rules:${wsName}`, ...resPr });
          }
        }
        if (ui?.projectRoot && (ui?.projectRules?.repoUrl || ui?.projectRules?.sourceDir)) {
          const resRules = await syncProjectRules({
            projectRoot: ui.projectRoot,
            projectRules: ui.projectRules || {},
            teamRulesReadmePath: teamReadme,
            rulesRepoCacheDir: cacheRoot,
            execRunner: runner,
          });
          logs.push({ step: 'project_rules', ...resRules });
        }
      }
      return { ok: true, logs };
    } finally {
      busyOp = null;
    }
  });

  // Load persisted schedule on startup without blocking constructor
  void readUiState(kitUiStatePath).then((ui) => {
    if (ui?.schedule && Number(ui.schedule.intervalMinutes) > 0) {
      scheduler.configure(ui.schedule);
    }
  });

  async function runExclusive(opName, res, fn, meta = {}) {
    if (busyOp) {
      return sendJson(res, 409, { ok: false, error: `Operation already running: ${busyOp}` });
    }
    busyOp = opName;
    initOpState(opName, meta.title || opName, meta.steps || []);
    try {
      const result = await fn();
      if (opState) {
        opState.status = 'done';
        opState.finishedAt = new Date().toISOString();
        opState.progressPct = 100;
        opState.steps.forEach((s) => { s.status = 'done'; });
      }
      sendJson(res, 200, { ok: true, operation: opName, ...result });
    } catch (err) {
      if (opState) {
        opState.status = 'error';
        opState.finishedAt = new Date().toISOString();
        opState.error = String(err?.message ?? err);
        const runningStep = opState.steps.find((s) => s.status === 'running');
        if (runningStep) runningStep.status = 'error';
      }
      sendJson(res, 500, {
        ok: false,
        operation: opName,
        error: String(err?.message ?? err),
        stdout: err?.stdout || '',
        stderr: err?.stderr || '',
      });
    } finally {
      busyOp = null;
    }
  }

  async function getOpStatus(req, res) {
    if (req.method !== 'GET') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    sendJson(res, 200, { ok: true, busyOp, op: opState });
  }

  async function getStatus(req, res) {
    if (req.method !== 'GET') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    try {
      const urlObj = new URL(req.url || '/open-1c-kit/status', 'http://127.0.0.1');
      const checkUpdates = urlObj.searchParams.get('checkUpdates') === '1';
      const force = urlObj.searchParams.get('force') === '1';
      const doctor = await getDoctorCached({ force, checkUpdates });

      let roles = {};
      try {
        roles = JSON.parse(await readFile(rolesJsonPath, 'utf8')).roles || {};
      } catch {
        roles = {};
      }
      const platforms = await detectInstalledPlatforms(programRoots);
      const liteState = await autoConnectPlatformHelp(onecLiteStatePath, platforms);
      const fts = await inspectFtsStatuses(liteState, onecLiteStatePath);
      let disk = null;
      try {
        disk = await inspectDiskSpace(fts.ftsDir);
      } catch {
        disk = null;
      }
      const { ui: uiState, installBaseDir, effStandsPath } = await resolveInstallPaths();
      const connected = await inspectConnectedState({
        dshProfileDir,
        globalSkillsDir,
        bslExe: uiState.bslExe || '',
        installBaseDir,
      });
      const stands = await readStandsRegistry(effStandsPath);
      const standEnvStatus = {};
      for (const [sid, st] of Object.entries(stands.stands || {})) {
        const envName = String(st.password_env || '').trim() || 'ONEC_STAND_PASSWORD';
        standEnvStatus[sid] = { envName, isSet: Boolean(process.env[envName]) };
      }
      const tokenEnvName = String(uiState.oneCLiteTokenEnv || '').trim();
      const oneCLiteTokenStatus = {
        envName: tokenEnvName,
        isSet: tokenEnvName ? Boolean(process.env[tokenEnvName]) : true,
      };
      const workspaceMeta = {};
      for (const [wsName, ws] of Object.entries(liteState.workspaces || {})) {
        const wsRule = uiState.projectRulesByWorkspace?.[wsName] || {};
        const pRoot = String(
          wsRule.projectRoot || uiState.projectRootsByWorkspace?.[wsName] || (ws?.root ? detectSafeProjectRoot(ws.root) : '') || '',
        ).trim();
        workspaceMeta[wsName] = {
          format: detectWorkspaceFormat(ws?.root || ''),
          projectRoot: pRoot,
        };
      }
      const crNormalized = normalizeCrState(uiState.cr || {});
      const activeJobs = listCrBgJobs().filter((j) => j.inProgress);
      const confPath = resolveDefault1cClientConfPath(platforms[0]?.path || '');
      const confInfo = inspect1cClientConfCfg(confPath);
      const unsafeActionProtection = {
        enabled: Boolean(uiState.unsafeActionProtection?.enabled),
        regex: String(uiState.unsafeActionProtection?.regex || confInfo.currentRegex || ''),
        confPath: confInfo.confPath,
        hasDirective: Boolean(confInfo.hasDirective),
      };
      let dynamicRulesCatalog = { builtinCount: 0, builtinIds: [], customCount: 0, customDirs: [], customIds: [] };
      try {
        dynamicRulesCatalog = dynamicRulesCatalogProvider() || dynamicRulesCatalog;
      } catch { /* ignore */ }

      sendJson(res, 200, {
        ok: true,
        pluginVersion: PLUGIN_VERSION,
        kitRoot,
        sandboxMode,
        installBaseDir,
        busyOp,
        lastOp: opState,
        doctor,
        roles,
        liteState,
        fts,
        orphanIndexes: fts.orphans || { count: 0, sizeMb: 0, files: [] },
        workspaceMeta,
        platforms,
        disk,
        uiState,
        stands,
        standEnvStatus,
        oneCLiteTokenStatus,
        bslEngine: uiState.bslEngine || 'auto',
        guards: normalizeGuardsConfig(uiState.guards || {}),
        sessionToggles: getPublicSessionToggles(),
        scope: normalizeScopeConfig(uiState.scope || {}),
        dynamicRulesCatalog,
        cr: {
          ...crNormalized,
          activeJobs,
        },
        unsafeActionProtection,
        globalRules: uiState.globalRules || {},
        projectRulesByWorkspace: uiState.projectRulesByWorkspace || {},
        projectRules: uiState.projectRules || {},
        connected,
        schedule: scheduler.status(),
      });
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postMcpSetup(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    return runExclusive('mcp-setup', res, async () => {
      const { stdout, stderr } = await runPs(['-Command', 'mcp-setup'], 300000, { stream: true });
      doctorCache = { data: null, fetchedAt: 0 };
      notifyStateMutated();
      return { stdout, stderr };
    }, {
      title: 'Установка MCP-серверов (uv + репозитории)',
      steps: [
        { id: 'sync', label: 'Синхронизация onec-vecgraph и cc-1c-skills' },
        { id: 'bsl', label: 'Установка onec-bsl-mcp' },
        { id: 'stand', label: 'Установка onec-stand-mcp' },
        { id: 'lite', label: 'Установка onec-lite (Python 3.12)' },
        { id: 'done', label: 'Завершение установки MCP' },
      ],
    });
  }

  async function postBslSetup(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      body = {};
    }
    const engineChoice = body?.engine === 'bsl-ls' ? 'bsl-ls' : 'bsl-analyzer';
    return runExclusive('bsl-setup', res, async () => {
      const exe = resolveCliOrThrow('onec-bsl-mcp', 'Сначала нажмите «Установить / обновить MCP (uv)».');
      const label = engineChoice === 'bsl-ls' ? 'Java BSL Language Server' : 'Rust bsl-analyzer (без Java)';
      handleOpLine(`::STEP::download::Загрузка ${label} через ${exe}...`);
      const args = ['setup', '--engine', engineChoice];
      const { stdout, stderr } = customRunner
        ? await runner(exe, args, { timeoutMs: 300000 })
        : await spawnStreaming(exe, args, { timeoutMs: 300000 }, handleOpLine);
      doctorCache = { data: null, fetchedAt: 0 };
      notifyStateMutated();
      return { stdout, stderr, engine: engineChoice };
    }, {
      title: engineChoice === 'bsl-ls' ? 'Загрузка Java BSL Language Server' : 'Загрузка Rust bsl-analyzer (без Java)',
      steps: [{ id: 'download', label: 'Скачивание и проверка контрольной суммы' }],
    });
  }

  async function postRgSetup(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    return runExclusive('rg-setup', res, async () => {
      const { effRgDir } = await resolveInstallPaths();
      const resDl = await downloadRipgrepFromGitHub(effRgDir, { fetchFn, execRunner: runner });
      await setGlobalOnecLiteSettings(onecLiteStatePath, { rg_path: resDl.rgPath });
      notifyStateMutated();
      return resDl;
    }, {
      title: 'Скачивание ripgrep (rg.exe) с GitHub',
      steps: [{ id: 'rg', label: 'Загрузка и распаковка rg.exe' }],
    });
  }

  async function postApply(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    let cleanTokenEnv = '';
    let cleanLiteUrl = '';
    let cleanStandUrl = '';
    try {
      if (body.oneCLiteMode === 'shared_http') {
        cleanTokenEnv = validateEnvVarName(body.oneCLiteTokenEnv || '');
        cleanLiteUrl = validateCleanHttpUrl(body.oneCLiteUrl || '', 'oneCLiteUrl');
        if (!cleanLiteUrl) throw new Error('oneCLiteUrl is required for shared_http mode');
      }
      if (body.standUrl) {
        cleanStandUrl = validateCleanHttpUrl(body.standUrl, 'standUrl');
      }
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
    return runExclusive('apply', res, async () => {
      const { effStandsPath } = await resolveInstallPaths();
      const standsReg = await readStandsRegistry(effStandsPath);
      const hasStands = Object.keys(standsReg.stands || {}).length > 0;
      const installBase = String(body.installBaseDir ?? '').trim();
      const litePath = String(body.onecLitePath ?? '').trim();

      const args = [
        '-Command', 'init',
        '-Clients', 'dsh',
        '-ProjectRoot', String(body.projectRoot || '.'),
        '-Roles', Array.isArray(body.roles) && body.roles.length ? body.roles.join(',') : String(body.roles || 'all'),
        '-OneCLiteState', onecLiteStatePath,
      ];
      const curLite = await readOnecLiteState(onecLiteStatePath);
      const hasWorkspaces = Object.keys(curLite.workspaces || {}).length > 0;
      if (installBase) args.push('-InstallBaseDir', installBase);
      if (litePath) args.push('-OneCLiteCmd', litePath);
      if (hasStands) args.push('-StandsFile', effStandsPath);
      if (!hasWorkspaces && body.oneCLiteRoot) args.push('-OneCLiteRoot', String(body.oneCLiteRoot));
      if (!hasWorkspaces && body.oneCLiteWorkspace) args.push('-OneCLiteWorkspace', String(body.oneCLiteWorkspace));
      if (body.oneCLiteMode) args.push('-OneCLiteMode', String(body.oneCLiteMode));
      if (cleanLiteUrl) args.push('-OneCLiteUrl', cleanLiteUrl);
      if (cleanTokenEnv) args.push('-OneCLiteTokenEnv', cleanTokenEnv);
      if (body.oneCLiteFtsDir) args.push('-OneCLiteFtsDir', String(body.oneCLiteFtsDir));
      if (body.bslExe) args.push('-BslExe', String(body.bslExe));
      if (Number(body.bslHeapMb) > 0) args.push('-BslHeapMb', String(Number(body.bslHeapMb)));
      if (body.bslEngine && ['auto', 'bsl-analyzer', 'bsl-ls'].includes(String(body.bslEngine))) {
        args.push('-BslEngine', String(body.bslEngine));
      }
      if (!hasStands && cleanStandUrl) args.push('-StandUrl', cleanStandUrl, '-StandRole', String(body.standRole || 'dev'));
      if (!hasStands && body.standUser) args.push('-StandUser', String(body.standUser));
      if (body.applyDshPatch !== false) args.push('-ApplyDshPatch');
      if (body.installDshPlugin) args.push('-InstallDshPlugin');
      if (body.globalSkills !== false) args.push('-GlobalSkills');

      const prevUi = await readUiState(kitUiStatePath);
      await updateUiState(kitUiStatePath, {
        installBaseDir: installBase || prevUi.installBaseDir || '',
        onecLitePath: litePath,
        rgPath: body.rgPath ?? prevUi.rgPath ?? '',
        projectRoot: body.projectRoot ?? prevUi.projectRoot ?? '.',
        roles: Array.isArray(body.roles) ? body.roles : (prevUi.roles || ['developer']),
        oneCLiteMode: body.oneCLiteMode || prevUi.oneCLiteMode || 'local_stdio',
        oneCLiteUrl: cleanLiteUrl || prevUi.oneCLiteUrl || '',
        oneCLiteTokenEnv: cleanTokenEnv,
        bslEngine: body.bslEngine || prevUi.bslEngine || 'auto',
        bslExe: body.bslExe ?? prevUi.bslExe ?? '',
        bslHeapMb: Number(body.bslHeapMb ?? prevUi.bslHeapMb ?? 0),
        standUrl: cleanStandUrl || prevUi.standUrl || '',
        standRole: body.standRole || prevUi.standRole || 'dev',
        standUser: body.standUser ?? prevUi.standUser ?? '',
      });
      if (body.rgPath !== undefined || body.oneCLiteFtsDir !== undefined) {
        await setGlobalOnecLiteSettings(onecLiteStatePath, {
          ...(body.rgPath !== undefined ? { rg_path: String(body.rgPath || '') } : {}),
          ...(body.oneCLiteFtsDir !== undefined ? { fts_dir: String(body.oneCLiteFtsDir || '') } : {}),
        });
      }

      const { stdout, stderr } = await runPs(args, 180000, { stream: true });
      const latestUi = await readUiState(kitUiStatePath);
      const latestLite = await readOnecLiteState(onecLiteStatePath);
      const latestPlats = await detectInstalledPlatforms(programRoots);
      const syncedRoots = new Set();
      const mainRoot = String(body.projectRoot || latestUi.projectRoot || '.').trim();
      if (mainRoot && mainRoot !== '.') syncedRoots.add(mainRoot);
      for (const [wsName, ws] of Object.entries(latestLite.workspaces || {})) {
        const wsRule = latestUi.projectRulesByWorkspace?.[wsName] || {};
        const rPath = String(wsRule.projectRoot || latestUi.projectRootsByWorkspace?.[wsName] || (ws?.root ? detectSafeProjectRoot(ws.root) : '')).trim();
        if (!rPath || syncedRoots.has(rPath)) continue;
        syncedRoots.add(rPath);
        await syncV8ProjectJson({
          projectRoot: rPath,
          standsRegistry: standsReg,
          liteState: latestLite,
          platforms: latestPlats,
          projectRules: wsRule,
        });
      }
      if (mainRoot) {
        await syncV8ProjectJson({
          projectRoot: mainRoot,
          standsRegistry: standsReg,
          liteState: latestLite,
          platforms: latestPlats,
          projectRules: latestUi.projectRules || {},
        });
      }
      doctorCache = { data: null, fetchedAt: 0 };
      notifyStateMutated();
      return {
        stdout,
        stderr,
        restartRecommended: body.applyDshPatch !== false,
      };
    }, {
      title: 'Применение ролей, правил и MCP в профиль DSH',
      steps: [{ id: 'apply', label: 'Рендеринг cordis.patch.yml, AGENTS.md и скиллов' }],
    });
  }

  async function postUpdate(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    return runExclusive('update', res, async () => {
      const args = [
        '-Command', 'update',
        '-Clients', 'dsh',
        '-ProjectRoot', String(body.projectRoot || '.'),
        '-Roles', Array.isArray(body.roles) && body.roles.length ? body.roles.join(',') : String(body.roles || 'all'),
      ];
      if (body.globalSkills !== false) args.push('-GlobalSkills');
      const { stdout, stderr } = await runPs(args, 300000, { stream: true });
      doctorCache = { data: null, fetchedAt: 0 };
      notifyStateMutated();
      return { stdout, stderr };
    }, {
      title: 'Обновление комплекта, зависимостей и скиллов',
      steps: [
        { id: 'self', label: 'Обновление open-1c-ai-kit' },
        { id: 'deps', label: 'Обновление onec-vecgraph и cc-1c-skills' },
        { id: 'render', label: 'Обновление правил и скиллов' },
      ],
    });
  }

  async function postWorkspaceSave(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const previousName = String(body.previousName || '').trim();
      const saved = await upsertWorkspace(onecLiteStatePath, body.name, body.config || body, {
        setActive: body.setActive !== false,
        previousName,
      });
      if (body.fts_dir !== undefined || body.rg_path !== undefined || body.platform_help !== undefined) {
        await setGlobalOnecLiteSettings(onecLiteStatePath, {
          fts_dir: body.fts_dir,
          rg_path: body.rg_path,
          platform_help: body.platform_help,
        });
      }
      if (body.projectRoot !== undefined) {
        const uiPrev = await readUiState(kitUiStatePath);
        const byRootsPatch = { [saved.workspace]: String(body.projectRoot || '').trim() };
        const byRulesPatch = {};
        if (previousName && previousName !== saved.workspace) {
          byRootsPatch[previousName] = null;
          if (uiPrev.projectRulesByWorkspace?.[previousName]) {
            byRulesPatch[saved.workspace] = {
              ...uiPrev.projectRulesByWorkspace[previousName],
              projectRoot: byRootsPatch[saved.workspace] || uiPrev.projectRulesByWorkspace[previousName].projectRoot,
            };
            byRulesPatch[previousName] = null;
          }
        }
        await updateUiState(kitUiStatePath, {
          projectRootsByWorkspace: byRootsPatch,
          ...(Object.keys(byRulesPatch).length ? { projectRulesByWorkspace: byRulesPatch } : {}),
        });
      }
      if (previousName && previousName !== saved.workspace) {
        const { effStandsPath } = await resolveInstallPaths();
        const reg = await readStandsRegistry(effStandsPath);
        for (const [sid, st] of Object.entries(reg.stands || {})) {
          if (st.workspace === previousName) {
            await upsertStand(effStandsPath, sid, { ...st, workspace: saved.workspace });
          }
        }
      }
      await syncV8FromCurrentState(String(body.projectRoot || ''));
      const liteState = await readOnecLiteState(onecLiteStatePath);
      const fts = await inspectFtsStatuses(liteState, onecLiteStatePath);
      notifyStateMutated();
      sendJson(res, 200, { ok: true, workspace: saved.workspace, liteState, fts });
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postWorkspaceDelete(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const targetName = String(body.name || '');
      const result = await removeWorkspace(onecLiteStatePath, targetName);
      const { effStandsPath } = await resolveInstallPaths();
      const reg = await readStandsRegistry(effStandsPath);
      for (const [sid, st] of Object.entries(reg.stands || {})) {
        if (st.workspace === targetName) {
          await upsertStand(effStandsPath, sid, { ...st, workspace: '' });
        }
      }
      await updateUiState(kitUiStatePath, {
        projectRootsByWorkspace: { [targetName]: null },
        projectRulesByWorkspace: { [targetName]: null },
      });
      await syncV8FromCurrentState();
      notifyStateMutated();
      sendJson(res, 200, { ok: true, removed: result.removed, liteState: result.state });
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postWorkspaceActive(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const liteState = await setActiveWorkspace(onecLiteStatePath, String(body.name || ''));
      notifyStateMutated();
      sendJson(res, 200, { ok: true, liteState });
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postDiscoverExt(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const extensions = await discoverExtensions(String(body.root || ''));
      sendJson(res, 200, { ok: true, extensions });
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postOnecLiteReindex(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    const ws = String(body.workspace || '').trim();
    return runExclusive('onec-lite-reindex', res, async () => {
      const { stdout, stderr } = await runOnecLiteReindex(ws);
      const liteState = await readOnecLiteState(onecLiteStatePath);
      const fts = await inspectFtsStatuses(liteState, onecLiteStatePath);
      return { stdout, stderr, fts };
    }, {
      title: `Переиндексация FTS5 (${ws || 'все проекты'})`,
      steps: [{ id: 'fts', label: 'Построение поискового индекса FTS5' }],
    });
  }

  async function postOnecLiteDetect(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    try {
      const { installBaseDir, effReposDir } = await resolveInstallPaths();
      const detected = await detectOnecLiteInstallations({
        reposDir: effReposDir,
        installBaseDir,
        fetchFn,
        statePath: onecLiteStatePath,
      });
      sendJson(res, 200, { ok: true, detected });
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function syncV8FromCurrentState(explicitRoot = '', removedStandIds = []) {
    const { ui, effStandsPath } = await resolveInstallPaths();
    const [standsRegistry, liteState, platforms] = await Promise.all([
      readStandsRegistry(effStandsPath),
      readOnecLiteState(onecLiteStatePath),
      detectInstalledPlatforms(programRoots),
    ]);
    const roots = new Set();
    if (explicitRoot && explicitRoot !== '.') roots.add(explicitRoot);
    if (ui.projectRoot && ui.projectRoot !== '.') roots.add(ui.projectRoot);
    for (const [wsName, ws] of Object.entries(liteState.workspaces || {})) {
      const rPath = String(
        ui.projectRulesByWorkspace?.[wsName]?.projectRoot
        || ui.projectRootsByWorkspace?.[wsName]
        || (ws?.root ? detectSafeProjectRoot(ws.root) : ''),
      ).trim();
      if (rPath) roots.add(rPath);
    }
    if (roots.size === 0) return { skipped: true };
    let lastRes = { skipped: true };
    for (const root of roots) {
      lastRes = await syncV8ProjectJson({
        projectRoot: root,
        standsRegistry,
        liteState,
        platforms,
        projectRules: ui.projectRules || {},
        removedStandIds,
      });
    }
    return lastRes;
  }

  async function postStandSave(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const { effStandsPath } = await resolveInstallPaths();
      const prevId = String(body.previousId || '').trim();
      const saved = await upsertStand(effStandsPath, body.id, body, {
        setDefault: Boolean(body.setDefault),
        previousId: prevId,
      });
      const removed = prevId && prevId !== saved.stand ? [prevId] : [];
      await syncV8FromCurrentState(String(body.projectRoot || ''), removed);
      notifyStateMutated();
      sendJson(res, 200, { ok: true, stand: saved.stand, deduplicated: Boolean(saved.deduplicated), stands: saved.registry });
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postStandDelete(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const { effStandsPath } = await resolveInstallPaths();
      const delId = String(body.id || '');
      const result = await removeStand(effStandsPath, delId);
      await syncV8FromCurrentState(String(body.projectRoot || ''), delId ? [delId] : []);
      notifyStateMutated();
      sendJson(res, 200, { ok: true, removed: result.removed, stands: result.registry });
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postStandDefault(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const { effStandsPath } = await resolveInstallPaths();
      const stands = await setDefaultStand(effStandsPath, String(body.id || ''));
      await syncV8FromCurrentState(String(body.projectRoot || ''));
      notifyStateMutated();
      sendJson(res, 200, { ok: true, stands });
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postPlatformHelp(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const version = String(body.version || '').trim();
      const helpPath = String(body.path || '').trim();
      const action = body.action === 'remove' ? 'remove' : 'add';
      if (!helpPath) return sendJson(res, 400, { ok: false, error: 'Укажите каталог bin платформы (.hbk)' });
      const state = await readOnecLiteState(onecLiteStatePath);
      const current = Array.isArray(state.platform_help) ? state.platform_help : [];
      const normTarget = resolve(helpPath).toLowerCase();
      let next = current.filter((e) => e && e.path && resolve(String(e.path)).toLowerCase() !== normTarget);
      if (action === 'add') {
        next = [...next, { version, path: helpPath }];
      }
      const liteState = await setGlobalOnecLiteSettings(onecLiteStatePath, {
        platform_help: next,
        platform_help_manual: true,
      });
      notifyStateMutated();
      sendJson(res, 200, { ok: true, liteState });
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postGlobalRulesSave(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const globalRules = {
        standards: String(body.standards || '').trim(),
        localDir: String(body.localDir || '').trim(),
        repoUrl: String(body.repoUrl || '').trim(),
        branch: String(body.branch || 'main').trim() || 'main',
      };
      if (globalRules.repoUrl && /^https?:\/\//i.test(globalRules.repoUrl)) {
        validateCleanHttpUrl(globalRules.repoUrl, 'Git URL общих правил');
      }
      await updateUiState(kitUiStatePath, { globalRules });
      const { installBaseDir } = await resolveInstallPaths();
      const cacheRoot = join(installBaseDir || dirname(kitUiStatePath), 'repos', 'rules-cache');
      const agentsMdPath = globalSkillsDir ? join(dirname(resolve(globalSkillsDir)), 'AGENTS.md') : '';
      const syncResult = await syncGlobalTeamRules({
        installBaseDir: installBaseDir || dirname(kitUiStatePath),
        globalRules,
        rulesRepoCacheDir: cacheRoot,
        agentsMdPath,
        execRunner: runner,
      });
      notifyStateMutated();
      sendJson(res, 200, { ok: true, globalRules, syncResult });
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postProjectRulesSave(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const prevUi = await readUiState(kitUiStatePath);
      const workspace = String(body.workspace || '').trim();
      const liteState = await readOnecLiteState(onecLiteStatePath);
      const wsRoot = workspace ? (liteState.workspaces?.[workspace]?.root || '') : '';
      const projectRoot = String(
        body.projectRoot
        ?? (workspace ? (prevUi.projectRulesByWorkspace?.[workspace]?.projectRoot || prevUi.projectRootsByWorkspace?.[workspace] || detectSafeProjectRoot(wsRoot)) : '')
        ?? prevUi.projectRoot
        ?? '',
      ).trim();
      const projectRules = {
        projectRoot,
        devPrefix: String(body.devPrefix || '').trim(),
        cfeOnly: Boolean(body.cfeOnly),
        configVersion: String(body.configVersion || '').trim(),
        bspVersion: String(body.bspVersion || '').trim(),
        sourceDir: String(body.sourceDir || '').trim(),
        repoUrl: String(body.repoUrl || '').trim(),
        branch: String(body.branch || 'main').trim() || 'main',
        notes: String(body.notes || '').trim(),
      };
      if (projectRules.repoUrl && /^https?:\/\//i.test(projectRules.repoUrl)) {
        validateCleanHttpUrl(projectRules.repoUrl, 'Git URL проектных правил');
      }
      let scheduleStatus = scheduler.status();
      if (body.autoPullProjectRules !== undefined) {
        const autoPullRules = Boolean(body.autoPullProjectRules);
        const reqInterval = Number(body.rulesSyncIntervalMinutes);
        const nextInterval = autoPullRules
          ? (reqInterval > 0 ? reqInterval : (scheduler.config.intervalMinutes > 0 ? scheduler.config.intervalMinutes : 60))
          : scheduler.config.intervalMinutes;
        scheduleStatus = scheduler.configure({
          autoPullProjectRules: autoPullRules,
          intervalMinutes: nextInterval,
        });
      }
      await updateUiState(kitUiStatePath, {
        ...(!workspace && projectRoot ? { projectRoot } : {}),
        ...(!workspace ? { projectRules } : {}),
        ...(workspace ? {
          projectRulesByWorkspace: { [workspace]: projectRules },
          ...(projectRoot ? { projectRootsByWorkspace: { [workspace]: projectRoot } } : {}),
        } : {}),
        schedule: scheduler.config,
      });
      const { installBaseDir } = await resolveInstallPaths();
      const base = installBaseDir || dirname(kitUiStatePath);
      const cacheRoot = join(base, 'repos', 'rules-cache');
      const teamRulesReadmePath = join(base, 'team-rules', 'README.md');
      const syncResult = body.syncNow !== false && projectRoot
        ? await syncProjectRules({
            projectRoot,
            projectRules,
            workspaceFormat: detectWorkspaceFormat(wsRoot),
            teamRulesReadmePath: existsSync(teamRulesReadmePath) ? teamRulesReadmePath : '',
            rulesRepoCacheDir: cacheRoot,
            execRunner: runner,
          })
        : { ok: true, skipped: true };
      const v8Project = projectRoot ? await syncV8FromCurrentState(projectRoot) : { skipped: true };
      notifyStateMutated();
      sendJson(res, 200, { ok: true, workspace, projectRules, syncResult, v8Project, schedule: scheduleStatus });
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function getAgentPreview(req, res) {
    if (req.method !== 'GET') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    try {
      const urlObj = new URL(req.url || '/open-1c-kit/agent-preview', 'http://127.0.0.1');
      const wsName = String(urlObj.searchParams.get('workspace') || '').trim();
      const { ui, installBaseDir } = await resolveInstallPaths();
      const liteState = await readOnecLiteState(onecLiteStatePath);
      const wsRoot = wsName ? (liteState.workspaces?.[wsName]?.root || '') : '';
      const pRoot = String(
        (wsName ? (ui.projectRulesByWorkspace?.[wsName]?.projectRoot || ui.projectRootsByWorkspace?.[wsName] || detectSafeProjectRoot(wsRoot)) : '')
        || ui.projectRoot
        || '',
      ).trim();
      const agentsMdPath = globalSkillsDir ? join(dirname(resolve(globalSkillsDir)), 'AGENTS.md') : '';
      const preview = await buildAgentPreview({
        projectRoot: pRoot,
        workspaceName: wsName,
        installBaseDir: installBaseDir || dirname(kitUiStatePath),
        agentsMdPath,
      });
      sendJson(res, 200, preview);
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postIbasesScan(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      body = {};
    }
    try {
      const result = await scanIbasesV8i({ appDataDir: String(body.appDataDir || '') });
      sendJson(res, 200, result);
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postFtsPrune(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    try {
      const liteState = await readOnecLiteState(onecLiteStatePath);
      const result = await pruneOrphanFtsIndexes(liteState, onecLiteStatePath);
      const fts = await inspectFtsStatuses(liteState, onecLiteStatePath);
      sendJson(res, 200, { ...result, fts, orphanIndexes: fts.orphans });
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postTestRemoteOnecLite(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    const probe = await probeRemoteOnecLite(body.url, body.tokenEnv, fetchFn);
    sendJson(res, probe.ok ? 200 : 502, probe);
  }

  async function postBslCheck(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    try {
      const exe = resolveCliOrThrow('onec-bsl-mcp', 'Сначала нажмите «Установить недостающие компоненты».');
      const { stdout, stderr } = await runner(exe, ['doctor'], { timeoutMs: 15000 });
      const raw = (stdout || stderr || '').trim();
      let parsed = null;
      try {
        parsed = JSON.parse(raw);
      } catch {
        parsed = null;
      }
      sendJson(res, 200, {
        ok: true,
        available: parsed ? Boolean(parsed.available) : true,
        path: parsed?.path || exe,
        javaPath: parsed?.java_path || '',
        javaVersion: parsed?.java_version || '',
        hint: parsed?.hint || '',
        output: raw,
      });
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postInstallMissing(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    return runExclusive('install-missing', res, async () => {
      const needMcp = !resolveToolExecutable('onec-bsl-mcp').found || !resolveToolExecutable('onec-lite').found;
      const { ui: uiState, installBaseDir, effRgDir } = await resolveInstallPaths();
      const bslInfo = await inspectBslServer(uiState.bslExe || '', installBaseDir);
      const needBsl = !bslInfo.installed;
      const needRg = !resolveToolExecutable('rg').found;
      const logs = [];

      if (needMcp) {
        handleOpLine('::STEP::mcp::Установка Python MCP-серверов (uv)...');
        const r = await runPs(['-Command', 'mcp-setup'], 300000, { stream: false });
        if (r?.stdout) logs.push(r.stdout.trim());
      } else {
        handleOpLine('::STEP::mcp::Python MCP-серверы уже установлены');
      }

      if (needBsl) {
        handleOpLine('::STEP::bsl::Загрузка BSL Language Server...');
        const exe = resolveCliOrThrow('onec-bsl-mcp', 'onec-bsl-mcp не найден после mcp-setup.');
        const r = customRunner
          ? await runner(exe, ['setup'], { timeoutMs: 300000 })
          : await spawnStreaming(exe, ['setup'], { timeoutMs: 300000 }, handleOpLine);
        if (r?.stdout) logs.push(r.stdout.trim());
      } else {
        handleOpLine('::STEP::bsl::BSL Language Server уже загружен');
      }

      if (needRg) {
        handleOpLine('::STEP::rg::Скачивание ripgrep (rg.exe) с GitHub...');
        const resDl = await downloadRipgrepFromGitHub(effRgDir, { fetchFn, execRunner: runner });
        await setGlobalOnecLiteSettings(onecLiteStatePath, { rg_path: resDl.rgPath });
        logs.push(`rg.exe: ${resDl.rgPath}`);
      } else {
        handleOpLine('::STEP::rg::ripgrep (rg.exe) уже установлен');
      }

      handleOpLine('::STEP::done::Все недостающие компоненты готовы.');
      doctorCache = { data: null, fetchedAt: 0 };
      notifyStateMutated();
      return { stdout: logs.join('\n') || 'Все компоненты уже установлены.', stderr: '' };
    }, {
      title: 'Установка недостающих компонентов',
      steps: [
        { id: 'mcp', label: 'Python MCP-серверы (onec_lite, onec_bsl, onec_stand)' },
        { id: 'bsl', label: 'BSL Language Server' },
        { id: 'rg', label: 'ripgrep (rg.exe)' },
        { id: 'done', label: 'Завершение' },
      ],
    });
  }

  async function probeStandTarget(body = {}) {
    const rawKind = String(body.kind || '').trim().toLowerCase();
    const filePath = String(body.file_path || body.filePath || '').trim();
    const server = String(body.server || '').trim();
    const ref = String(body.ref || '').trim();
    const rawUrl = normalizeBaseStandUrl(body.url || '');
    const user = String(body.user || '').trim();
    const passwordEnv = String(body.password_env || body.passwordEnv || '').trim();
    const pwd = passwordEnv ? (process.env[passwordEnv] || '') : '';
    const pingHeaders = {};
    if (user || pwd) {
      pingHeaders.Authorization = `Basic ${Buffer.from(`${user}:${pwd}`, 'utf8').toString('base64')}`;
    }
    const probeStandHttp = async (baseUrl) => {
      if (!baseUrl || !/^https?:\/\//i.test(baseUrl)) return { httpOk: null, httpStatus: 0, armed: null };
      for (const suffix of ['/hs/stand-exec/ping', '/ping']) {
        try {
          const resp = await fetchFn(`${baseUrl}${suffix}`, { headers: pingHeaders, signal: AbortSignal.timeout(5000) });
          if (resp.status === 404 && suffix === '/hs/stand-exec/ping') continue;
          let armed = null;
          try {
            const j = await resp.json();
            if (j && typeof j.armed === 'boolean') armed = j.armed;
          } catch {
            // non-json
          }
          return { httpOk: resp.ok, httpStatus: resp.status, armed };
        } catch {
          return { httpOk: false, httpStatus: 0, armed: null };
        }
      }
      return { httpOk: false, httpStatus: 0, armed: null };
    };
    const url = rawUrl;
    const kind = rawKind || (filePath ? 'file' : server ? 'server' : 'http');

    if (kind === 'file') {
      if (!filePath) return { status: 400, payload: { ok: false, error: 'Укажите каталог файловой базы 1С' } };
      const exists = existsSync(filePath);
      const has1cd = exists && existsSync(join(filePath, '1Cv8.1CD'));
      const httpProbe = await probeStandHttp(url);
      return {
        status: 200,
        payload: {
          ok: exists && has1cd,
          kind: 'file',
          filePath,
          exists,
          has1cd,
          httpOk: httpProbe.httpOk,
          httpStatus: httpProbe.httpStatus,
          armed: httpProbe.armed,
          error: !exists
            ? `Каталог не найден: ${filePath}`
            : (!has1cd ? `Каталог найден, но файл 1Cv8.1CD отсутствует: ${filePath}` : ''),
        },
      };
    }

    if (kind === 'server') {
      if (!server || !ref) return { status: 400, payload: { ok: false, error: 'Укажите сервер (Srvr) и имя базы (Ref)' } };
      const httpProbe = await probeStandHttp(url);
      return {
        status: 200,
        payload: {
          ok: httpProbe.httpOk === false ? false : true,
          kind: 'server',
          connectionString: `Srvr="${server}";Ref="${ref}";`,
          httpOk: httpProbe.httpOk,
          httpStatus: httpProbe.httpStatus,
          armed: httpProbe.armed,
          message: url ? '' : 'Параметры серверной базы сохранены (HTTP-проверка не выполнялась — URL не указан)',
        },
      };
    }

    if (!/^https?:\/\//i.test(url)) {
      return { status: 400, payload: { ok: false, error: 'Stand URL must start with http:// or https://' } };
    }
    const httpProbe = await probeStandHttp(url);
    return {
      status: httpProbe.httpOk ? 200 : 502,
      payload: {
        ok: Boolean(httpProbe.httpOk),
        kind: 'http',
        status: httpProbe.httpStatus,
        armed: httpProbe.armed,
        url: `${url}/hs/stand-exec/ping`,
        error: httpProbe.httpOk ? '' : (httpProbe.httpStatus ? `HTTP ${httpProbe.httpStatus}` : 'Connection failed'),
      },
    };
  }

  async function postStandPing(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    const resProbe = await probeStandTarget(body);
    sendJson(res, resProbe.status, resProbe.payload);
  }

  async function postPickPath(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const picked = await pickerFn(body.title || 'Выберите папку', body.initialPath || '');
      sendJson(res, 200, picked);
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postSchedule(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    if (body.runNow) {
      const runResult = await scheduler.runNow();
      return sendJson(res, 200, { ok: true, runResult, schedule: scheduler.status() });
    }
    const st = scheduler.configure(body);
    await updateUiState(kitUiStatePath, { schedule: scheduler.config });
    notifyStateMutated();
    sendJson(res, 200, { ok: true, schedule: st });
  }

  async function getPresetExport(req, res) {
    if (req.method !== 'GET') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    try {
      const { effStandsPath } = await resolveInstallPaths();
      const liteState = await readOnecLiteState(onecLiteStatePath);
      const uiState = await readUiState(kitUiStatePath);
      const standsRegistry = await readStandsRegistry(effStandsPath);
      const preset = exportTeamPreset(liteState, uiState, standsRegistry);
      sendJson(res, 200, { ok: true, preset });
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postPresetImport(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const { effStandsPath } = await resolveInstallPaths();
      const result = await importTeamPreset(body.preset || body, onecLiteStatePath, kitUiStatePath, effStandsPath);
      notifyStateMutated();
      sendJson(res, 200, result);
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  const ledger = new EvidenceLedger();

  async function postGuardsSave(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const updated = await updateUiState(kitUiStatePath, { guards: body.guards || body });
      notifyStateMutated();
      sendJson(res, 200, { ok: true, guards: updated.guards });
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postXmlCheck(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      body = {};
    }
    try {
      const liteState = await readOnecLiteState(onecLiteStatePath);
      const wsRoot = String(body.sourceDir || liteState.workspaces?.[liteState.active]?.root || '').trim();
      if (!wsRoot) return sendJson(res, 400, { ok: false, error: 'Не задан каталог исходников 1С' });
      const result = existsSync(join(resolve(wsRoot), 'Configuration.xml'))
        ? check1cXmlSourceIntegrity(wsRoot)
        : checkXmlUuidsFallback(wsRoot);
      sendJson(res, 200, result);
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postReceiptGenerate(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      body = {};
    }
    try {
      const sid = String(body.sessionId || 'default').trim() || 'default';
      if (typeof body.junitXml === 'string' && body.junitXml.trim()) {
        ledger.recordJunitXml(sid, body.junitXml, { label: String(body.label || 'JUnit') });
      }
      const { installBaseDir } = await resolveInstallPaths();
      const outDir = String(body.outputDir || join(installBaseDir || dirname(kitUiStatePath), 'receipts'));
      const snap = ledger.buildSnapshot(sid, {
        junitPaths: Array.isArray(body.junitPaths) ? body.junitPaths : [],
        taskKey: String(body.taskKey || ''),
      });
      const written = writeEvidenceReceiptHtml(snap, outDir);
      sendJson(res, 200, { ...written, snapshot: snap });
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  // --- NEW v0.5.0 ROUTES ---

  async function postSessionToggles(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    const next = setSessionToggles(body);
    sendJson(res, 200, { ok: true, sessionToggles: next });
  }

  async function postScope(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const scopePatch = {};
      if (body.onecContextMode !== undefined) {
        const m = String(body.onecContextMode || '').trim().toLowerCase();
        if (!['always', 'auto', 'preset_only', 'off'].includes(m)) {
          return sendJson(res, 400, { ok: false, error: `Недопустимый onecContextMode: "${m}" (always|auto|preset_only|off)` });
        }
        scopePatch.onecContextMode = m;
      }
      if (body.onecToolsEnabled !== undefined) scopePatch.onecToolsEnabled = Boolean(body.onecToolsEnabled);
      if (body.cc1cSkillsEnabled !== undefined) scopePatch.cc1cSkillsEnabled = Boolean(body.cc1cSkillsEnabled);

      let scope;
      if (Object.keys(scopePatch).length > 0) {
        const updated = await updateUiState(kitUiStatePath, { scope: scopePatch });
        scope = updated.scope;
        notifyStateMutated();
        notifyScopeChanged(scope);
      } else {
        const cur = await readUiState(kitUiStatePath);
        scope = normalizeScopeConfig(cur.scope || {});
      }

      let sessionOverrideOut;
      if (body.sessionId !== undefined && body.sessionOverride !== undefined) {
        sessionOverrideOut = setSessionScopeOverride(body.sessionId, body.sessionOverride);
      }

      sendJson(res, 200, {
        ok: true,
        scope,
        ...(body.sessionId !== undefined ? { sessionId: String(body.sessionId), sessionOverride: sessionOverrideOut ?? null } : {}),
      });
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postCrProfile(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    const action = String(body.action || 'upsert').trim().toLowerCase();
    try {
      if (action === 'upsert') {
        const profInput = body.profile && typeof body.profile === 'object' ? body.profile : body;
        const secretHit = findForbiddenSecretKey(profInput);
        if (secretHit) {
          return sendJson(res, 400, { ok: false, error: `Секрет "${secretHit}" запрещён в профиле CR. Используйте *_PasswordEnv.` });
        }
        const saved = await upsertCrProfile(kitUiStatePath, profInput, { setActive: body.setActive !== false });
        notifyStateMutated();
        return sendJson(res, 200, { ok: true, profile: saved.profile, cr: { ...saved.cr, activeJobs: listCrBgJobs().filter((j) => j.inProgress) } });
      }
      if (action === 'switch') {
        const switched = await switchCrProfile(kitUiStatePath, body.profileId || body.id || '');
        notifyStateMutated();
        return sendJson(res, 200, { ok: true, profile: switched.profile, cr: { ...switched.cr, activeJobs: listCrBgJobs().filter((j) => j.inProgress) } });
      }
      if (action === 'remove') {
        const rem = await removeCrProfile(kitUiStatePath, body.profileId || body.id || '');
        notifyStateMutated();
        return sendJson(res, 200, { ok: true, removed: rem.removed, cr: { ...rem.cr, activeJobs: listCrBgJobs().filter((j) => j.inProgress) } });
      }
      if (action === 'release_base_a') {
        const rel = await startOrRunCrOperation({
          args: { operation: 'release_base_a', profileId: body.profileId || '', slotId: body.slotId || '' },
        });
        const latestUi = await readUiState(kitUiStatePath);
        return sendJson(res, rel.ok ? 200 : 400, {
          ok: Boolean(rel.ok),
          result: rel,
          cr: { ...normalizeCrState(latestUi.cr || {}), activeJobs: listCrBgJobs().filter((j) => j.inProgress) },
          ...(rel.ok ? {} : { error: rel.error }),
        });
      }
      return sendJson(res, 400, { ok: false, error: `Неизвестное действие CR profile: "${action}"` });
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function postCrOp(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const result = await startOrRunCrOperation({
        args: body,
        sessionId: String(body.sessionId || ''),
        sessionCwd: String(body.sessionCwd || ''),
        isRepoOp: Boolean(body.isRepoOp),
      });
      sendJson(res, result?.ok === false ? 400 : 200, {
        ...result,
        result: result?.result !== undefined ? result.result : result,
      });
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  async function getCrJobs(req, res) {
    if (req.method !== 'GET') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    sendJson(res, 200, { ok: true, jobs: listCrBgJobs() });
  }

  async function postConfCfg(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
    }
    try {
      const { ui, effStandsPath } = await resolveInstallPaths();
      const standsReg = await readStandsRegistry(effStandsPath);
      const platforms = await detectInstalledPlatforms(programRoots);
      const enabled = body.enabled !== undefined ? Boolean(body.enabled) : Boolean(ui.unsafeActionProtection?.enabled);
      const regexRaw = body.regex !== undefined
        ? String(body.regex || '').trim()
        : String(ui.unsafeActionProtection?.regex || DEFAULT_UNSAFE_ACTION_PROTECTION_REGEX).trim();

      if (enabled) {
        const val = validateUnsafeActionRegex(regexRaw || DEFAULT_UNSAFE_ACTION_PROTECTION_REGEX);
        if (!val.ok) {
          return sendJson(res, 400, {
            ok: false,
            error: val.error,
            matchedProdSamples: val.matchedProdSamples,
            unsafeActionProtection: ui.unsafeActionProtection || { enabled: false, regex: '' },
          });
        }
      }

      const nextCfg = { enabled, regex: enabled ? (regexRaw || DEFAULT_UNSAFE_ACTION_PROTECTION_REGEX) : regexRaw };
      const runtimeState = buildCrRuntimeState({ ...ui, unsafeActionProtection: nextCfg }, standsReg);
      const confPath = body.confPath ? resolve(String(body.confPath)) : resolveDefault1cClientConfPath(platforms[0]?.path || '');
      const confResult = syncUnsafeActionProtectionConfCfg({
        devKit: runtimeState.devKit,
        confPath,
        dryRun: Boolean(body.dryRun),
      });
      if (!confResult.ok) {
        return sendJson(res, 400, {
          ok: false,
          error: confResult.error,
          matchedProdSamples: confResult.matchedProdSamples,
          unsafeActionProtection: nextCfg,
          confResult,
        });
      }
      if (!body.dryRun) {
        await updateUiState(kitUiStatePath, { unsafeActionProtection: nextCfg });
        notifyStateMutated();
      }
      sendJson(res, 200, {
        ok: true,
        unsafeActionProtection: {
          ...nextCfg,
          confPath: confResult.confPath,
          hasDirective: Boolean(confResult.active),
        },
        confResult,
      });
    } catch (err) {
      sendJson(res, 400, { ok: false, error: String(err?.message ?? err) });
    }
  }

  return {
    '/open-1c-kit/status': getStatus,
    '/open-1c-kit/op-status': getOpStatus,
    '/open-1c-kit/mcp-setup': postMcpSetup,
    '/open-1c-kit/install-missing': postInstallMissing,
    '/open-1c-kit/bsl-setup': postBslSetup,
    '/open-1c-kit/rg-setup': postRgSetup,
    '/open-1c-kit/apply': postApply,
    '/open-1c-kit/update': postUpdate,
    '/open-1c-kit/workspace/save': postWorkspaceSave,
    '/open-1c-kit/workspace/delete': postWorkspaceDelete,
    '/open-1c-kit/workspace/active': postWorkspaceActive,
    '/open-1c-kit/workspace/discover-ext': postDiscoverExt,
    '/open-1c-kit/onec-lite/reindex': postOnecLiteReindex,
    '/open-1c-kit/onec-lite/detect': postOnecLiteDetect,
    '/open-1c-kit/onec-lite/test-remote': postTestRemoteOnecLite,
    '/open-1c-kit/onec-lite/platform-help': postPlatformHelp,
    '/open-1c-kit/bsl/check': postBslCheck,
    '/open-1c-kit/stand/ping': postStandPing,
    '/open-1c-kit/stand/save': postStandSave,
    '/open-1c-kit/stand/delete': postStandDelete,
    '/open-1c-kit/stand/default': postStandDefault,
    '/open-1c-kit/global-rules/save': postGlobalRulesSave,
    '/open-1c-kit/project-rules/save': postProjectRulesSave,
    '/open-1c-kit/agent-preview': getAgentPreview,
    '/open-1c-kit/ibases/scan': postIbasesScan,
    '/open-1c-kit/fts/prune': postFtsPrune,
    '/open-1c-kit/pick-path': postPickPath,
    '/open-1c-kit/schedule': postSchedule,
    '/open-1c-kit/preset/export': getPresetExport,
    '/open-1c-kit/preset/import': postPresetImport,
    '/open-1c-kit/guards/save': postGuardsSave,
    '/open-1c-kit/xml/check': postXmlCheck,
    '/open-1c-kit/receipt/generate': postReceiptGenerate,
    '/open-1c-kit/session-toggles': postSessionToggles,
    '/open-1c-kit/scope': postScope,
    '/open-1c-kit/cr/profile': postCrProfile,
    '/open-1c-kit/cr/op': postCrOp,
    '/open-1c-kit/cr/jobs': getCrJobs,
    '/open-1c-kit/conf-cfg': postConfCfg,
    _ledger: ledger,
    _kitUiStatePath: kitUiStatePath,
    _onecLiteStatePath: onecLiteStatePath,
    _standsPathOpt: standsPathOpt,
    _defaultInstallBase: defaultInstallBase,
    _kitRoot: kitRoot,
    _programRoots: programRoots,
    _rolesJsonPath: rolesJsonPath,
    _dshProfileDir: dshProfileDir,
    _globalSkillsDir: globalSkillsDir,
    _resolveInstallPaths: resolveInstallPaths,
    _syncV8FromCurrentState: syncV8FromCurrentState,
    _probeStandTarget: probeStandTarget,
    _getSessionToggles: getSessionToggles,
    _getPublicSessionToggles: getPublicSessionToggles,
    _setSessionToggles: setSessionToggles,
    _setSessionScopeOverride: setSessionScopeOverride,
    _resolveOnecSessionContext: resolveOnecSessionContext,
    _startOrRunCrOperation: startOrRunCrOperation,
    _listCrBgJobs: listCrBgJobs,
    _cancelCrBgJob: cancelCrBgJob,
    _onStateMutated: (fn) => { stateListeners.add(fn); return () => stateListeners.delete(fn); },
    _onScopeChanged: (fn) => { scopeListeners.add(fn); return () => scopeListeners.delete(fn); },
    _notifyStateMutated: notifyStateMutated,
    _notifyScopeChanged: notifyScopeChanged,
    _setDynamicRulesCatalogProvider: (fn) => { if (typeof fn === 'function') dynamicRulesCatalogProvider = fn; },
    _stopScheduler: () => scheduler.stop(),
  };
}

function extractCommandArgString(c, cmdName = '') {
  if (typeof c === 'string') return c.trim();
  if (!c || typeof c !== 'object') return '';
  if (typeof c.args === 'string') return c.args.trim();
  if (Array.isArray(c.args)) return c.args.map(String).join(' ').trim();
  if (typeof c.input === 'string') return c.input.trim();
  if (typeof c.rawArgs === 'string') return c.rawArgs.trim();
  if (typeof c.text === 'string') {
    const t = c.text.trim();
    if (cmdName) {
      const rx = new RegExp(`^/?${cmdName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b\\s*`, 'i');
      return t.replace(rx, '').trim();
    }
    return t;
  }
  return '';
}

function getCommandSessionId(c) {
  return String(c?.agent?.session?.id || c?.session?.id || c?.sessionId || 'default').trim() || 'default';
}

export function apply(ctx, config = {}) {
  const routes = createKitManagerHandlers({ ...config, ctx });
  ctx.effect(() => () => routes._stopScheduler());
  for (const [path, handler] of Object.entries(routes)) {
    if (path.startsWith('_')) continue;
    ctx.effect(() =>
      ctx.webServer.register({
        kind: 'exact',
        path,
        auth: 'required',
        handler: async (req, res, peer) => {
          if (!(await admitHttpRequest(ctx, req, res, peer))) return;
          return handler(req, res, peer);
        },
      }),
    );
  }

  // Periodic cleanup of stale 1C temp directories (onec-ibcmd-*, onec-cr-*, etc.)
  try { cleanupStaleWorkbenchTempEntries(); } catch { /* ignore */ }
  const tempCleanTimer = setInterval(() => {
    try { cleanupStaleWorkbenchTempEntries(); } catch { /* ignore */ }
  }, 60 * 60 * 1000);
  if (tempCleanTimer.unref) tempCleanTimer.unref();
  ctx.effect(() => () => clearInterval(tempCleanTimer));

  let cachedUi = {
    guards: { ...DEFAULT_GUARDS_CONFIG },
    scope: normalizeScopeConfig({}),
    cr: normalizeCrState({}),
  };
  let cachedLiteState = { version: 2, workspaces: {}, active: '', platform_help: [] };
  let cachedStands = { default: '', stands: {} };
  let cachedWsRoot = '';
  let cachedBslPath = '';

  const refreshCached = async () => {
    try {
      cachedUi = await readUiState(routes._kitUiStatePath);
    } catch {
      cachedUi = { guards: { ...DEFAULT_GUARDS_CONFIG }, scope: normalizeScopeConfig({}), cr: normalizeCrState({}) };
    }
    try {
      cachedLiteState = await readOnecLiteState(routes._onecLiteStatePath);
      cachedWsRoot = cachedLiteState.workspaces?.[cachedLiteState.active]?.root || '';
    } catch {
      cachedLiteState = { version: 2, workspaces: {}, active: '', platform_help: [] };
      cachedWsRoot = '';
    }
    try {
      const { installBaseDir, effStandsPath } = await routes._resolveInstallPaths();
      cachedStands = await readStandsRegistry(effStandsPath);
      const bsl = await inspectBslServer(cachedUi.bslExe || '', installBaseDir, cachedUi.bslEngine || 'auto');
      cachedBslPath = bsl.engine === 'bsl-analyzer' && bsl.installed ? bsl.path : '';
    } catch {
      cachedBslPath = '';
    }
  };

  const unsubState = routes._onStateMutated(() => { void refreshCached(); });
  ctx.effect(() => unsubState);
  void refreshCached();
  // P1.3: Event-driven invalidation + rare fallback >= 30s (45s) instead of 5s polling
  const refreshTimer = setInterval(() => { void refreshCached(); }, 45000);
  if (refreshTimer.unref) refreshTimer.unref();
  ctx.effect(() => () => clearInterval(refreshTimer));

  const isOnecActiveFor = (info = {}) => routes._resolveOnecSessionContext({
    sessionId: info?.sessionId || info?.agent?.session?.id || 'default',
    cwd: info?.workspaceRoot || info?.cwd || info?.agent?.cwd || '',
    agent: info?.agent || null,
    uiState: cachedUi,
    liteState: cachedLiteState,
  }).active;

  const resolveSessionRoleDecision = (info = {}) => {
    const active = isOnecActiveFor(info);
    if (!active) {
      return { isOnecActive: false, role: null, sessionPresetId: '' };
    }
    const catalog = loadRolesCatalog(routes._rolesJsonPath);
    const selectedKeys = Array.isArray(cachedUi.roles) && cachedUi.roles.length > 0
      ? cachedUi.roles.map((r) => String(r || '').trim()).filter(Boolean)
      : ['developer'];
    const primaryKey = selectedKeys[0] || 'developer';
    const role = catalog.find((r) => r.key === primaryKey || r.presetId === primaryKey) || catalog[0] || null;
    const sessionPresetId = String(info?.agent?.presetId || info?.presetId || '').trim();
    return { isOnecActive: true, role, sessionPresetId };
  };

  const guardsHandle = installOnecGuards(ctx, {
    getGuardsConfig: () => normalizeGuardsConfig(cachedUi.guards || {}),
    getWorkspaceRoot: () => cachedWsRoot,
    getProjectRoot: () => String(cachedUi.projectRoot || cachedWsRoot || ''),
    getKitRulesDir: () => join(routes._kitRoot, 'kit', 'rules'),
    getTeamRulesDir: () => join(cachedUi.installBaseDir || routes._defaultInstallBase || join(homedir(), '.onec-ai'), 'team-rules'),
    getLocalRulesDir: () => String(cachedUi.globalRules?.localDir || ''),
    getBslAnalyzerPath: () => cachedBslPath,
    getSessionToggles: () => routes._getSessionToggles(),
    hasActiveBackgroundJobs: () => routes._listCrBgJobs().some((j) => j.inProgress),
    isOnecContextActive: (info) => isOnecActiveFor(info),
    resolveSessionContext: (info) => resolveSessionRoleDecision(info),
    onFileModified: (sid, filePath) => routes._ledger.recordModifiedFile(sid, filePath),
  });
  routes._setDynamicRulesCatalogProvider(() => guardsHandle.inspectCatalog());

  const networkAclGuard = installNetworkWorkspaceAclGuard(ctx, {
    resolveWorkspaceRoot: () => cachedWsRoot || String(cachedUi.projectRoot || ''),
  });
  if (typeof ctx?.effect === 'function' && typeof networkAclGuard?.dispose === 'function') {
    ctx.effect(() => () => networkAclGuard.dispose());
  }

  const mcpSecretRedactor = installMcpSecretRedactor(ctx, {
    log: (message) => ctx?.logger?.warn?.(message),
  });
  if (typeof ctx?.effect === 'function' && typeof mcpSecretRedactor?.dispose === 'function') {
    ctx.effect(() => () => mcpSecretRedactor.dispose());
  }

  const piiHandle = installPiiGuardMiddleware(ctx, {
    isEnabled: () => Boolean(normalizeGuardsConfig(cachedUi.guards || {}).piiFilterEnabled),
  });

  const buildActiveEnvironmentLines = () => {
    const lines = [];
    const activeWsName = cachedLiteState.active || '';
    const activeWs = activeWsName ? cachedLiteState.workspaces?.[activeWsName] : null;
    if (activeWsName || cachedWsRoot) {
      const fmt = detectWorkspaceFormat(activeWs?.root || cachedWsRoot);
      const hbkVers = (activeWs?.platform_help || cachedLiteState.platform_help || [])
        .map((h) => h?.version).filter(Boolean).join(', ');
      lines.push(`- **Активный workspace 1С:** \`${activeWsName || 'default'}\` (${fmt}${activeWs?.root ? `, root: ${activeWs.root}` : ''}${hbkVers ? `, .hbk: ${hbkVers}` : ''}).`);
    }
    const defStandId = cachedStands.default || '';
    const defStand = defStandId ? cachedStands.stands?.[defStandId] : null;
    if (defStand) {
      const target = defStand.kind === 'file' ? defStand.file_path : (defStand.kind === 'server' ? `${defStand.server}/${defStand.ref}` : defStand.url);
      lines.push(`- **Стенд по умолчанию:** \`${defStandId}\` (${defStand.kind}, роль: ${defStand.role || 'dev'}, ${target}${defStand.platform ? `, платформа ${defStand.platform}` : ''}).`);
    }
    const cr = normalizeCrState(cachedUi.cr || {});
    const activeCr = cr.profiles.find((p) => p.id === cr.activeProfileId) || null;
    if (activeCr) {
      const addr = activeCr.repoHost && activeCr.repoName ? `tcp://${activeCr.repoHost}:${activeCr.repoPort}/${activeCr.repoName}` : activeCr.repoName;
      lines.push(`- **Активный CR-профиль:** \`${activeCr.id}\` (${activeCr.name}${addr ? `, ${addr}` : ''}, политика захвата: ${activeCr.lockPolicy}).`);
    }
    return lines;
  };

  // System prompt context injection when 1C context is active
  let systemPromptRegistered = false;
  const registerSystemPrompt = (spSvc, ownerCtx = ctx) => {
    if (systemPromptRegistered) return;
    if (typeof spSvc?.section === 'function') {
      try {
        const disposeSection = spSvc.section({
          name: CODE_LINKS_SECTION_NAME,
          order: CODE_LINKS_SECTION_ORDER,
          interpolate: false,
          text: CODE_LINKS_PROMPT,
        });
        if (typeof disposeSection === 'function' && typeof ownerCtx?.effect === 'function') {
          ownerCtx.effect(() => disposeSection);
        }
      } catch {
        // non-fatal if host does not accept static section
      }
    }
    if (typeof spSvc?.context !== 'function') return;
    systemPromptRegistered = true;
    const dispose = spSvc.context((spInfo) => {
      const sid = String(spInfo?.sessionId || spInfo?.agent?.session?.id || 'default');
      const cwd = String(spInfo?.cwd || spInfo?.agent?.cwd || '');
      if (!isOnecActiveFor({ sessionId: sid, cwd, agent: spInfo?.agent || null })) {
        return '';
      }
      const envLines = buildActiveEnvironmentLines();
      const guardsNow = normalizeGuardsConfig(cachedUi.guards || {});
      const deliveryLines = describeDeliveryModeForPrompt(
        resolveDeliveryContext(buildCrRuntimeState(cachedUi, cachedStands).devKit),
      );
      const blocks = [
        UNIVERSAL_1C_SYNTAX_POLICY,
        STAND_DATA_ACCESS_POLICY,
        ...(guardsNow.engineeringCycleEnabled ? [ENGINEERING_CYCLE_POLICY] : []),
        ...([...envLines, ...deliveryLines].length > 0 ? [[...envLines, ...deliveryLines].join('\n')] : []),
        ONEC_TOOLS_MAP_BLOCK,
      ];

      // Add concise prompt for active selected roles (`ui.roles`)
      const catalog = loadRolesCatalog(routes._rolesJsonPath);
      const selectedRoleKeys = Array.isArray(cachedUi.roles) && cachedUi.roles.length > 0
        ? cachedUi.roles.map((r) => String(r || '').trim()).filter(Boolean)
        : ['developer'];
      const matchedRoles = selectedRoleKeys
        .map((k) => catalog.find((r) => r.key === k || r.presetId === k))
        .filter(Boolean);
      if (matchedRoles.length > 0) {
        const roleLines = ['## Активные роли 1С'];
        for (const role of matchedRoles.slice(0, 4)) {
          const shortPrompt = role.systemPrompt.length > 420
            ? `${role.systemPrompt.slice(0, 417).trimEnd()}...`
            : role.systemPrompt;
          roleLines.push(`- **${role.title}** (\`${role.key}\`, инструменты: ${role.tools.join(', ')}): ${shortPrompt}`);
        }
        blocks.push(roleLines.join('\n'));
      }

      return blocks.join('\n\n');
    });
    if (typeof dispose === 'function' && typeof ownerCtx?.effect === 'function') {
      ownerCtx.effect(() => dispose);
    }
  };

  if (typeof ctx?.inject !== 'function') {
    const directSystemPrompt = typeof ctx?.get === 'function' ? ctx.get('systemPrompt') : ctx?.systemPrompt;
    if (directSystemPrompt?.context) {
      registerSystemPrompt(directSystemPrompt, ctx);
    }
  }

  // Helper to build compact / full kit help payload (section="summary" <= 4 KB)
  async function buildKitHelpPayload(section = 'summary') {
    const sec = String(section || 'summary').trim().toLowerCase() || 'summary';
    const [ui, lite, platforms] = await Promise.all([
      readUiState(routes._kitUiStatePath),
      readOnecLiteState(routes._onecLiteStatePath),
      detectInstalledPlatforms(routes._programRoots),
    ]);
    const { installBaseDir, effStandsPath } = await routes._resolveInstallPaths();
    const stands = await readStandsRegistry(effStandsPath);
    const guards = normalizeGuardsConfig(ui.guards || {});
    const scope = normalizeScopeConfig(ui.scope || {});
    const cr = normalizeCrState(ui.cr || {});
    const catalog = guardsHandle.inspectCatalog();
    const bsl = await inspectBslServer(ui.bslExe || '', installBaseDir, ui.bslEngine || 'auto');

    if (sec === 'stands') {
      return {
        ok: true,
        section: 'stands',
        defaultStand: stands.default || '',
        stands: Object.entries(stands.stands || {}).map(([id, s]) => ({
          id,
          kind: s.kind,
          role: s.role,
          platform: s.platform || '',
          workspace: s.workspace || '',
          target: s.kind === 'file' ? s.file_path : (s.kind === 'server' ? `${s.server}/${s.ref}` : s.url),
          allowWrite: Boolean(s.allow_write),
        })),
      };
    }

    if (sec === 'cr') {
      return {
        ok: true,
        section: 'cr',
        crRepoEnabled: Boolean(guards.crRepoEnabled),
        activeProfileId: cr.activeProfileId,
        profiles: cr.profiles.map((p) => ({
          id: p.id,
          name: p.name,
          repoAddress: p.repoHost && p.repoName ? `tcp://${p.repoHost}:${p.repoPort}/${p.repoName}` : p.repoName,
          workspaceDir: p.workspaceDir,
          lockPolicy: p.lockPolicy,
          bindingsCount: p.bindings.length,
          slotsCount: p.slots.length,
        })),
        activeJobs: routes._listCrBgJobs().filter((j) => j.inProgress),
        lastRuns: cr.lastRuns,
      };
    }

    if (sec === 'mcp') {
      const connected = await inspectConnectedState({
        dshProfileDir: routes._dshProfileDir,
        globalSkillsDir: routes._globalSkillsDir,
        bslExe: ui.bslExe || '',
        installBaseDir,
      });
      return {
        ok: true,
        section: 'mcp',
        cordisPatchExists: connected.cordisPatchExists,
        mcpServers: connected.mcpServers,
        bslServer: bsl,
      };
    }

    if (sec === 'skills') {
      const connected = await inspectConnectedState({
        dshProfileDir: routes._dshProfileDir,
        globalSkillsDir: routes._globalSkillsDir,
        bslExe: ui.bslExe || '',
        installBaseDir,
      });
      return {
        ok: true,
        section: 'skills',
        roles: ui.roles || ['developer'],
        installedSkillsCount: connected.installedSkillsCount,
        globalSkillsDir: connected.globalSkillsDir,
        cc1cSkillsEnabled: scope.cc1cSkillsEnabled,
        dynamicRulesCatalog: catalog,
      };
    }

    if (sec === 'git_build') {
      const gb = normalizeGitBuildConfig(ui.gitBuild || {});
      const delivery = resolveDeliveryContext(buildCrRuntimeState(ui, stands).devKit);
      return {
        ok: true,
        section: 'git_build',
        deliveryMode: delivery.mode,
        strictGitBuild: delivery.strictGitBuild,
        activeRepoId: gb.activeRepoId,
        buildRoot: gb.buildRoot,
        buildStubCf: gb.buildStubCf,
        repos: gb.repos,
        recentBuilds: listGitBuilds({ buildRoot: gb.buildRoot, limit: 10 }),
      };
    }

    const summary = {
      ok: true,
      section: sec,
      pluginVersion: PLUGIN_VERSION,
      workspaceRoot: lite.workspaces?.[lite.active]?.root || cachedWsRoot || '(not set)',
      activeWorkspace: lite.active || '',
      workspacesCount: Object.keys(lite.workspaces || {}).length,
      preferredPlatform: selectPreferredPlatformEntry(platforms)?.version || '(not found)',
      platformsCount: platforms.length,
      hbkCount: (lite.platform_help || []).length,
      bslServer: { installed: bsl.installed, engine: bsl.engine, version: bsl.version || '' },
      standsCount: Object.keys(stands.stands || {}).length,
      defaultStand: stands.default || '',
      deliveryMode: ui.deliveryMode || 'git_build',
      gitBuildReposCount: normalizeGitBuildConfig(ui.gitBuild || {}).repos.length,
      crActiveProfile: cr.activeProfileId || '',
      crProfilesCount: cr.profiles.length,
      dynamicRulesCount: catalog.builtinCount + catalog.customCount,
      dynamicRulesCatalog: { builtinCount: catalog.builtinCount, customCount: catalog.customCount },
      sessionToggles: routes._getPublicSessionToggles(),
      scope,
      guards,
    };

    if (sec === 'full') {
      const connected = await inspectConnectedState({
        dshProfileDir: routes._dshProfileDir,
        globalSkillsDir: routes._globalSkillsDir,
        bslExe: ui.bslExe || '',
        installBaseDir,
      });
      return {
        ...summary,
        platforms: platforms.map((p) => ({ version: p.version, hbkCount: p.hbkCount, hasIbcmd: p.hasIbcmd })),
        mcpServers: connected.mcpServers.map((s) => ({ name: s.name, status: s.status, transport: s.transport })),
        dynamicRulesCatalog: catalog,
        crProfiles: cr.profiles.map((p) => ({ id: p.id, name: p.name, repoName: p.repoName })),
      };
    }

    return summary;
  }

  // Interactive zero-secret configuration wizard (`onec_kit_configure`)
  async function executeKitConfigure(args = {}) {
    const secretKey = findForbiddenSecretKey(args);
    if (secretKey) {
      return {
        ok: false,
        error: `Передача секрета «${secretKey}» запрещена в onec_kit_configure. Указывайте только имена переменных окружения (password_env / token_env / repoPasswordEnv).`,
      };
    }
    const action = String(args.action || '').trim().toLowerCase();
    const dryRun = Boolean(args.dryRun);
    const { ui, effStandsPath } = await routes._resolveInstallPaths();

    if (action === 'set_scope') {
      const patch = {};
      if (args.onecContextMode !== undefined) {
        const m = String(args.onecContextMode).trim().toLowerCase();
        if (!['always', 'auto', 'preset_only', 'off'].includes(m)) {
          return { ok: false, error: `Недопустимый onecContextMode: ${m}` };
        }
        patch.onecContextMode = m;
      }
      if (args.onecToolsEnabled !== undefined) patch.onecToolsEnabled = Boolean(args.onecToolsEnabled);
      if (args.cc1cSkillsEnabled !== undefined) patch.cc1cSkillsEnabled = Boolean(args.cc1cSkillsEnabled);
      const preview = normalizeScopeConfig({ ...(ui.scope || {}), ...patch });
      if (dryRun) return { ok: true, dryRun: true, action, scope: preview };
      const updated = await updateUiState(routes._kitUiStatePath, { scope: patch });
      routes._notifyStateMutated();
      routes._notifyScopeChanged(updated.scope);
      return { ok: true, action, scope: updated.scope };
    }

    if (action === 'set_roles') {
      let validRoles = [];
      try {
        const rolesObj = JSON.parse(await readFile(routes._rolesJsonPath, 'utf8')).roles || {};
        validRoles = Object.keys(rolesObj);
      } catch { validRoles = []; }
      const requested = Array.isArray(args.roles)
        ? args.roles.map((r) => String(r).trim()).filter(Boolean)
        : String(args.roles || '').split(',').map((r) => r.trim()).filter(Boolean);
      if (requested.length === 0) return { ok: false, error: 'Укажите хотя бы одну роль в roles.' };
      if (validRoles.length > 0) {
        const unknown = requested.filter((r) => !validRoles.includes(r));
        if (unknown.length > 0) return { ok: false, error: `Неизвестные роли: ${unknown.join(', ')}. Доступные: ${validRoles.join(', ')}` };
      }
      if (dryRun) return { ok: true, dryRun: true, action, roles: requested };
      await updateUiState(routes._kitUiStatePath, { roles: requested });
      routes._notifyStateMutated();
      return { ok: true, action, roles: requested };
    }

    if (action === 'set_guards') {
      const gPatch = args.guards && typeof args.guards === 'object' ? args.guards : args;
      const allowedKeys = Object.keys(DEFAULT_GUARDS_CONFIG);
      const filtered = {};
      for (const k of allowedKeys) {
        if (gPatch[k] === undefined) continue;
        if (k === 'metadataXmlGuard') {
          if (typeof gPatch[k] === 'string') {
            const cleanMode = gPatch[k].trim().toLowerCase();
            if (!METADATA_XML_GUARD_MODES.has(cleanMode)) {
              return { ok: false, error: `Недопустимый режим metadataXmlGuard: "${gPatch[k]}". Допустимы: off, warn, deny.` };
            }
            filtered[k] = cleanMode;
          } else if (typeof gPatch[k] === 'boolean') {
            filtered[k] = normalizeMetadataXmlGuardMode(gPatch[k]);
          } else {
            return { ok: false, error: 'Недопустимый тип для metadataXmlGuard. Ожидается "off", "warn" или "deny".' };
          }
        } else {
          filtered[k] = Boolean(gPatch[k]);
        }
      }
      const preview = normalizeGuardsConfig({ ...(ui.guards || {}), ...filtered });
      if (dryRun) return { ok: true, dryRun: true, action, guards: preview };
      const updated = await updateUiState(routes._kitUiStatePath, { guards: filtered });
      routes._notifyStateMutated();
      return { ok: true, action, guards: updated.guards };
    }

    if (action === 'set_bsl_engine') {
      const engine = String(args.engine || args.bslEngine || '').trim().toLowerCase();
      if (!['auto', 'bsl-analyzer', 'bsl-ls'].includes(engine)) {
        return { ok: false, error: `Недопустимый bslEngine: "${engine}". Допустимы: auto, bsl-analyzer, bsl-ls.` };
      }
      if (dryRun) return { ok: true, dryRun: true, action, bslEngine: engine };
      await updateUiState(routes._kitUiStatePath, { bslEngine: engine });
      routes._notifyStateMutated();
      return { ok: true, action, bslEngine: engine };
    }

    if (action === 'set_dev_rules') {
      const ws = String(args.workspace || '').trim();
      const patchUi = {};
      if (args.localRulesDir !== undefined) {
        patchUi.globalRules = { localDir: String(args.localRulesDir || '').trim() };
      }
      const prPatch = {};
      if (args.projectRoot !== undefined) prPatch.projectRoot = String(args.projectRoot || '').trim();
      if (args.devPrefix !== undefined) prPatch.devPrefix = String(args.devPrefix || '').trim();
      if (args.cfeOnly !== undefined) prPatch.cfeOnly = Boolean(args.cfeOnly);
      if (args.notes !== undefined) prPatch.notes = String(args.notes || '').trim();
      if (ws && Object.keys(prPatch).length > 0) {
        patchUi.projectRulesByWorkspace = { [ws]: prPatch };
      } else if (Object.keys(prPatch).length > 0) {
        patchUi.projectRules = prPatch;
        if (prPatch.projectRoot) patchUi.projectRoot = prPatch.projectRoot;
      }
      if (dryRun) return { ok: true, dryRun: true, action, patch: patchUi };
      const updated = await updateUiState(routes._kitUiStatePath, patchUi);
      routes._notifyStateMutated();
      return { ok: true, action, projectRules: ws ? updated.projectRulesByWorkspace?.[ws] : updated.projectRules, globalRules: updated.globalRules };
    }

    if (action === 'upsert_workspace') {
      const wsName = String(args.name || args.workspace || '').trim();
      if (!wsName) return { ok: false, error: 'Укажите name для workspace.' };
      if (dryRun) return { ok: true, dryRun: true, action, name: wsName, root: args.root || '', repo: args.repo || '' };
      const saved = await upsertWorkspace(routes._onecLiteStatePath, wsName, args.config || args, {
        setActive: args.setActive !== false,
        previousName: String(args.previousName || ''),
      });
      routes._notifyStateMutated();
      return { ok: true, action, workspace: saved.workspace, active: saved.state.active };
    }

    if (action === 'set_active_workspace') {
      const wsName = String(args.name || args.workspace || '').trim();
      if (dryRun) return { ok: true, dryRun: true, action, active: wsName };
      const st = await setActiveWorkspace(routes._onecLiteStatePath, wsName);
      routes._notifyStateMutated();
      return { ok: true, action, active: st.active };
    }

    if (action === 'remove_workspace') {
      const wsName = String(args.name || args.workspace || '').trim();
      if (dryRun) return { ok: true, dryRun: true, action, remove: wsName };
      const res = await removeWorkspace(routes._onecLiteStatePath, wsName);
      routes._notifyStateMutated();
      return { ok: true, action, removed: res.removed, active: res.state.active };
    }

    if (action === 'add_or_update_stand') {
      const standData = args.stand && typeof args.stand === 'object' ? args.stand : args;
      const sid = String(standData.id || args.standId || '').trim();
      if (dryRun) return { ok: true, dryRun: true, action, standId: sid, kind: standData.kind || '' };
      const saved = await upsertStand(effStandsPath, sid, standData, {
        setDefault: Boolean(args.setDefault),
        previousId: String(args.previousId || ''),
      });
      routes._notifyStateMutated();
      return { ok: true, action, stand: saved.stand, deduplicated: Boolean(saved.deduplicated), default: saved.registry.default };
    }

    if (action === 'check_stand') {
      const reg = await readStandsRegistry(effStandsPath);
      const sid = String(args.standId || args.id || reg.default || '').trim();
      const st = sid ? reg.stands?.[sid] : null;
      if (!st) return { ok: false, error: `Стенд «${sid || '(не задан)'}» не найден.` };
      const probe = await routes._probeStandTarget(st);
      return { ...probe.payload, action, standId: sid };
    }

    if (action === 'remove_stand') {
      const sid = String(args.standId || args.id || '').trim();
      if (dryRun) return { ok: true, dryRun: true, action, standId: sid };
      const res = await removeStand(effStandsPath, sid);
      routes._notifyStateMutated();
      return { ok: true, action, removed: res.removed, default: res.registry.default };
    }

    if (action === 'set_unsafe_action_protection') {
      const enabled = args.enabled !== undefined ? Boolean(args.enabled) : true;
      const regexRaw = String(args.regex || DEFAULT_UNSAFE_ACTION_PROTECTION_REGEX).trim();
      if (enabled) {
        const check = validateUnsafeActionRegex(regexRaw);
        if (!check.ok) return { ok: false, error: check.error, matchedProdSamples: check.matchedProdSamples };
      }
      const nextCfg = { enabled, regex: regexRaw };
      const standsReg = await readStandsRegistry(effStandsPath);
      const platforms = await detectInstalledPlatforms(routes._programRoots);
      const runtimeState = buildCrRuntimeState({ ...ui, unsafeActionProtection: nextCfg }, standsReg);
      const confPath = args.confPath ? resolve(String(args.confPath)) : resolveDefault1cClientConfPath(platforms[0]?.path || '');
      const syncRes = syncUnsafeActionProtectionConfCfg({ devKit: runtimeState.devKit, confPath, dryRun });
      if (!syncRes.ok) return { ok: false, error: syncRes.error, confResult: syncRes };
      if (!dryRun) {
        await updateUiState(routes._kitUiStatePath, { unsafeActionProtection: nextCfg });
        routes._notifyStateMutated();
      }
      return { ok: true, dryRun, action, unsafeActionProtection: nextCfg, confResult: syncRes };
    }

    if (action === 'upsert_cr_profile') {
      const prof = args.profile && typeof args.profile === 'object' ? args.profile : args;
      if (dryRun) return { ok: true, dryRun: true, action, profileId: prof.id || prof.name || '' };
      const saved = await upsertCrProfile(routes._kitUiStatePath, prof, { setActive: args.setActive !== false });
      routes._notifyStateMutated();
      return { ok: true, action, profile: saved.profile, activeProfileId: saved.cr.activeProfileId };
    }

    if (action === 'switch_cr_profile') {
      const pid = String(args.profileId || args.id || '').trim();
      if (dryRun) return { ok: true, dryRun: true, action, profileId: pid };
      const switched = await switchCrProfile(routes._kitUiStatePath, pid);
      routes._notifyStateMutated();
      return { ok: true, action, profile: switched.profile, activeProfileId: switched.cr.activeProfileId };
    }

    if (action === 'remove_cr_profile') {
      const pid = String(args.profileId || args.id || '').trim();
      if (dryRun) return { ok: true, dryRun: true, action, profileId: pid };
      const rem = await removeCrProfile(routes._kitUiStatePath, pid);
      routes._notifyStateMutated();
      return { ok: true, action, removed: rem.removed, activeProfileId: rem.cr.activeProfileId };
    }

    if (action === 'check_cr_profile') {
      return routes._startOrRunCrOperation({
        args: { operation: 'status', profileId: String(args.profileId || args.id || '') },
      });
    }

    if (action === 'detect_platforms') {
      const platforms = await detectInstalledPlatforms(routes._programRoots);
      return { ok: true, action, count: platforms.length, platforms };
    }

    if (action === 'set_delivery_mode') {
      const patch = {};
      if (args.deliveryMode !== undefined) {
        const m = String(args.deliveryMode || '').trim().toLowerCase();
        if (!['', 'git_build', 'cr_two_base'].includes(m)) {
          return { ok: false, error: `Недопустимый deliveryMode: "${m}". Допустимы: git_build, cr_two_base.` };
        }
        patch.deliveryMode = m;
      }
      if (args.gitBuild && typeof args.gitBuild === 'object') {
        patch.gitBuild = normalizeGitBuildConfig({ ...(ui.gitBuild || {}), ...args.gitBuild });
      }
      if (args.vanessa && typeof args.vanessa === 'object') {
        patch.vanessa = normalizeVanessaConfig({ ...(ui.vanessa || {}), ...args.vanessa });
      }
      if (dryRun) {
        return {
          ok: true,
          dryRun: true,
          action,
          deliveryMode: patch.deliveryMode ?? ui.deliveryMode ?? '',
          gitBuild: patch.gitBuild ?? normalizeGitBuildConfig(ui.gitBuild || {}),
          vanessa: patch.vanessa ?? normalizeVanessaConfig(ui.vanessa || {}),
        };
      }
      const updated = await updateUiState(routes._kitUiStatePath, patch);
      routes._notifyStateMutated();
      return { ok: true, action, deliveryMode: updated.deliveryMode, gitBuild: updated.gitBuild, vanessa: updated.vanessa };
    }

    if (action === 'scan_git_repos' || action === 'scan_storesync_repos') {
      const rootDir = String(args.rootDir || args.storesyncRoot || ui.gitBuild?.storesyncRoot || '').trim();
      const scanned = scanLocalGitRepos(rootDir);
      if (!scanned.ok) return { ...scanned, action };
      if (dryRun) return { ...scanned, action, dryRun: true };
      const curGb = normalizeGitBuildConfig(ui.gitBuild || {});
      const byDir = new Map(curGb.repos.map((r) => [resolve(r.repoDir || '').toLowerCase(), r]));
      const merged = [...curGb.repos];
      for (const item of scanned.repos) {
        const key = resolve(item.repoDir).toLowerCase();
        if (!byDir.has(key)) merged.push(item);
      }
      const nextGb = normalizeGitBuildConfig({
        ...curGb,
        storesyncRoot: scanned.storesyncRoot,
        repos: merged,
        activeRepoId: curGb.activeRepoId || merged[0]?.id || '',
      });
      const updated = await updateUiState(routes._kitUiStatePath, { gitBuild: nextGb });
      routes._notifyStateMutated();
      return { ok: true, action, foundCount: scanned.repos.length, repos: updated.gitBuild.repos, activeRepoId: updated.gitBuild.activeRepoId };
    }

    if (action === 'repair_session_history') {
      const targetSessionsDir = args.sessionsDir
        ? resolve(String(args.sessionsDir))
        : join(routes._dshProfileDir || join(homedir(), '.dsh', 'profiles', 'desktop'), 'sessions');
      const effDryRun = args.dryRun !== undefined ? Boolean(args.dryRun) : true;
      const backupDir = args.backupDir ? resolve(String(args.backupDir)) : '';
      const res = await repairSessionHistories({
        root: targetSessionsDir,
        dryRun: effDryRun,
        ...(backupDir ? { backupDir } : {}),
        ...(args.sessionId ? { sessionId: String(args.sessionId) } : {}),
      });
      return { ...res, action, sessionsDir: targetSessionsDir };
    }

    return {
      ok: false,
      error: `Неподдерживаемое действие onec_kit_configure: "${action}". Допустимы: set_scope, set_roles, set_guards, set_bsl_engine, set_dev_rules, upsert_workspace, set_active_workspace, remove_workspace, add_or_update_stand, check_stand, remove_stand, set_unsafe_action_protection, upsert_cr_profile, switch_cr_profile, remove_cr_profile, check_cr_profile, detect_platforms, set_delivery_mode, scan_git_repos, repair_session_history.`,
    };
  }

  if (ctx?.inject) {
    ctx.inject(['systemPrompt'], (spCtx) => {
      if (spCtx?.systemPrompt) registerSystemPrompt(spCtx.systemPrompt, spCtx);
    });

    ctx.inject(['agentPresets'], (apCtx) => {
      const presetSvc = apCtx?.agentPresets;
      if (!presetSvc || typeof presetSvc.register !== 'function') return;

      const presetDisposers = new Map();
      const presetSignatures = new Map();

      const readDefaultPresetId = () => {
        try {
          if (typeof presetSvc.getDefaultId === 'function') return String(presetSvc.getDefaultId() || '').trim();
          if (typeof presetSvc.defaultId === 'string') return presetSvc.defaultId.trim();
          if (typeof presetSvc.selectedDefault === 'string') return presetSvc.selectedDefault.trim();
        } catch { /* ignore */ }
        return '';
      };

      const unregisterPreset = (presetId) => {
        const dispose = presetDisposers.get(presetId);
        presetDisposers.delete(presetId);
        presetSignatures.delete(presetId);
        if (typeof dispose === 'function') {
          try {
            const res = dispose();
            if (res && typeof res.catch === 'function') res.catch(() => {});
          } catch { /* ignore */ }
        }
      };

      const buildPresetDef = (role, { neutral = false } = {}) => {
        if (neutral) {
          const neutralRole = {
            ...role,
            harnessTools: ['files', 'search', 'skills', 'ask-user', 'todo', 'present'],
            systemPrompt: 'Режим 1С-контекста выключен. Работайте как универсальный ассистент без 1С-инструментов.',
          };
          return {
            id: role.presetId,
            name: `1С · ${role.title}`,
            description: 'Режим 1С выключен — сессия запускается в нейтральном режиме.',
            order: role.order,
            plugins: buildRolePresetPlugins(neutralRole, [], { includeOnecPolicy: false }),
          };
        }
        const envLines = buildActiveEnvironmentLines();
        const extraLines = [
          ...(envLines.length > 0 ? [`## Текущее окружение 1С\n${envLines.join('\n')}`] : []),
          `## Доступные инструменты роли\n- Профильные инструменты: ${role.tools.join(', ')}\n${ONEC_TOOLS_MAP_BLOCK}`,
        ];
        return {
          id: role.presetId,
          name: `1С · ${role.title}`,
          description: role.description,
          order: role.order,
          plugins: buildRolePresetPlugins(role, extraLines, { includeOnecPolicy: true }),
        };
      };

      const syncRolePresets = (scopeOverride = null) => {
        const sc = normalizeScopeConfig(scopeOverride || cachedUi.scope || {});
        const roles = loadRolesCatalog(routes._rolesJsonPath);
        const defaultPresetId = readDefaultPresetId();
        const isOff = sc.onecContextMode === 'off';
        const desiredIds = new Set(isOff ? [] : roles.map((r) => r.presetId));

        for (const existingId of [...presetDisposers.keys()]) {
          if (!desiredIds.has(existingId) && existingId !== defaultPresetId) {
            unregisterPreset(existingId);
          }
        }

        const targets = isOff
          ? roles.filter((r) => defaultPresetId && r.presetId === defaultPresetId).map((r) => ({ role: r, neutral: true }))
          : roles.map((r) => ({ role: r, neutral: false }));

        for (const { role, neutral } of targets) {
          const def = buildPresetDef(role, { neutral });
          const sig = JSON.stringify(def);
          if (presetDisposers.has(role.presetId) && presetSignatures.get(role.presetId) === sig) {
            continue;
          }
          unregisterPreset(role.presetId);
          try {
            const regRes = presetSvc.register(def);
            if (typeof regRes === 'function') {
              presetDisposers.set(role.presetId, regRes);
              presetSignatures.set(role.presetId, sig);
            } else if (regRes && typeof regRes.then === 'function') {
              presetSignatures.set(role.presetId, sig);
              regRes.then((disposeFn) => {
                if (typeof disposeFn === 'function') {
                  if (presetSignatures.get(role.presetId) === sig) {
                    presetDisposers.set(role.presetId, disposeFn);
                  } else {
                    try { disposeFn(); } catch { /* ignore */ }
                  }
                }
              }).catch(() => {
                if (presetSignatures.get(role.presetId) === sig) {
                  presetSignatures.delete(role.presetId);
                }
              });
            }
          } catch {
            // non-fatal preset registration error
          }
        }

        // Keep DSH default preset synchronized when user explicitly switches primary 1C role
        if (!isOff && Array.isArray(cachedUi.roles) && cachedUi.roles.length > 0) {
          const primaryKey = String(cachedUi.roles[0] || '').trim();
          const primaryRole = roles.find((r) => r.key === primaryKey || r.presetId === primaryKey);
          const currentDefault = readDefaultPresetId();
          if (primaryRole && currentDefault && currentDefault.startsWith('open-1c-') && currentDefault !== primaryRole.presetId) {
            try {
              if (typeof presetSvc.setDefault === 'function') {
                presetSvc.setDefault(primaryRole.presetId);
              } else if ('selectedDefault' in presetSvc) {
                presetSvc.selectedDefault = primaryRole.presetId;
              }
            } catch {
              // ignore read-only preset service
            }
          }
        }
      };

      syncRolePresets();
      const unsubScopePresets = routes._onScopeChanged((nextScope) => {
        if (nextScope && typeof nextScope === 'object') {
          cachedUi = { ...cachedUi, scope: normalizeScopeConfig(nextScope) };
        }
        syncRolePresets(nextScope || cachedUi.scope);
      });
      const unsubMutPresets = routes._onStateMutated(() => {
        void refreshCached().then(() => syncRolePresets());
      });
      apCtx.effect(() => () => {
        unsubScopePresets();
        unsubMutPresets();
        for (const pid of [...presetDisposers.keys()]) {
          unregisterPreset(pid);
        }
      });
    });

    ctx.inject(['tools'], (tCtx) => {
      if (!tCtx?.tools?.register) return;

      const sessionTaskTitler = createSessionTaskTitler({
        getTitleService: () => ctx?.get?.('sessionTitle') || tCtx?.get?.('sessionTitle'),
        getCurrentTitle: (session) => {
          const projections = ctx?.sessionProjections || ctx?.get?.('sessionProjections');
          return projections?.stateOf?.(session, 'title') ?? session?.title ?? '';
        },
        logger: ctx?.logger,
      });

      const regTool = (spec) => {
        const readOnly = spec?.readOnlyHint === true;
        const baseSpec = {
          ...spec,
          readOnlyHint: readOnly,
          annotations: { ...(spec?.annotations || {}), readOnlyHint: readOnly },
        };
        const wrappedSpec = typeof baseSpec?.execute === 'function'
          ? {
              ...baseSpec,
              execute: async (args, execCtx) => {
                const rawResult = await baseSpec.execute(args, execCtx);
                const result = toLosslessJsonValue(rawResult);
                if (baseSpec.name === 'onec_git_build') {
                  await sessionTaskTitler(baseSpec.name, args, result, execCtx);
                }
                return result;
              },
            }
          : baseSpec;
        try {
          const d = tCtx.tools.register(wrappedSpec);
          if (typeof d === 'function') return d;
        } catch {
          // ignore duplicate/unsupported tool registration
        }
        return null;
      };

      const regBaseTool = (spec) => {
        const d = regTool(spec);
        if (typeof d === 'function') tCtx.effect(() => d);
      };

      const getPathResolveState = () => ({
        workspaceRoot: cachedWsRoot,
        projectRoot: String(cachedUi.projectRoot || cachedWsRoot || ''),
      });

      // --- Always-registered base tools ---
      regBaseTool({
        name: 'onec_read_document',
        readOnlyHint: true,
        description: 'Read .docx, .xlsx, .pptx, .odt, .pdf, or text files offline without Python or Office.',
        inputSchema: {
          type: 'object',
          properties: {
            path: { type: 'string', description: 'Absolute or workspace-relative file path' },
            sheet: { type: 'string', description: 'Optional Excel sheet name' },
            maxRows: { type: 'number', description: 'Max Excel rows (default 150)' },
          },
          required: ['path'],
        },
        execute: async (args, execCtx) => {
          const rp = resolveToolPath(args?.path, { execCtx, state: getPathResolveState(), mustExist: true });
          if (!rp.ok) return { ok: false, error: rp.error, checkedBases: rp.checkedBases };
          return readOfficeOrPdfDocument(rp.path, { sheet: args?.sheet || '', maxRows: args?.maxRows || 150 });
        },
      });

      regBaseTool({
        name: 'onec_kit_help',
        readOnlyHint: true,
        description: 'Return live zero-secret diagnostics for 1C AI Kit (default section="summary" <= 4 KB).',
        inputSchema: {
          type: 'object',
          properties: {
            section: {
              type: 'string',
              enum: ['summary', 'full', 'stands', 'cr', 'git_build', 'skills', 'mcp'],
              description: 'Diagnostic section (default: summary)',
            },
          },
        },
        execute: async (args) => buildKitHelpPayload(args?.section || 'summary'),
      });

      regBaseTool({
        name: 'onec_kit_configure',
        description: 'Zero-secret interactive configuration tool for 1C AI Kit (scope, roles, guards, delivery mode/gitBuild, workspaces, stands, CR profiles, conf.cfg). Never accepts raw passwords/tokens.',
        inputSchema: {
          type: 'object',
          properties: {
            action: {
              type: 'string',
              enum: [
                'set_scope', 'set_roles', 'set_guards', 'set_bsl_engine', 'set_dev_rules',
                'set_delivery_mode', 'scan_git_repos',
                'upsert_workspace', 'set_active_workspace', 'remove_workspace',
                'add_or_update_stand', 'check_stand', 'remove_stand',
                'set_unsafe_action_protection',
                'upsert_cr_profile', 'switch_cr_profile', 'remove_cr_profile', 'check_cr_profile',
                'detect_platforms', 'repair_session_history',
              ],
            },
            dryRun: { type: 'boolean' },
          },
          required: ['action'],
        },
        execute: async (args) => executeKitConfigure(args || {}),
      });

      // --- Managed 1C-specific tools (dynamically disabled when scope.onecContextMode === 'off' or onecToolsEnabled === false) ---
      const managedToolSpecs = [
        {
          name: 'onec_check_bsl',
          readOnlyHint: true,
          description: 'Validate a 1C BSL/query snippet (`code`) or `.bsl`/EPF/ERF/CFE directory (`path`) using local Rust bsl-analyzer with full-config scan guard and UNC support.',
          inputSchema: {
            type: 'object',
            properties: {
              path: { type: 'string', description: 'Path to .bsl file, root .xml, or directory' },
              code: { type: 'string', description: 'Standalone BSL or 1C query snippet' },
              mode: { type: 'string', enum: ['auto', 'bsl', 'query'] },
              scope: { type: 'string', enum: ['full', 'method', 'changed'], description: 'Filter diagnostics to full file, touched methods, or changed lines' },
              lines: { type: 'string', description: 'Optional 1-based line ranges when scope is method/changed (e.g. "10-25,42")' },
              compact: { type: 'boolean', description: 'Compact diagnostics list (max 20 items)' },
              allowFullConfig: { type: 'boolean' },
              includeHints: { type: 'boolean' },
            },
          },
          execute: async (args, execCtx) => {
            const toggles = routes._getSessionToggles();
            if (!toggles.rustBslEnabled) {
              return attachBslCheckMeta({
                ok: true,
                skipped: true,
                reason: 'disabled_for_session',
                errorsCount: 0,
                warningsCount: 0,
                errors: [],
                warnings: [],
              });
            }
            const sid = String(execCtx?.sessionId || execCtx?.agent?.session?.id || 'default');
            const { ui, installBaseDir } = await routes._resolveInstallPaths();
            const bslInfo = await inspectBslServer(ui.bslExe || '', installBaseDir, ui.bslEngine || 'auto');
            const bslExe = bslInfo.engine === 'bsl-analyzer' && bslInfo.installed ? bslInfo.path : cachedBslPath;

            let rawRes;
            if (args?.code !== undefined && String(args.code).trim() && !args?.path) {
              rawRes = await checkBslOrQuerySnippet(args.code, {
                mode: args.mode || 'auto',
                includeHints: Boolean(args.includeHints),
                bslAnalyzerExe: bslExe,
                configurationRoot: cachedWsRoot,
                getSessionToggles: () => routes._getSessionToggles(),
              });
            } else if (args?.path) {
              const rp = resolveToolPath(args.path, { execCtx, state: getPathResolveState(), mustExist: true });
              if (!rp.ok) {
                return attachBslCheckMeta({
                  ok: false,
                  checkLevel: 'degraded',
                  bslCheckDegraded: false,
                  fallbackReason: null,
                  error: rp.error,
                  checkedBases: rp.checkedBases,
                  errorsCount: 1,
                  warningsCount: 0,
                  errors: [{ line: 1, code: 'PATH_NOT_FOUND', severity: 'Error', message: rp.error }],
                  warnings: [],
                });
              }
              const requestedScope = ['full', 'method', 'changed'].includes(String(args.scope || '').toLowerCase())
                ? String(args.scope).toLowerCase()
                : 'full';
              let resolvedChangeScope = null;
              if (requestedScope !== 'full') {
                const explicitSet = parseExplicitLines(args.lines);
                if (explicitSet.size > 0) {
                  let touchedMethodRanges = [];
                  let touchedMethodNames = [];
                  if (existsSync(rp.path)) {
                    try {
                      const srcText = readFileSync(rp.path, 'utf8');
                      const methods = parseBslMethods(srcText);
                      const touched = methods.filter((m) => {
                        for (const ln of explicitSet) {
                          if (ln >= m.startLine && ln <= m.endLine) return true;
                        }
                        return false;
                      });
                      touchedMethodRanges = touched.map((m) => ({ startLine: m.startLine, endLine: m.endLine, name: m.name }));
                      touchedMethodNames = touched.map((m) => m.name);
                    } catch { /* ignore */ }
                  }
                  resolvedChangeScope = {
                    mode: requestedScope,
                    changedLines: explicitSet,
                    touchedMethodRanges,
                    touchedMethodNames,
                  };
                } else {
                  const lastRec = guardsHandle.trackers?.getLastChangeScope?.(sid, rp.path);
                  if (lastRec?.changeScope) {
                    resolvedChangeScope = lastRec.changeScope;
                  }
                }
              }
              rawRes = await checkBslPathWithRustAnalyzer(rp.path, {
                allowFullConfig: Boolean(args.allowFullConfig),
                includeHints: Boolean(args.includeHints),
                scopeMode: resolvedChangeScope ? requestedScope : 'full',
                changeScope: resolvedChangeScope,
                compact: Boolean(args.compact),
                bslAnalyzerExe: bslExe,
                configurationRoot: cachedWsRoot,
                getSessionToggles: () => routes._getSessionToggles(),
              });
            } else {
              return attachBslCheckMeta({
                ok: false,
                checkLevel: 'degraded',
                bslCheckDegraded: false,
                fallbackReason: null,
                error: 'Укажите path (файл/папка .bsl) или code (сниппет BSL/запроса).',
                errorsCount: 1,
                warningsCount: 0,
                errors: [],
                warnings: [],
              });
            }

            const finalRes = attachBslCheckMeta(rawRes);
            const ev = evaluateToolEvidence('onec_check_bsl', args || {}, finalRes, {
              sessionCwd: String(execCtx?.cwd || execCtx?.agent?.cwd || getPathResolveState().workspaceRoot || ''),
            });
            if (ev) {
              routes._ledger.recordCheck(sid, ev);
            }
            return finalRes;
          },
        },
        {
          name: 'onec_check_xml_integrity',
          readOnlyHint: true,
          description: 'Scan 1C XML configuration sources for Git conflict markers, missing/orphan objects, and duplicate UUIDs.',
          inputSchema: {
            type: 'object',
            properties: { sourceDir: { type: 'string' } },
          },
          execute: async (args, execCtx) => {
            const sid = String(execCtx?.sessionId || execCtx?.agent?.session?.id || 'default');
            const rawDir = String(args?.sourceDir || cachedWsRoot || '').trim();
            const rp = resolveToolPath(rawDir, { execCtx, state: getPathResolveState(), mustExist: true });
            if (!rp.ok) return { ok: false, error: rp.error, checkedBases: rp.checkedBases };
            const res = existsSync(join(rp.path, 'Configuration.xml'))
              ? check1cXmlSourceIntegrity(rp.path)
              : checkXmlUuidsFallback(rp.path);
            const ev = evaluateToolEvidence('onec_check_xml_integrity', { ...(args || {}), sourceDir: rp.path }, res, {
              sessionCwd: rp.path,
            });
            if (ev) {
              routes._ledger.recordCheck(sid, ev);
            }
            return res;
          },
        },
        {
          name: 'onec_parse_check_log',
          readOnlyHint: true,
          description: 'Parse 1C CheckConfig/CheckModules or ibcmd output into structured problems with semantic error codes.',
          inputSchema: {
            type: 'object',
            properties: { logText: { type: 'string' } },
            required: ['logText'],
          },
          execute: async (args) => ({ problems: parse1cCheckConfigProblems(args?.logText || '') }),
        },
        {
          name: 'onec_build_artifact',
          description: 'Build/dump .epf/.erf/.cf/.cfe or run CheckConfig using local 1C platform (ibcmd with 1cv8 fallback, useTempInfobase for .epf/.erf/.cfe, pre-build Rust BSL check, stand.platform priority).',
          inputSchema: {
            type: 'object',
            properties: {
              action: {
                type: 'string',
                enum: [
                  'build-epf', 'dump-epf', 'build-erf', 'dump-erf', 'check-config',
                  'compile_epf', 'compile_erf', 'dump_epf', 'dump_erf',
                  'compile_cf', 'compile_cfe', 'check_config', 'check_integrity',
                ],
              },
              sourcePath: { type: 'string' },
              outputPath: { type: 'string' },
              extensionName: { type: 'string' },
              standId: { type: 'string' },
              preferredVersion: { type: 'string' },
              engine: { type: 'string', enum: ['auto', 'ibcmd', 'designer'] },
              useTempInfobase: {
                type: 'boolean',
                description: 'Build on an ephemeral file infobase in TEMP: supported for epf/erf and compile_cfe (requires sourcePath + outputPath + ibcmd). Rejected for compile_cf.',
              },
              timeoutSec: { type: 'number', description: 'Execution timeout in seconds (default 300).' },
              threads: { type: 'number' },
              skipBslCheck: { type: 'boolean' },
            },
            required: ['action'],
          },
          execute: async (args, execCtx) => {
            const sid = String(execCtx?.sessionId || execCtx?.agent?.session?.id || 'default');
            const action = String(args?.action || '').trim();
            const normAction = action.toLowerCase();
            const isCompileCfe = normAction === 'compile_cfe' || normAction === 'build-cfe';
            const TEMP_IB_SUPPORTED_ACTIONS = new Set([
              'build-epf', 'dump-epf', 'build-erf', 'dump-erf',
              'compile_epf', 'compile_erf', 'dump_epf', 'dump_erf',
              'compile_cfe', 'build-cfe',
            ]);
            if (args?.useTempInfobase && !TEMP_IB_SUPPORTED_ACTIONS.has(normAction)) {
              return {
                ok: false,
                action,
                error: `useTempInfobase для "${action}" не поддерживается: укажите целевой standId и уберите флаг useTempInfobase (временная ИБ поддерживается только для .epf/.erf и compile_cfe).`,
              };
            }
            if (isCompileCfe && args?.useTempInfobase && !(String(args?.sourcePath || '').trim() && String(args?.outputPath || '').trim())) {
              return {
                ok: false,
                action,
                error: 'Для compile_cfe с useTempInfobase укажите sourcePath (каталог исходников расширения) и outputPath (итоговый .cfe): временная база удаляется после сборки.',
              };
            }
            const isCompileBslTarget = /^(?:build-epf|build-erf|compile_epf|compile_erf|compile_cfe|build-cfe)$/i.test(action);
            const pathState = getPathResolveState();

            let resolvedSource = '';
            const allowSparseCfeSource = isCompileCfe && Boolean(args?.useTempInfobase);
            if (args?.sourcePath) {
              const rpSrc = resolveToolPath(args.sourcePath, { execCtx, state: pathState, mustExist: !allowSparseCfeSource });
              if (!rpSrc.ok) return { ok: false, error: rpSrc.error, checkedBases: rpSrc.checkedBases };
              resolvedSource = rpSrc.path;
            }
            let resolvedOutput = '';
            if (args?.outputPath) {
              const rpOut = resolveToolPath(args.outputPath, { execCtx, state: pathState, mustExist: false });
              resolvedOutput = rpOut.path;
            }

            // Pre-build Rust bsl-analyzer gate (respects skipBslCheck & sessionToggles)
            let bslPreCheck = null;
            const toggles = routes._getSessionToggles();
            if (isCompileBslTarget && resolvedSource && existsSync(resolvedSource) && !args?.skipBslCheck && toggles.rustBslEnabled) {
              const { ui, installBaseDir } = await routes._resolveInstallPaths();
              const bslInfo = await inspectBslServer(ui.bslExe || '', installBaseDir, ui.bslEngine || 'auto');
              const bslExe = bslInfo.engine === 'bsl-analyzer' && bslInfo.installed ? bslInfo.path : cachedBslPath;
              bslPreCheck = attachBslCheckMeta(await checkBslPathWithRustAnalyzer(resolvedSource, {
                bslAnalyzerExe: bslExe,
                configurationRoot: cachedWsRoot,
                getSessionToggles: () => routes._getSessionToggles(),
              }));
              if (!bslPreCheck.skipped && !bslPreCheck.blocked && Number(bslPreCheck.errorsCount || 0) > 0) {
                const preEv = evaluateToolEvidence('onec_check_bsl', { path: resolvedSource }, bslPreCheck, {
                  sessionCwd: String(execCtx?.cwd || execCtx?.agent?.cwd || getPathResolveState().workspaceRoot || ''),
                });
                routes._ledger.recordCheck(sid, preEv
                  ? { ...preEv, tool: 'onec_build_artifact:pre_bsl', ok: false }
                  : { tool: 'onec_build_artifact:pre_bsl', ok: false, summary: `Pre-build BSL check failed: ${bslPreCheck.errorsCount} errors` });
                return {
                  ok: false,
                  blockedByBslCheck: true,
                  action,
                  bslCheck: bslPreCheck,
                  error: `Сборка остановлена pre-build проверкой BSL: найдено ${bslPreCheck.errorsCount} ошибок. Исправьте их или передайте skipBslCheck: true.`,
                };
              }
            }

            const { effStandsPath } = await routes._resolveInstallPaths();
            const standsReg = await readStandsRegistry(effStandsPath);
            const stand = args?.standId ? (standsReg.stands?.[args.standId] || null) : null;
            const platforms = await detectInstalledPlatforms(routes._programRoots);

            // Priority: explicit preferredVersion -> stand.platform -> global detected default
            const effPreferredVer = String(args?.preferredVersion || stand?.platform || '').trim();
            const chosenExe = resolvePreferred1cExecutable(platforms, {
              preferredVersion: effPreferredVer,
              stand,
              explicitExe: stand?.platform ? '' : (cachedUi.platformExe || ''),
            });
            const chosenEntry = selectPreferredPlatformEntry(platforms, effPreferredVer);

            if (isCompileCfe && args?.useTempInfobase) {
              const cfeOut = resolve(resolvedOutput);
              const cfeIbcmd = config.buildIbcmdExe
                || resolvePreferredIbcmd(platforms, chosenExe, effPreferredVer)
                || (chosenExe ? findIbcmdNear(chosenExe) : '');
              const cfeBase = { engine: 'ibcmd', platformExe: cfeIbcmd || '', usedTempInfobase: true, action, outputPath: cfeOut };
              if (!cfeIbcmd || (!config.ibcmdRunner && !existsSync(cfeIbcmd))) {
                return {
                  ok: false,
                  ...cfeBase,
                  error: 'Не найден ibcmd.exe: сборка .cfe на временной ИБ выполняется через ibcmd. Установите платформу 1С или укажите standId.',
                  ...(bslPreCheck ? { bslCheck: bslPreCheck } : {}),
                };
              }
              const cfeTmpOut = join(tmpdir(), `onec-cfe-out-${process.pid}-${randomBytes(4).toString('hex')}`);
              const cfeTimeoutMs = Math.max(15, Math.min(1800, Number(args?.timeoutSec) || 300)) * 1000;
              // Resolve enclosing Git repo & relative prefix regardless of whether local sparse files exist on disk.
              let cfeGitRepoDir = '';
              let cfeGitExtPrefix = '';
              let cfeFallbackExtRoot = '';
              let probeDir = resolve(resolvedSource);
              for (let depth = 0; depth < 24; depth += 1) {
                if (existsSync(join(probeDir, '.git'))) {
                  let hasHeadCommit = false;
                  try {
                    execFileSync('git', ['-C', probeDir, 'rev-parse', '--verify', 'HEAD'], { stdio: 'ignore', windowsHide: true, timeout: 5000 });
                    hasHeadCommit = true;
                  } catch { /* unborn or unreadable repo */ }
                  if (hasHeadCommit) {
                    const relToRepo = relative(probeDir, resolve(resolvedSource)).replace(/\\/g, '/');
                    if (!relToRepo.startsWith('..') && !isAbsolute(relToRepo)) {
                      cfeGitRepoDir = probeDir;
                      cfeGitExtPrefix = relToRepo === '.' ? '' : relToRepo;
                      const fbRepo = resolveFallbackRepoDir(probeDir);
                      if (fbRepo) {
                        cfeFallbackExtRoot = cfeGitExtPrefix ? join(fbRepo, cfeGitExtPrefix) : fbRepo;
                      }
                    }
                  }
                  break;
                }
                const parentDir = dirname(probeDir);
                if (!parentDir || parentDir === probeDir) break;
                probeDir = parentDir;
              }
              if (!existsSync(resolvedSource) && !cfeGitRepoDir) {
                return {
                  ok: false,
                  ...cfeBase,
                  code: 'SOURCE_NOT_FOUND',
                  error: `Каталог исходников расширения не найден: ${resolvedSource}`,
                  ...(bslPreCheck ? { bslCheck: bslPreCheck } : {}),
                };
              }
              try {
                const built = await buildExtensionCfe({
                  extRoot: resolvedSource,
                  fallbackExtRoot: cfeFallbackExtRoot,
                  gitRepoDir: cfeGitRepoDir,
                  gitExtPrefix: cfeGitExtPrefix,
                  extName: String(args?.extensionName || '').trim(),
                  outDir: cfeTmpOut,
                  ibcmdExe: cfeIbcmd,
                  ibcmdRunner: config.ibcmdRunner || null,
                  timeoutMs: cfeTimeoutMs,
                });
                if (!built.ok) {
                  return {
                    ok: false,
                    ...cfeBase,
                    code: built.code,
                    error: `Сборка .cfe на временной ИБ не удалась (${built.code}): ${built.error || 'ibcmd не сообщил причину'}`,
                    ...(bslPreCheck ? { bslCheck: bslPreCheck } : {}),
                  };
                }
                try {
                  mkdirSync(dirname(cfeOut), { recursive: true });
                  copyFileSync(built.cfePath, cfeOut);
                } catch (copyErr) {
                  return {
                    ok: false,
                    ...cfeBase,
                    code: 'OUTPUT_WRITE_FAILED',
                    error: `Не удалось сохранить итоговый .cfe в ${cfeOut}: ${String(copyErr?.message || copyErr)}`,
                    ...(bslPreCheck ? { bslCheck: bslPreCheck } : {}),
                  };
                }
                const check = inspectBuildOutput(cfeOut);
                const cfeRes = {
                  ok: check.ok,
                  ...cfeBase,
                  extensionName: built.extensionName,
                  ...(check.ok ? { outputSizeBytes: check.sizeBytes, sha256: built.sha256 } : { error: check.error }),
                  ...(bslPreCheck ? { bslCheck: bslPreCheck } : {}),
                };
                const cfeEv = evaluateToolEvidence(
                  'onec_build_artifact',
                  { ...(args || {}), sourcePath: resolvedSource, outputPath: cfeOut },
                  cfeRes,
                  { sessionCwd: String(execCtx?.cwd || execCtx?.agent?.cwd || getPathResolveState().workspaceRoot || '') },
                );
                if (cfeEv) routes._ledger.recordCheck(sid, cfeEv);
                return cfeRes;
              } finally {
                try { rmSync(cfeTmpOut, { recursive: true, force: true }); } catch { /* ignore */ }
              }
            }

            if (!chosenEntry && !chosenExe && action !== 'check_integrity') {
              throw new Error('Платформа 1С не найдена');
            }

            const buildRes = await build1cExternalArtifact({
              action,
              sourcePath: resolvedSource,
              outputPath: resolvedOutput,
              extensionName: args?.extensionName || '',
              platformPath: chosenExe ? dirname(chosenExe) : (chosenEntry?.path || ''),
              detectedPlatforms: platforms,
              preferredVersion: effPreferredVer,
              stand: args?.useTempInfobase ? null : stand,
              engine: args?.engine || 'auto',
              timeoutSec: args?.timeoutSec,
              threads: args?.threads || 3,
            });
            const buildEv = evaluateToolEvidence(
              'onec_build_artifact',
              { ...(args || {}), sourcePath: resolvedSource, outputPath: resolvedOutput },
              buildRes,
              { sessionCwd: String(execCtx?.cwd || execCtx?.agent?.cwd || getPathResolveState().workspaceRoot || '') },
            );
            if (buildEv) {
              routes._ledger.recordCheck(sid, buildEv);
            }
            return {
              ...buildRes,
              ...(bslPreCheck ? { bslCheck: bslPreCheck } : {}),
            };
          },
        },
        {
          name: 'onec_cr_repo_ops',
          description: 'Execute guarded 1C Configuration Repository (CR Server) operations when crRepoEnabled=true (supports multi-profile, AbortSignal, background heavy ops).',
          inputSchema: {
            type: 'object',
            properties: {
              operation: { type: 'string', enum: ['status', 'history', 'diff', 'lock', 'update', 'commit', 'unlock', 'dump', 'dump-files', 'load-files'] },
              profileId: { type: 'string' },
              bindingId: { type: 'string' },
              extensionName: { type: 'string' },
              ibPath: { type: 'string' },
              ibFilePath: { type: 'string' },
              ibServer: { type: 'string' },
              ibRef: { type: 'string' },
              repoUrl: { type: 'string' },
              repoHost: { type: 'string' },
              repoPort: { type: 'number' },
              repoName: { type: 'string' },
              repoUser: { type: 'string' },
              objects: { type: 'array', items: { type: 'string' } },
              files: { type: 'array', items: { type: 'string' } },
              comment: { type: 'string' },
              outputPath: { type: 'string' },
              sourceDir: { type: 'string' },
              force: { type: 'boolean' },
              confirmForce: { type: 'boolean' },
              allowRootConfig: { type: 'boolean' },
              dryRun: { type: 'boolean' },
              background: { type: 'boolean' },
              syncWaitSec: { type: 'number' },
              notifyStages: { type: 'boolean' },
              userRequestedCr: { type: 'boolean' },
            },
            required: ['operation'],
          },
          execute: async (args, execCtx) => {
            const gbGuard = checkGitBuildCrGuard(
              buildCrRuntimeState(cachedUi, cachedStands).devKit,
              'repo_ops',
              args || {},
            );
            if (gbGuard) return gbGuard;
            const crEnabled = Boolean(normalizeGuardsConfig(cachedUi.guards || {}).crRepoEnabled);
            const preCheck = validateCrRepoOperation({
              ...(args || {}),
              crEnabled,
            });
            if (!preCheck.ok) {
              return preCheck;
            }
            const callId = String(execCtx?.callId || execCtx?.toolCallId || '');
            const rootCallId = String(execCtx?.rootCallId || callId);
            return routes._startOrRunCrOperation({
              args: args || {},
              sessionId: String(execCtx?.sessionId || execCtx?.agent?.session?.id || ''),
              toolCallId: callId,
              rootCallId,
              sessionCwd: String(execCtx?.cwd || execCtx?.agent?.cwd || ''),
              signal: execCtx?.signal || null,
              isRepoOp: true,
            });
          },
        },
        {
          name: 'onec_cr_sandbox_sync',
          description: 'Two-base 1C CR sandbox workflow (Base A <-> Git XML <-> Base B ibcmd/1cv8): status, list_profiles, sync_workspace, sync_and_apply, apply_dev, pull_from_dev, prepare_cr_push, dump_cf, probe_cr_auth, activate_ibcmd_auth, check_locks, lock_objects, unlock_objects, release_base_a, manage_slot, list_jobs, job_status (with waitSec), job_cancel.',
          inputSchema: {
            type: 'object',
            properties: {
              operation: {
                type: 'string',
                enum: [
                  'list_profiles', 'status', 'sync_workspace', 'sync_and_apply',
                  'apply_dev', 'pull_from_dev', 'prepare_cr_push', 'dump_cf',
                  'probe_cr_auth', 'activate_ibcmd_auth', 'check_locks',
                  'lock_objects', 'unlock_objects', 'release_base_a', 'manage_slot',
                  'list_jobs', 'job_status', 'job_cancel',
                ],
              },
              profileId: { type: 'string' },
              slotId: { type: 'string' },
              bindingId: { type: 'string' },
              extensionName: { type: 'string' },
              workspaceDir: { type: 'string' },
              taskBranch: { type: 'string' },
              files: { type: 'array', items: { type: 'string' } },
              objects: { type: 'array', items: { type: 'string' } },
              fullImport: { type: 'boolean' },
              forceOverwrite: { type: 'boolean' },
              jobId: { type: 'string' },
              waitSec: { type: 'number' },
              syncWaitSec: { type: 'number' },
              background: { type: 'boolean' },
              notifyStages: { type: 'boolean' },
              dryRun: { type: 'boolean' },
              userRequestedCr: { type: 'boolean' },
            },
            required: ['operation'],
          },
          execute: async (args, execCtx) => {
            const gbGuard = checkGitBuildCrGuard(
              buildCrRuntimeState(cachedUi, cachedStands).devKit,
              'sandbox_sync',
              args || {},
            );
            if (gbGuard) return gbGuard;
            const callId = String(execCtx?.callId || execCtx?.toolCallId || '');
            const rootCallId = String(execCtx?.rootCallId || callId);
            return routes._startOrRunCrOperation({
              args: args || {},
              sessionId: String(execCtx?.sessionId || execCtx?.agent?.session?.id || ''),
              toolCallId: callId,
              rootCallId,
              sessionCwd: String(execCtx?.cwd || execCtx?.agent?.cwd || ''),
              signal: execCtx?.signal || null,
              isRepoOp: false,
            });
          },
        },
        {
          name: 'onec_source_snapshot',
          readOnlyHint: true,
          description: 'Resolve or download a local cached copy of a 1C module from onec_lite so Markdown links with #L anchors open locally in chat.',
          inputSchema: {
            type: 'object',
            properties: {
              workspace: { type: 'string', description: 'onec_lite workspace name (defaults to active workspace)' },
              path: { type: 'string', description: 'Relative module path from onec_lite (e.g. src/CommonModules/.../Ext/Module.bsl)' },
              source: { type: 'string', description: 'Optional onec_lite source/extension name' },
              kind: { type: 'string', description: 'Optional metadata kind when path is omitted' },
              name: { type: 'string', description: 'Optional metadata object name when path is omitted' },
              module: { type: 'string', description: 'Optional module type (Module, ObjectModule, ManagerModule, FormModule)' },
              refresh: { type: 'boolean', description: 'Force fresh download bypassing cache TTL' },
            },
          },
          execute: async (args, execCtx) => {
            const { ui, installBaseDir } = await routes._resolveInstallPaths();
            const liteState = await readOnecLiteState(routes._onecLiteStatePath);
            const wsName = String(args?.workspace || liteState.active || '').trim();
            const wsEntry = wsName ? liteState.workspaces?.[wsName] : null;
            const localRoot = ui.oneCLiteMode !== 'shared_http' && wsEntry?.root ? String(wsEntry.root) : null;
            const cacheDir = join(installBaseDir || dirname(routes._kitUiStatePath), 'source-snapshots');

            const callTool = async (toolName, toolArgs) => invokeHostOnecLiteTool(tCtx.tools, toolName, toolArgs, execCtx);

            return snapshotOnecSource(
              { ...(args || {}), workspace: wsName },
              { cacheDir, localRoot, callTool },
            );
          },
        },
        {
          name: 'onec_git_build',
          description: 'Local Git -> build/ delivery workflow for 1C: status, clone, pull (--ff-only), scan_repos, prepare_worktree, build (xml-delta + changes.patch + Stub-CF delta.cf + merge-settings.xml + .cfe + SHA-256 manifest), list_builds, prune_builds, and opt-in apply_partial into a dev stand.',
          inputSchema: {
            type: 'object',
            properties: {
              operation: {
                type: 'string',
                enum: ['status', 'clone', 'pull', 'scan_repos', 'prepare_worktree', 'build', 'list_builds', 'prune_builds', 'apply_partial'],
              },
              taskId: { type: 'string' },
              repoId: { type: 'string' },
              repoDir: { type: 'string' },
              remoteUrl: { type: 'string' },
              branch: { type: 'string' },
              baseRef: { type: 'string' },
              buildRoot: { type: 'string' },
              buildDir: { type: 'string' },
              rootDir: { type: 'string' },
              artifactKind: { type: 'string', enum: ['patch_xml', 'stub_cf', 'epf', 'erf', 'cfe', 'cf'] },
              extensionName: { type: 'string' },
              allowBinaryCf: { type: 'boolean' },
              buildStubCf: { type: 'boolean' },
              skipAutoChecks: { type: 'boolean' },
              strategy: { type: 'string', enum: ['ff_only', 'fetch_only'] },
              standId: { type: 'string' },
              updateDb: { type: 'boolean' },
              maxAgeDays: { type: 'number' },
              limit: { type: 'number' },
              targetFiles: { type: 'array', items: { type: 'string' } },
            },
            required: ['operation'],
          },
          execute: async (args, execCtx) => {
            const op = String(args?.operation || '').trim().toLowerCase();
            const { ui, installBaseDir, effStandsPath } = await routes._resolveInstallPaths();
            const gb = normalizeGitBuildConfig(ui.gitBuild || {});
            const selectedRepo = (args?.repoId ? gb.repos.find((r) => r.id === args.repoId) : null)
              || gb.repos.find((r) => r.id === gb.activeRepoId)
              || gb.repos[0]
              || null;
            const resolvedRepoDir = String(args?.repoDir || selectedRepo?.repoDir || gb.repoDir || cachedWsRoot || '').trim();
            const resolvedBuildRoot = resolveDefaultBuildRoot(args?.buildRoot || gb.buildRoot);

            if (op === 'scan_repos') {
              return scanLocalGitRepos(String(args?.rootDir || gb.storesyncRoot || dirname(resolvedRepoDir || '.')));
            }
            if (op === 'status') {
              return getGitBuildStatus({ repoDir: resolvedRepoDir, buildRoot: resolvedBuildRoot });
            }
            if (op === 'clone') {
              return cloneOrSyncGitBuildRepo({
                remoteUrl: String(args?.remoteUrl || selectedRepo?.remoteUrl || gb.remoteUrl || ''),
                repoDir: resolvedRepoDir,
                branch: String(args?.branch || selectedRepo?.branch || gb.branch || ''),
                strategy: args?.strategy || 'ff_only',
              });
            }
            if (op === 'pull') {
              return pullGitBuildSource({
                repoDir: resolvedRepoDir,
                strategy: args?.strategy || 'ff_only',
              });
            }
            if (op === 'prepare_worktree') {
              return prepareGitBuildWorktree({
                repoDir: resolvedRepoDir,
                taskId: String(args?.taskId || ''),
                baseRef: String(args?.baseRef || 'HEAD'),
                worktreesRoot: join(resolvedBuildRoot, '_worktrees'),
              });
            }
            if (op === 'list_builds') {
              const items = listGitBuilds({
                buildRoot: resolvedBuildRoot,
                taskId: String(args?.taskId || ''),
                limit: Number(args?.limit) || 20,
              });
              return { ok: true, buildRoot: resolvedBuildRoot, count: items.length, builds: items };
            }
            if (op === 'prune_builds') {
              const pruned = pruneOldGitBuilds({
                buildRoot: resolvedBuildRoot,
                maxAgeDays: Number(args?.maxAgeDays) || 14,
              });
              return { ok: true, buildRoot: resolvedBuildRoot, ...pruned };
            }
            if (op === 'build') {
              const platforms = await detectInstalledPlatforms(routes._programRoots);
              const preferredEntry = selectPreferredPlatformEntry(platforms, ui.preferredPlatformVersion || '');
              const chosenExe = resolvePreferred1cExecutable(platforms, {
                preferredVersion: ui.preferredPlatformVersion || '',
                explicitExe: ui.platformExe || '',
              });
              const ibcmdExe = chosenExe
                ? findIbcmdNear(chosenExe)
                : (preferredEntry?.path ? findIbcmdNear(join(preferredEntry.path, process.platform === 'win32' ? '1cv8.exe' : '1cv8')) : '');
              const bslInfo = await inspectBslServer(ui.bslExe || '', installBaseDir, ui.bslEngine || 'auto');
              const bslExe = bslInfo.engine === 'bsl-analyzer' && bslInfo.installed ? bslInfo.path : cachedBslPath;

              const autoCheckRunner = async ({ deltaDir, hasXmlDelta, changedBslFiles }) => {
                const checksOut = [];
                const skippedOut = [];
                const toggles = routes._getSessionToggles();
                if (hasXmlDelta && changedBslFiles.length > 0 && toggles.rustBslEnabled) {
                  const t0 = Date.now();
                  const bslRes = await checkBslPathWithRustAnalyzer(deltaDir, {
                    bslAnalyzerExe: bslExe,
                    configurationRoot: resolvedRepoDir,
                    getSessionToggles: () => routes._getSessionToggles(),
                  });
                  checksOut.push(mapBslCheckToBuildCheck(bslRes, Date.now() - t0));
                } else if (changedBslFiles.length > 0) {
                  skippedOut.push('bsl-analyzer skipped (disabled for session or no xml-delta)');
                }
                if (hasXmlDelta) {
                  const t0 = Date.now();
                  const xmlRes = existsSync(join(deltaDir, 'Configuration.xml'))
                    ? check1cXmlSourceIntegrity(deltaDir)
                    : checkXmlUuidsFallback(deltaDir);
                  checksOut.push({
                    name: 'xml-integrity',
                    status: xmlRes.ok ? 'PASS' : 'FAIL',
                    durationMs: Date.now() - t0,
                    details: JSON.stringify(xmlRes, null, 2),
                  });
                }
                return { checks: checksOut, skippedChecks: skippedOut };
              };

              const fallbackRepoDir = String(selectedRepo?.repoDir || gb.repoDir || '').trim();
              const binaryBuilder = async (binOpts) => buildBinaryArtifactsForGitBuild({
                ...binOpts,
                fallbackRepoDir: binOpts.fallbackRepoDir || fallbackRepoDir,
                ibcmdExe,
                platformVersion: preferredEntry?.version || ui.preferredPlatformVersion || '8.3.27',
              });

              return packageGitBuildArtifact({
                taskId: String(args?.taskId || ''),
                repoDir: resolvedRepoDir,
                fallbackRepoDir,
                buildRoot: resolvedBuildRoot,
                baseRef: String(args?.baseRef || ''),
                artifactKind: String(args?.artifactKind || gb.defaultArtifactKind || 'patch_xml'),
                extensionName: String(args?.extensionName || ''),
                allowBinaryCf: Boolean(args?.allowBinaryCf),
                buildStubCf: args?.buildStubCf !== undefined ? Boolean(args.buildStubCf) : gb.buildStubCf,
                skipAutoChecks: Boolean(args?.skipAutoChecks),
                autoCheckRunner,
                binaryBuilder,
                targetFiles: Array.isArray(args?.targetFiles) ? args.targetFiles : null,
                platformVersion: preferredEntry?.version || ui.preferredPlatformVersion || '',
              });
            }
            if (op === 'apply_partial') {
              const standsReg = await readStandsRegistry(effStandsPath);
              const wantedStandId = String(args?.standId || selectedRepo?.targetStandId || standsReg.default || '').trim();
              const rawStand = wantedStandId ? standsReg.stands?.[wantedStandId] : null;
              if (!rawStand) {
                return { ok: false, code: 'STAND_NOT_FOUND', error: `Целевой dev-стенд «${wantedStandId || '(не задан)'}» не найден в stands.json.` };
              }
              const stand = {
                id: wantedStandId,
                name: rawStand.name || wantedStandId,
                ...rawStand,
                filePath: rawStand.file_path || rawStand.filePath || '',
                authMode: rawStand.auth_mode === 'windows' ? 'os' : (rawStand.authMode || '1c'),
              };
              const pwdEnv = String(stand.password_env || '').trim();
              const password = pwdEnv ? String(process.env[pwdEnv] || '') : '';
              const platforms = await detectInstalledPlatforms(routes._programRoots);
              const exePath = resolvePreferred1cExecutable(platforms, {
                preferredVersion: stand.platform || ui.preferredPlatformVersion || '',
                stand,
                explicitExe: stand.platform ? '' : (ui.platformExe || ''),
              });
              let targetBuildDir = String(args?.buildDir || '').trim();
              if (!targetBuildDir) {
                const recent = listGitBuilds({ buildRoot: resolvedBuildRoot, taskId: String(args?.taskId || ''), limit: 1 });
                targetBuildDir = recent[0]?.buildDir || '';
              }
              if (!targetBuildDir || !existsSync(join(targetBuildDir, 'manifest.json'))) {
                return { ok: false, code: 'BUILD_MANIFEST_NOT_FOUND', error: `Не найден manifest.json сборки (${targetBuildDir || 'сначала выполните operation="build"'}).` };
              }
              let manifest;
              try {
                manifest = parseJsonStripBom(readFileSync(join(targetBuildDir, 'manifest.json'), 'utf8'));
              } catch (parseErr) {
                return {
                  ok: false,
                  code: 'INVALID_MANIFEST',
                  error: `Не удалось прочитать manifest.json в ${targetBuildDir}: ${String(parseErr?.message || parseErr)}`,
                };
              }
              const validCheck = validateGitBuildManifest(manifest);
              if (!validCheck.ok) return validCheck;
              if (manifest?.checksSummary && typeof manifest.checksSummary.failed === 'number' && manifest.checksSummary.failed > 0) {
                return {
                  ok: false,
                  code: 'CHECKS_FAILED_BLOCK_APPLY',
                  error: `Частичная загрузка заблокирована: в манифесте сборки есть проваленные проверки (${manifest.checksSummary.failed}). Исправьте ошибки и пересоберите пакет.`,
                };
              }
              let expectedRepoDir = selectedRepo?.repoDir || '';
              if (expectedRepoDir && manifest?.source?.repoDir && await isGitWorktreeOfRepo(manifest.source.repoDir, expectedRepoDir)) {
                expectedRepoDir = manifest.source.repoDir;
              }
              return applyPartialChangesToStand({
                repoDir: manifest?.source?.repoDir || resolvedRepoDir,
                expectedRepoDir,
                buildDir: targetBuildDir,
                manifest,
                stand,
                password,
                exePath,
                updateDb: args?.updateDb !== false,
              });
            }
            return { ok: false, error: `Неизвестная операция onec_git_build: "${op}".` };
          },
        },
        {
          name: 'onec_run_tests',
          description: 'Run YAxUnit unit tests on a dev/test 1C infobase (never prod), optionally loading test extension, removing safe-mode flags via ibcmd/COM, and recording JUnit results into EvidenceLedger.',
          inputSchema: {
            type: 'object',
            properties: {
              standId: { type: 'string' },
              extensions: { type: 'array', items: { type: 'string' } },
              modules: { type: 'array', items: { type: 'string' } },
              tests: { type: 'array', items: { type: 'string' } },
              tags: { type: 'array', items: { type: 'string' } },
              loadTestsFrom: { type: 'string' },
              testsExtensionName: { type: 'string' },
              yaxunitExtensionName: { type: 'string' },
              installYaxunit: { type: 'boolean' },
              yaxunitCfePath: { type: 'string' },
              checkExtensions: { type: 'boolean' },
              fixExtensionFlags: { type: 'boolean' },
              extensionFlagsVia: { type: 'string', enum: ['auto', 'com'] },
              timeoutSec: { type: 'number' },
            },
          },
          execute: async (args, execCtx) => {
            const sid = String(execCtx?.sessionId || execCtx?.agent?.session?.id || 'default');
            const { ui, effStandsPath } = await routes._resolveInstallPaths();
            const standsReg = await readStandsRegistry(effStandsPath);
            const gb = normalizeGitBuildConfig(ui.gitBuild || {});
            const activeRepo = gb.repos.find((r) => r.id === gb.activeRepoId) || gb.repos[0] || null;
            const wantedStandId = String(
              args?.standId
              || (ui.deliveryMode === 'git_build' ? activeRepo?.targetStandId : '')
              || standsReg.default
              || '',
            ).trim();
            const rawStand = wantedStandId ? standsReg.stands?.[wantedStandId] : null;
            if (!rawStand) {
              return { ok: false, phase: 'stand', error: `Тестовый стенд «${wantedStandId || '(не задан)'}» не найден в stands.json.` };
            }
            const stand = {
              id: wantedStandId,
              name: rawStand.name || wantedStandId,
              ...rawStand,
              filePath: rawStand.file_path || rawStand.filePath || '',
              authMode: rawStand.auth_mode === 'windows' ? 'os' : (rawStand.authMode || '1c'),
            };
            const pwdEnv = String(stand.password_env || '').trim();
            const password = pwdEnv ? String(process.env[pwdEnv] || '') : '';
            const platforms = await detectInstalledPlatforms(routes._programRoots);
            const exePath = resolvePreferred1cExecutable(platforms, {
              preferredVersion: stand.platform || ui.preferredPlatformVersion || '',
              stand,
              explicitExe: stand.platform ? '' : (ui.platformExe || ''),
            });
            const { isBaseA, isBaseB } = classifyStandCrRoles(stand, ui.cr, standsReg);
            const res = await runYaxunitTests({
              exePath,
              stand,
              password,
              isBaseA,
              isBaseB,
              extensions: args?.extensions,
              modules: args?.modules,
              tests: args?.tests,
              tags: args?.tags,
              loadTestsFrom: args?.loadTestsFrom || '',
              testsExtensionName: args?.testsExtensionName || '',
              yaxunitExtensionName: args?.yaxunitExtensionName || undefined,
              installYaxunit: Boolean(args?.installYaxunit),
              yaxunitCfePath: args?.yaxunitCfePath || '',
              checkExtensions: args?.checkExtensions !== false,
              fixExtensionFlags: Boolean(args?.fixExtensionFlags),
              extensionFlagsVia: args?.extensionFlagsVia || 'auto',
              timeoutSec: args?.timeoutSec,
            });
            const ev = evaluateToolEvidence('onec_run_tests', args || {}, res, {
              sessionCwd: String(execCtx?.cwd || execCtx?.agent?.cwd || getPathResolveState().workspaceRoot || ''),
            });
            if (ev) routes._ledger.recordCheck(sid, ev);
            return res;
          },
        },
        {
          name: 'onec_run_vanessa',
          description: 'Run Vanessa Automation BDD (.feature) scenarios on a dev/test 1C infobase (opt-in via guards.vanessaTestsEnabled=true), checking conf.cfg DisableUnsafeActionProtection and recording JUnit results into EvidenceLedger.',
          inputSchema: {
            type: 'object',
            properties: {
              standId: { type: 'string' },
              featuresDir: { type: 'string' },
              tags: { type: 'array', items: { type: 'string' } },
              excludeTags: { type: 'array', items: { type: 'string' } },
              scenarios: { type: 'array', items: { type: 'string' } },
              installVanessaExtension: { type: 'boolean' },
              vanessaExtensionName: { type: 'string' },
              requireVanessaExtension: { type: 'boolean' },
              vanessaEpfPath: { type: 'string' },
              vanessaExtensionCfePath: { type: 'string' },
              testClientPort: { type: 'number' },
              timeoutSec: { type: 'number' },
            },
          },
          execute: async (args, execCtx) => {
            const sid = String(execCtx?.sessionId || execCtx?.agent?.session?.id || 'default');
            const { ui, effStandsPath } = await routes._resolveInstallPaths();
            const guards = normalizeGuardsConfig(ui.guards || {});
            if (!guards.vanessaTestsEnabled) {
              return {
                ok: false,
                code: 'VANESSA_DISABLED',
                error: 'Запуск Vanessa Automation отключён по умолчанию (guards.vanessaTestsEnabled=false).',
                hint: 'Включите через onec_kit_configure(action="set_guards", vanessaTestsEnabled=true).',
              };
            }
            const standsReg = await readStandsRegistry(effStandsPath);
            const gb = normalizeGitBuildConfig(ui.gitBuild || {});
            const activeRepo = gb.repos.find((r) => r.id === gb.activeRepoId) || gb.repos[0] || null;
            const wantedStandId = String(
              args?.standId
              || (ui.deliveryMode === 'git_build' ? activeRepo?.targetStandId : '')
              || standsReg.default
              || '',
            ).trim();
            const rawStand = wantedStandId ? standsReg.stands?.[wantedStandId] : null;
            if (!rawStand) {
              return { ok: false, phase: 'stand', error: `Тестовый стенд «${wantedStandId || '(не задан)'}» не найден в stands.json.` };
            }
            const stand = {
              id: wantedStandId,
              name: rawStand.name || wantedStandId,
              ...rawStand,
              filePath: rawStand.file_path || rawStand.filePath || '',
              authMode: rawStand.auth_mode === 'windows' ? 'os' : (rawStand.authMode || '1c'),
            };
            const pwdEnv = String(stand.password_env || '').trim();
            const password = pwdEnv ? String(process.env[pwdEnv] || '') : '';
            const platforms = await detectInstalledPlatforms(routes._programRoots);
            const exePath = resolvePreferred1cExecutable(platforms, {
              preferredVersion: stand.platform || ui.preferredPlatformVersion || '',
              stand,
              explicitExe: stand.platform ? '' : (ui.platformExe || ''),
            });
            const vaCfg = normalizeVanessaConfig(ui.vanessa || {});
            const featuresDir = resolveFeaturesDir({
              argDir: args?.featuresDir || '',
              settingDir: vaCfg.vanessaFeaturesDir,
              projectRoot: String(execCtx?.cwd || ui.projectRoot || cachedWsRoot || ''),
            });
            const confPath = resolveDefault1cClientConfPath(exePath ? dirname(exePath) : (platforms[0]?.path || ''));
            const unsafeActionConf = inspect1cClientConfCfg(confPath);

            const { isBaseA, isBaseB } = classifyStandCrRoles(stand, ui.cr, standsReg);
            const res = await runVanessaTests({
              exePath,
              stand,
              password,
              isBaseA,
              isBaseB,
              featuresDir,
              tags: args?.tags,
              excludeTags: args?.excludeTags,
              scenarios: args?.scenarios,
              installVanessaExtension: Boolean(args?.installVanessaExtension),
              vanessaExtensionName: args?.vanessaExtensionName || vaCfg.vanessaExtensionName,
              requireVanessaExtension: args?.requireVanessaExtension !== false,
              epf: {
                argPath: args?.vanessaEpfPath || '',
                settingPath: vaCfg.vanessaEpfPath,
                settingUrl: vaCfg.vanessaEpfUrl,
                settingSha256: vaCfg.vanessaEpfSha256,
              },
              cfe: {
                argPath: args?.vanessaExtensionCfePath || '',
                settingPath: vaCfg.vanessaExtensionCfePath,
                settingUrl: vaCfg.vanessaExtensionCfeUrl,
                settingSha256: vaCfg.vanessaExtensionCfeSha256,
              },
              testClientPort: args?.testClientPort || vaCfg.vanessaTestClientPort,
              timeoutSec: args?.timeoutSec,
              unsafeActionConf,
            });
            const ev = evaluateToolEvidence('onec_run_vanessa', args || {}, res, {
              sessionCwd: String(execCtx?.cwd || execCtx?.agent?.cwd || getPathResolveState().workspaceRoot || ''),
            });
            if (ev) routes._ledger.recordCheck(sid, ev);
            return res;
          },
        },
      ];

      let managedDisposers = [];
      let managedActive = false;

      const syncManagedTools = () => {
        const sc = normalizeScopeConfig(cachedUi.scope || {});
        const shouldBeActive = sc.onecContextMode !== 'off' && sc.onecToolsEnabled !== false;
        if (shouldBeActive && !managedActive) {
          managedDisposers = managedToolSpecs.map((spec) => regTool(spec)).filter((d) => typeof d === 'function');
          managedActive = true;
        } else if (!shouldBeActive && managedActive) {
          while (managedDisposers.length > 0) {
            const d = managedDisposers.pop();
            try { d?.(); } catch { /* ignore */ }
          }
          managedActive = false;
        }
      };

      syncManagedTools();
      const unsubScope = routes._onScopeChanged((nextScope) => {
        if (nextScope && typeof nextScope === 'object') {
          cachedUi = { ...cachedUi, scope: normalizeScopeConfig(nextScope) };
        }
        syncManagedTools();
      });
      const unsubMut = routes._onStateMutated(() => { void refreshCached().then(() => syncManagedTools()); });
      tCtx.effect(() => () => {
        unsubScope();
        unsubMut();
        while (managedDisposers.length > 0) {
          const d = managedDisposers.pop();
          try { d?.(); } catch { /* ignore */ }
        }
        managedActive = false;
      });
    });

    ctx.inject(['commands'], (cCtx) => {
      if (!cCtx?.commands?.register) return;
      const regCmd = ({ name: cmdName, description, hint = '', handler }) => {
        try {
          const def = {
            name: cmdName,
            description,
            ...(hint ? { input: { hint } } : {}),
            handler,
            execute: handler,
          };
          const d = cCtx.commands.register(def);
          if (typeof d === 'function') cCtx.effect(() => d);
        } catch {
          // ignore unsupported command
        }
      };

      // 1. /help-1c [тема]
      regCmd({
        name: 'help-1c',
        description: 'Диагностика среды 1C AI Kit (без секретов)',
        hint: '[тема: summary|stands|cr|mcp|skills]',
        handler: async (c) => {
          const topic = extractCommandArgString(c, 'help-1c').split(/\s+/)[0] || 'summary';
          const sid = getCommandSessionId(c);
          const diag = await buildKitHelpPayload(['stands', 'cr', 'mcp', 'skills', 'full'].includes(topic) ? topic : 'summary');
          const connected = await inspectConnectedState({
            dshProfileDir: routes._dshProfileDir,
            globalSkillsDir: routes._globalSkillsDir,
            bslExe: cachedUi.bslExe || '',
            installBaseDir: cachedUi.installBaseDir || routes._defaultInstallBase || '',
          });
          const cat = guardsHandle.inspectCatalog();
          const toggles = routes._getPublicSessionToggles();
          const piiStats = piiHandle.getSessionStats(sid);
          const missing = [];
          if (!cachedWsRoot) missing.push('не подключён workspace конфигурации 1С');
          if ((cachedLiteState.platform_help || []).length === 0) missing.push('нет справки платформы (.hbk)');
          if (!connected.bslServer?.installed) missing.push('не установлен bsl-analyzer');
          const readyMcp = (connected.mcpServers || []).filter((s) => s.status === 'ready').map((s) => s.name);

          const md = [
            `### 1C AI Kit v${PLUGIN_VERSION} — диагностика среды`,
            `- **Workspace:** \`${cachedLiteState.active || '—'}\` (${cachedWsRoot || 'не задан'})`,
            `- **Платформа / .hbk:** ${diag.preferredPlatform || '—'} · .hbk: ${(cachedLiteState.platform_help || []).length}`,
            `- **MCP готовы:** ${readyMcp.length ? readyMcp.join(', ') : 'нет настроенных'} · **BSL:** ${connected.bslServer?.installed ? `${connected.bslServer.engine}${connected.bslServer.version ? ` v${connected.bslServer.version}` : ''}` : 'не установлен'}`,
            `- **Dynamic Rules:** встроенных ${cat.builtinCount}, проектных ${cat.customCount}`,
            `- **Режим 1С (scope):** \`${normalizeScopeConfig(cachedUi.scope).onecContextMode}\` · **Тумблеры сессии:** Rust BSL=${toggles.rustBslEnabled ? 'ON' : 'OFF'}, ExtLint=${toggles.externalLintEnabled ? 'ON' : 'OFF'}`,
            `- **Гварды:** BOM/CRLF=${diag.guards?.bomCrlf ? 'ON' : 'OFF'}, Search=${diag.guards?.searchGuard ? 'ON' : 'OFF'}, Support=${diag.guards?.supportGuard ? 'ON' : 'OFF'}, Pre-write BSL=${diag.guards?.rejectInvalidBsl ? 'ON' : 'OFF'}, PII=${diag.guards?.piiFilterEnabled ? 'ON' : 'OFF'} (масок: ${piiStats?.totalMasked || 0}), CR=${diag.guards?.crRepoEnabled ? 'ON' : 'OFF'}`,
            `- **Стенды:** ${Object.keys(cachedStands.stands || {}).length} (по умолчанию: \`${cachedStands.default || '—'}\`) · **CR-профиль:** \`${normalizeCrState(cachedUi.cr).activeProfileId || '—'}\``,
            ...(missing.length ? [`- **Чего не хватает:** ${missing.join('; ')}.`] : ['- **Статус:** все ключевые компоненты подключены.']),
          ].join('\n');
          return { kind: 'info', text: md };
        },
      });

      // 2. /receipt [html] [junit1.xml ...]
      regCmd({
        name: 'receipt',
        description: 'Сформировать акт приёмки текущей сессии (с JUnit и HTML)',
        hint: '[html] [path/to/junit.xml ...]',
        handler: async (c) => {
          const rawArg = extractCommandArgString(c, 'receipt');
          const tokens = rawArg ? rawArg.split(/\s+/).filter(Boolean) : [];
          const wantHtml = tokens.length === 0 || tokens.some((t) => t.toLowerCase() === 'html');
          const junitPaths = tokens
            .filter((t) => t.toLowerCase() !== 'html')
            .map((t) => resolveToolPath(t, { execCtx: { cwd: c?.agent?.cwd || '' }, state: { workspaceRoot: cachedWsRoot, projectRoot: cachedUi.projectRoot || '' } }).path);

          const sid = getCommandSessionId(c);
          const snap = routes._ledger.buildSnapshot(sid, { junitPaths, fallbackLatest: true });
          let htmlNote = '';
          if (wantHtml) {
            const outDir = join(cachedUi.installBaseDir || routes._defaultInstallBase || dirname(routes._kitUiStatePath), 'receipts');
            const written = writeEvidenceReceiptHtml(snap, outDir);
            htmlNote = `\n- **HTML-акт:** \`${written.path}\``;
          }
          const s = snap.summary || {};
          const text = [
            `### Акт приёмки сессии \`${snap.sessionId}\` — **${snap.overallStatus}**`,
            `- **Файлов изменено:** ${s.filesCount ?? 0} (устаревших STALE: ${s.staleFilesCount ?? 0})`,
            `- **Проверок:** ${s.checksCount ?? 0} (прошло: ${s.checksPassed ?? 0}, ошибок: ${s.checksFailed ?? 0})`,
            `- **JUnit:** наборов ${s.junitSuitesCount ?? 0}, тестов ${s.junitTotal ?? 0}, упало ${s.junitFailed ?? 0}${htmlNote}`,
          ].join('\n');
          return { kind: snap.overallStatus === 'FAILED' ? 'info' : 'success', text };
        },
      });

      // 3. /opsx-propose <KEY> <название>
      regCmd({
        name: 'opsx-propose',
        description: 'Создать каркас спецификации OpenSpec (openspec/changes/<KEY>-<slug>/)',
        hint: '<KEY> <название задачи>',
        handler: async (c) => {
          const rawArg = extractCommandArgString(c, 'opsx-propose');
          const parts = rawArg.split(/\s+/).filter(Boolean);
          if (parts.length < 2) {
            return {
              kind: 'info',
              text: 'Использование: `/opsx-propose <KEY> <название задачи>`\nПример: `/opsx-propose TASK-101 Контроль остатков при проведении`',
            };
          }
          const rawKey = parts[0].replace(/[^A-Za-z0-9_-]/g, '');
          if (!rawKey) {
            return { kind: 'error', text: 'Некорректный ключ задачи (допустимы латинские буквы, цифры, `-` и `_`).' };
          }
          const title = parts.slice(1).join(' ').trim();
          const slug = `${rawKey}-${slugifyOpenspecTitle(title)}`;
          const baseRoot = resolve(String(c?.agent?.cwd || cachedUi.projectRoot || cachedWsRoot || process.cwd()));
          const changeDir = join(baseRoot, 'openspec', 'changes', slug);

          const files = [
            {
              rel: 'proposal.md',
              body: `# ${rawKey}: ${title}\n\n## Проблема и цель\n\n- Контекст задачи:\n- Ожидаемый результат:\n\n## Границы изменений (Scope)\n\n- Входит:\n- Не входит:\n`,
            },
            {
              rel: join('specs', 'spec.md'),
              body: `# Спецификация ${rawKey}: ${title}\n\n## Затрагиваемые объекты 1С\n\n- (заполнить после проверки через \`onec_lite\`)\n\n## Критерии приёмки\n\n- [ ] Сценарий 1\n`,
            },
            {
              rel: 'design.md',
              body: `# Проектное решение ${rawKey}: ${title}\n\n## Архитектура и модель данных\n\n## Риски и обратная совместимость\n`,
            },
            {
              rel: 'tasks.md',
              body: `# Задачи реализации ${rawKey}: ${title}\n\n- [ ] 1. Анализ метаданных и перехватов\n- [ ] 2. Реализация изменений\n- [ ] 3. Проверка BSL (\`onec_check_bsl\`) и тесты\n`,
            },
          ];

          const created = [];
          const kept = [];
          for (const f of files) {
            const full = join(changeDir, f.rel);
            if (writeIfAbsent(full, f.body)) created.push(f.rel);
            else kept.push(f.rel);
          }
          return {
            kind: 'success',
            text: `OpenSpec каркас готов: \`${changeDir}\`\n- Создано: ${created.join(', ') || '—'}${kept.length ? `\n- Уже существовали (сохранены): ${kept.join(', ')}` : ''}`,
          };
        },
      });

      // 4. /pii [on|off|status]
      regCmd({
        name: 'pii',
        description: 'Управление локальным фильтром РФ ПДн (on|off|status)',
        hint: '[on|off|status]',
        handler: async (c) => {
          const arg = extractCommandArgString(c, 'pii').split(/\s+/)[0]?.toLowerCase() || 'status';
          const sid = getCommandSessionId(c);
          if (arg === 'on' || arg === 'off') {
            const nextVal = arg === 'on';
            await updateUiState(routes._kitUiStatePath, { guards: { piiFilterEnabled: nextVal } });
            await refreshCached();
            routes._notifyStateMutated();
            return {
              kind: 'success',
              text: `PII Guard (локальный фильтр ПДн): **${nextVal ? 'ON' : 'OFF'}** (сохранено в kit-ui-state.json).`,
            };
          }
          if (arg !== 'status') {
            return { kind: 'error', text: `Неизвестный аргумент "${arg}". Используйте: /pii [on|off|status]` };
          }
          const enabled = normalizeGuardsConfig(cachedUi.guards || {}).piiFilterEnabled;
          const stats = piiHandle.getSessionStats(sid);
          return {
            kind: 'info',
            text: `PII Guard: **${enabled ? 'ON' : 'OFF'}** · сессия \`${sid}\` · замаскировано токенов: ${stats?.totalMasked || 0}`,
          };
        },
      });

      // 5. /bsl-guard [on|off|status]
      regCmd({
        name: 'bsl-guard',
        description: 'Управление pre-write BSL проверкой rejectInvalidBsl (on|off|status)',
        hint: '[on|off|status]',
        handler: async (c) => {
          const arg = extractCommandArgString(c, 'bsl-guard').split(/\s+/)[0]?.toLowerCase() || 'status';
          if (arg === 'on' || arg === 'off') {
            const nextVal = arg === 'on';
            await updateUiState(routes._kitUiStatePath, { guards: { rejectInvalidBsl: nextVal } });
            await refreshCached();
            routes._notifyStateMutated();
            return {
              kind: 'success',
              text: `Pre-write BSL guard (rejectInvalidBsl): **${nextVal ? 'ON' : 'OFF'}** (сохранено в kit-ui-state.json).`,
            };
          }
          if (arg !== 'status') {
            return { kind: 'error', text: `Неизвестный аргумент "${arg}". Используйте: /bsl-guard [on|off|status]` };
          }
          const enabled = normalizeGuardsConfig(cachedUi.guards || {}).rejectInvalidBsl;
          const toggles = routes._getPublicSessionToggles();
          return {
            kind: 'info',
            text: `Pre-write BSL guard (rejectInvalidBsl): **${enabled ? 'ON' : 'OFF'}** · сессионный Rust BSL: **${toggles.rustBslEnabled ? 'ON' : 'OFF'}**`,
          };
        },
      });

      // 6. /1c-mode [always|auto|preset_only|off | session on|off|auto | status]
      regCmd({
        name: '1c-mode',
        description: 'Изоляция 1С-контекста (глобально и для текущей сессии)',
        hint: '[always|auto|preset_only|off | session on|off|auto | status]',
        handler: async (c) => {
          const raw = extractCommandArgString(c, '1c-mode');
          const parts = raw ? raw.split(/\s+/).filter(Boolean) : [];
          const first = (parts[0] || 'status').toLowerCase();
          const sid = getCommandSessionId(c);

          if (first === 'session') {
            const modeVal = (parts[1] || 'auto').toLowerCase();
            if (!['on', 'off', 'auto'].includes(modeVal)) {
              return { kind: 'error', text: 'Используйте: `/1c-mode session on|off|auto`' };
            }
            const nextOv = routes._setSessionScopeOverride(sid, modeVal === 'auto' ? null : modeVal);
            return {
              kind: 'success',
              text: `Переопределение 1С-контекста для сессии \`${sid}\`: **${nextOv || 'auto'}**.`,
            };
          }

          if (['always', 'auto', 'preset_only', 'off'].includes(first)) {
            const updated = await updateUiState(routes._kitUiStatePath, { scope: { onecContextMode: first } });
            await refreshCached();
            routes._notifyStateMutated();
            routes._notifyScopeChanged(updated.scope);
            return {
              kind: 'success',
              text: `Глобальный режим 1С-контекста (onecContextMode): **${first}**.`,
            };
          }

          if (first !== 'status') {
            return { kind: 'error', text: `Неизвестный режим "${first}". Допустимы: always, auto, preset_only, off, session on|off|auto, status.` };
          }

          const res = routes._resolveOnecSessionContext({
            sessionId: sid,
            cwd: String(c?.agent?.cwd || ''),
            agent: c?.agent || null,
            uiState: cachedUi,
            liteState: cachedLiteState,
          });
          return {
            kind: 'info',
            text: `1С-контекст: **${res.active ? 'АКТИВЕН' : 'ВЫКЛЮЧЕН'}** (глобально: \`${res.mode}\`, сессия \`${sid}\`: \`${res.override || 'auto'}\`, причина: \`${res.reason}\`).`,
          };
        },
      });

      // 7. /cr-profile [list | <id|name> | status [id]]
      regCmd({
        name: 'cr-profile',
        description: 'Просмотр и переключение профилей Хранилища 1С (CR Server)',
        hint: '[list | <id|name> | status [id]]',
        handler: async (c) => {
          const raw = extractCommandArgString(c, 'cr-profile');
          const parts = raw ? raw.split(/\s+/).filter(Boolean) : [];
          const first = (parts[0] || 'list').toLowerCase();
          const ui = await readUiState(routes._kitUiStatePath);
          const cr = normalizeCrState(ui.cr || {});

          if (first === 'list') {
            if (cr.profiles.length === 0) {
              return { kind: 'info', text: 'Профили Хранилища 1С (CR) не настроены. Добавьте профиль в окне «1C AI Kit» или через `onec_kit_configure(action: "upsert_cr_profile")`.' };
            }
            const lines = cr.profiles.map((p) => {
              const mark = p.id === cr.activeProfileId ? '★' : '•';
              const addr = p.repoHost && p.repoName ? `tcp://${p.repoHost}:${p.repoPort}/${p.repoName}` : (p.repoName || '—');
              return `${mark} \`${p.id}\` — **${p.name}** (${addr})`;
            });
            return { kind: 'info', text: `### Профили Хранилища 1С\n${lines.join('\n')}` };
          }

          if (first === 'status') {
            const targetId = parts[1] || cr.activeProfileId || '';
            const st = await routes._startOrRunCrOperation({
              args: { operation: 'status', ...(targetId ? { profileId: targetId } : {}) },
            });
            if (!st?.ok) {
              return { kind: 'info', text: `CR status: ${st?.error || 'профиль не настроен'}` };
            }
            const issuesTxt = (st.issues || []).length ? `\n- **Замечания:** ${st.issues.join('; ')}` : '';
            return {
              kind: 'info',
              text: `### CR-профиль \`${st.profile?.id || targetId || 'legacy'}\` (${st.ready ? 'готов' : 'требует настройки'})\n- **ХР:** ${st.crRepo?.repoAddress || '—'}\n- **XML-папка:** ${st.sandbox?.workspaceDir || '—'} (ветка: ${st.sandbox?.currentBranch || '—'})${issuesTxt}`,
            };
          }

          try {
            const switched = await switchCrProfile(routes._kitUiStatePath, raw);
            await refreshCached();
            routes._notifyStateMutated();
            return {
              kind: 'success',
              text: `Активный CR-профиль переключён на \`${switched.profile.id}\` (**${switched.profile.name}**).`,
            };
          } catch (err) {
            return { kind: 'error', text: String(err?.message ?? err) };
          }
        },
      });
    });
  }
}
