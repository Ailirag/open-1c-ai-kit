# Архитектура `open-1c-ai-kit`

`open-1c-ai-kit` — лёгкий Zero-Docker комплект для разработки на 1С:Предприятие 8 с участием ИИ-агентов (DSH, Codex, Antigravity) по принципу **Human-in-the-Loop**: агент быстро исследует метаданные, пишет код, проверяет его через локальные MCP-инструменты и передаёт чистый diff разработчику.

## Единый контракт MCP-серверов

Во всех клиентах (DSH `cordis.patch.yml`, Codex `config.toml`, Antigravity `mcp_config.json`) используются единые идентификаторы серверов (валидные без кавычек в TOML, JSON и YAML):

| Идентификатор | Транспорт | Пакет / команда | Назначение |
|---|---|---|---|
| `onec_lite` | `stdio` или `streamable-http` (`shared_http`) | `onec-lite` (из `Ailirag/onec-vecgraph`, `ONEC_LITE_PROFILE=full`) | Навигация по XML/EDT и расширениям, граф вызовов, перехваты, индексы, справка `.hbk` (в каждом workspace), FTS5. Для `shared_http` секрет передаётся только через имя env-переменной (`--onec-lite-token-env`). |
| `onec_bsl` | `stdio` | `onec-bsl-mcp` (`mcp/onec-bsl-mcp`) | Проверка модулей и сниппетов (`bsl_check_diff`, `bsl_check_snippet`, `bsl_scan_overrides`) через нативный Rust `bsl-analyzer` (без Java, с full-config scan guard и UNC-staging) или Java BSL LS. |
| `onec_stand` | `stdio` | `onec-stand-mcp` (`mcp/onec-stand-mcp`) | Выполнение запросов и BSL-сниппетов на тестовом стенде через `stand-exec.cfe` (`rollback=true` по умолчанию), хвост ЖР. |

## Границы ответственности

1. **Исследование и навигация:** `onec_lite` (вместо полного обхода файлов через `rg`).
2. **Мутации XML (объекты, формы, СКД, роли, CFE):** 81 скилл `cc-1c-skills` с группировкой по ролям (`inspect`, `author`, `db-ops`, `web-ops`) и встроенными clean-room safety-гвардами.
3. **Быстрая проверка кода (5–15 сек):** `onec_check_bsl` / `onec_bsl` (`bsl_check_diff`, `bsl_check_snippet`, `bsl_scan_overrides`) с защитой от сканирования полной конфигурации и сессионными переключателями `sessionToggles`.
4. **Двухбазовая CR-песочница:** `База А (ХР, read-only) ↔ локальный Git XML ↔ База Б (ibcmd/1cv8)` с поддержкой CF + CFE, параллельных слотов `slots[]`, фоновых задач (`cr-job-tracker.js`), декодированием CP866 и tree-kill при отмене.
5. **Рантайм-защиты и изоляция 1С/не-1С:** Dynamic Rule Injector (9 встроенных правил с YAML frontmatter + `.dsh/rules`, `.claude/rules`, `_context/rules`), `UNIVERSAL_1C_SYNTAX_POLICY` в системном промпте, 1C/non-1C Scope Isolation (`auto | always | preset_only | off` + per-session override), UTF-8 BOM + CRLF, Search Guard, Support Guard, fail-closed PII Guard (`/pii`).
6. **Визуальная приёмка UI и финальный коммит/MR:** разработчик 1С в Конфигураторе / тонком клиенте + HTML-акт приёмки (`/receipt`).

## Конфигурация проекта, обновления и переменные окружения

- **UI-плагин DSH (`@open-1c-ai/dsh-kit-manager` v0.5.0):** Workspace Cockpit v3.1 (3 вкладки «Рабочая зона», «Команда и правила», «Среда и обновления» + Slide-over Drawers + `KitErrorBoundary` + Light/Dark палитра + пауза поллеров при скрытой вкладке), отказоустойчивое JSON-хранилище (`#writeChain`, случайные `.tmp`, бэкап `.corrupt-*`), автодедупликация стендов, `ChatKitChip` с 1C-mode свитчером и быстрыми CR-действиями, `AutoSyncScheduler` и 6-ступенчатый Pre-Publish Gate (`verify-plugin-release.mjs`).
- **Скиллы и правила:** 27 clean-room скиллов в `kit/skills/` (с `guides/` и офлайн `docx-engine.js`) + 9 правил с YAML frontmatter в `kit/rules/`, валидируются регрессионным набором `scripts/ci/skill-eval.mjs`.
- **Установщики:** `bootstrap.ps1` (включая zero-admin PortableGit fallback на Windows) и `scripts/install.ps1` (очистка битого кэша `pnpm dlx`, опциональный `-RdsMode` для терминальных серверов, поддержка `deps.local.json` / `ONEC_AI_TOOLS_MIRROR_URL`).
- **Переменные окружения:**
  - `ONEC_LITE_WORKSPACE` / `ONEC_LITE_ROOT` / `ONEC_LITE_STATE` / `ONEC_LITE_PROFILE` (`full` по умолчанию).
  - `ONEC_BSL_EXE` / `ONEC_BSL_ANALYZER_EXE` / `ONEC_BSL_MIRROR_URL` / `ONEC_BSL_JAR` / `ONEC_BSL_HEAP_MB`.
  - `ONEC_STAND_URL`, `ONEC_STAND_ROLE` (`dev` или `test`), `ONEC_STAND_USER`, `ONEC_STAND_PASSWORD`, `ONEC_STAND_ALLOW_WRITE` (`false` по умолчанию).
  - `ONEC_CR_REPO_PASSWORD`, `ONEC_CR_BASE_A_PASSWORD`, `ONEC_CR_BASE_B_PASSWORD` (пароли CR-профилей задаются только именами env-переменных).
