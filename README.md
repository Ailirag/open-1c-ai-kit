# open-1c-ai-kit

[![CI](https://img.shields.io/github/actions/workflow/status/Ailirag/open-1c-ai-kit/ci.yml?branch=main&label=CI)](https://github.com/Ailirag/open-1c-ai-kit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Ailirag/open-1c-ai-kit?color=blue)](https://github.com/Ailirag/open-1c-ai-kit/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![1C:Enterprise](https://img.shields.io/badge/1C%3AEnterprise-8.3%20%7C%20BSL-ffcc00)](https://github.com/Ailirag/open-1c-ai-kit)
[![Zero-Docker](https://img.shields.io/badge/Runtime-Zero--Docker%20%7C%20No%20Admin-0ea5e9)](#быстрый-старт-1-минута)

**Открытый Zero-Docker комплект для AI-разработки на платформе «1С:Предприятие 8» (BSL / XML / EDT / CFE).**
Объединяет локальные MCP-серверы, рантайм-защиты, двухбазовую песочницу Хранилища 1С, 9 динамических правил и **27 ролевых скиллов** для **DeepSeek Harness (DSH)**, **OpenAI Codex** и **Antigravity**.

> *Open-source Zero-Docker AI engineering toolkit for **1C:Enterprise 8 / BSL**: native Rust BSL linter MCP, safe rollback-by-default 1C stand MCP, two-base 1C Repository (CR Server) sandbox, runtime guards, PII filter, Dynamic Rule Injector, 27 role skills, and a Workspace Cockpit UI plugin for DeepSeek Harness.*

---

## Зачем этот проект 1С-разработчикам

Обычные ИИ-агенты при работе с 1С быстро упираются в одни и те же проблемы: сжигают контекст обходом 10 000 XML-файлов, выдумывают несуществующие реквизиты и сигнатуры методов платформы, ломают кодировку BOM/CRLF, правят объекты на замке в `ParentConfigurations.bin` или рискуют повредить рабочую базу.

**`open-1c-ai-kit` решает это системно по принципу Human-in-the-Loop:**

- **Без Docker, без прав администратора и без Java по умолчанию** — нативный Rust `bsl-analyzer`, локальный `onec-lite` (FTS5 + граф вызовов + справка `.hbk`), автоустановка `PortableGit` на Windows, опциональный `-RdsMode` для терминальных ферм.
- **Правдивая проверка кода за секунды** — diff-only анализ BSL, проверка отдельных сниппетов и текстов запросов (`bsl_check_snippet`), детектор конфликтов расширений (`&Вместо` / `&Перед` / `&После` / `&ИзменениеИКонтроль`), защита от случайного сканирования всей конфигурации (`full-config scan guard`) и корректная работа с UNC-путями.
- **Безопасная работа с Хранилищем 1С и стендами** — двухбазовый контур `База А (ХР) ↔ Git XML ↔ База Б (ibcmd / 1cv8)` для основной конфигурации и расширений (CF + CFE), 3-way merge без автокоммита в ХР, защита от зависания модальных окон `1cv8` и декодирование Windows CP866.
- **Рантайм-защиты и изоляция 1С / не-1С** — 8 автоматических охранников в DSH, fail-closed фильтр российских ПДн (СНИЛС, ИНН, паспорт, карта, телефон, ФИО) и мгновенное переключение 1С-контекста прямо из чата (`/1c-mode`), чтобы плагин не мешал в не-1С проектах.
- **Проверенные знания для всей команды** — 6 ролей, 27 скиллов с инженерными руководствами `guides/` (YAxUnit, BDD, проектирование метаданных, GAP-анализ, архитектурное ревью, код-ревью, офлайн-заполнение Word-шаблонов) + автоматическая интеграция с 81 скиллом [`cc-1c-skills`](https://github.com/Nikolay-Shirokov/cc-1c-skills).

---

## Архитектура

```mermaid
flowchart LR
    Agent["ИИ-агент<br/>DSH / Codex / Antigravity"] --> Guards["Рантайм-защиты & Dynamic Rules<br/>BOM/CRLF · Support · Loop · PII · 1C Scope"]
    Guards --> Lite["MCP onec_lite<br/>XML/EDT · граф вызовов · .hbk · FTS5"]
    Guards --> Bsl["MCP onec_bsl<br/>Rust bsl-analyzer · diff · snippets · overrides"]
    Guards --> Stand["MCP onec_stand<br/>stand-exec.cfe · rollback=true · ЖР"]
    Guards --> CR["CR-песочница 1С<br/>База А (ХР) ↔ Git XML ↔ База Б (ibcmd/1cv8)"]
    CR --> Human["Разработчик 1С<br/>Конфигуратор · /receipt · коммит в ХР"]
```

---

## Быстрый старт (1 минута)

### Вариант 1 — Windows / DeepSeek Harness (1 строка, без прав администратора)

```powershell
irm https://raw.githubusercontent.com/Ailirag/open-1c-ai-kit/main/bootstrap.ps1 | iex
```

Или скачайте репозиторий и запустите `install-dsh.cmd` двойным кликом. Если в системе нет `git`, `bootstrap.ps1` автоматически установит `PortableGit` в пользовательский профиль без прав администратора.

### Вариант 2 — CLI-установка под DSH, Codex и Antigravity

```powershell
# 1. Установить MCP-серверы (onec-bsl-mcp, onec-stand-mcp, onec-lite) и cc-1c-skills
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 -Command mcp-setup

# 2. Инициализировать проект, роли и клиентов (для терминальных ферм RDS добавьте -RdsMode)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 `
  -Command init -Clients "dsh,codex,antigravity" -Roles "developer,reviewer" `
  -ProjectRoot "D:\path\to\1c-repo" -ApplyDshPatch -InstallDshPlugin -GlobalSkills

# 3. Проверить готовность среды, платформы 1С и наличие обновлений
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 -Command doctor -CheckUpdates

# 4. Обновить весь стек одной командой
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 -Command update -ProjectRoot "D:\path\to\1c-repo" -GlobalSkills
```

---

## Что внутри комплекта

### 1. Три MCP-сервера с единым контрактом

| MCP-сервер | Транспорт | Назначение | Ключевые возможности |
|---|---|---|---|
| **`onec_lite`** | `stdio` или `streamable-http` | Навигация по XML/EDT, графу вызовов и справке платформы | Автоподключение `.hbk` на каждый workspace, FTS5-поиск, перехваты расширений, `ONEC_LITE_PROFILE=full` по умолчанию |
| **`onec_bsl`** | `stdio` | Быстрая статическая проверка `.bsl`/`.os` и запросов | Нативный Rust `bsl-analyzer` (без Java, fallback на BSL LS), `bsl_check_diff`, `bsl_check_snippet`, `bsl_scan_overrides`, **full-config scan guard**, UNC-staging |
| **`onec_stand`** | `stdio` | Безопасная проверка логики на данных dev/test стенда | `stand_query`, `stand_exec_bsl` (`rollback=true` по умолчанию), `stand_eventlog_tail`, комплектное расширение `stand-exec.cfe` |

### 2. UI-плагин Workspace Cockpit для DeepSeek Harness (`@open-1c-ai/dsh-kit-manager` v0.5.1)

- **Нативные пресеты 6 ролей в DSH (`ctx.agentPresets`) и карта инструментов:** автоматическая регистрация ролевых пресетов `open-1c-business-analyst`..`open-1c-qa` с авторским системным промптом, `UNIVERSAL_1C_SYNTAX_POLICY` и матрицей инструментов (`@deepseek-ai/dsh-persona`), плюс единая карта всех 9 инструментов `onec_*` и MCP в `ctx.systemPrompt.context` (при `onecContextMode === 'off'` пресеты аккуратно снимаются). Для **Codex** и **Antigravity** выбранные ролевые промпты и матрица инструментов идемпотентно записываются в проектный `AGENTS.md`.
- **3 вкладки + Slide-over Drawers:** «Рабочая зона» (проекты, стенды, Хранилище 1С), «Команда и правила» (роли, правила проекта, экспорт/импорт `team-preset.json` без секретов), «Среда и обновления» (платформы 1С, анализаторы, гварды, `conf.cfg`, автосинхронизация).
- **Устойчивый UI:** `KitErrorBoundary` на все слоты (включая компактный режим в чате), полноценные темы Light и Dark (`body[data-ds-dark-theme]`), автоматическая пауза поллеров при неактивной вкладке (`document.hidden`).
- **Двухбазовая CR-песочница (`cr-sandbox-sync.js` + `cr-job-tracker.js`):**
  - Операции `sync_and_apply`, `sync_workspace`, `apply_dev`, `pull_from_dev`, `prepare_cr_push` (3-way merge), `check_locks`, `lock_objects`, `unlock_objects`, `dump_cf`, `probe_cr_auth`, `activate_ibcmd_auth` (Reg-Free `comcntr.dll` + `1cv8c` fallback).
  - Полная проверка журналов `ibcmd` / `1cv8` до обрезки, автоматический retry + fallback на `1cv8 DESIGNER`, таймауты до 1 часа, декодер Windows CP866, Win32-детектор зависших модальных окон `1cv8`, `taskkill /T /F` при отмене и нативные фоновые задачи DSH (`ctx.jobs`) с автопробуждением агента.
- **Управление из чата (`ChatKitChip` + 7 slash-команд):**
  - `/help-1c` — сводная диагностика среды, правил, платформ и CR-профилей;
  - `/1c-mode` — глобальная (`auto | always | preset_only | off`) и per-session изоляция 1С-контекста;
  - `/bsl-guard` и `/pii` — управление BSL-проверкой и fail-closed фильтром ПДн;
  - `/cr-profile` — переключение профилей Хранилища 1С;
  - `/opsx-propose` — создание каркаса изменений OpenSpec;
  - `/receipt` — генерация HTML/Markdown акта приёмки с детекцией `STALE` (если файл правили после проверки) и разбором JUnit XML.

### 3. Рантайм-защиты и Dynamic Rule Injector

| Механизм | Что предотвращает |
|---|---|
| **BOM + CRLF Guard** | Автоматически нормализует `.bsl` и 1С XML до/после записи с обновлением `fs/observed` |
| **Search Guard** | Блокирует слепой `rg`/`glob` по корню крупной конфигурации и направляет агента в `onec_lite` |
| **Support Guard (`ParentConfigurations.bin`)** | Парсит реальные режимы поддержки `0 / 1 / 2` и блокирует (`deny`) правку объектов на замке до записи |
| **Tool Loop Guard** | Останавливает зацикливание агента на 3-м одинаковом вызове с тем же результатом |
| **Dynamic Rule Injector** | 9 встроенных правил с YAML frontmatter + живой подхват `.dsh/rules`, `.claude/rules`, `_context/rules` по путям, инструментам и промпту |
| **BSL & Async Callback Guard** | Лексер `validateBslSyntaxFast`, мягкий steering для ручных правок `Ext/Form.xml`, проверка модификатора `Экспорт` у обработчиков `ОписаниеОповещения` |
| **Fail-Closed PII Filter (`/pii`)** | Маскирует СНИЛС, ИНН, паспорт, банковские карты, телефоны и ФИО до отправки в LLM и прозрачно восстанавливает в потоке ответа |
| **Post-Compact Restore** | Сохраняет и возвращает контекст активных файлов/скиллов после сжатия диалога |

### 4. Каталог из 6 ролей и 27 clean-room скиллов (`kit/`)

| Роль | Скиллы и руководства (`guides/`) |
|---|---|
| **Бизнес-аналитик** | `1c-business-analysis`, `1c-grill-requirements`, `1c-quick-lookup`, `1c-word-fill` (офлайн `docx-engine.js`), `1c-word-template-author`, `1c-user-docs`, `1c-caveman-brief` |
| **Системный аналитик** | `1c-system-analysis` (`As-Is`/`To-Be` + GAP), `1c-impact-analysis`, `1c-openspec-flow`, `1c-grill-requirements`, `1c-quick-lookup`, `1c-deep-dive`, `1c-word-fill`, `1c-word-template-author`, `1c-user-docs` |
| **Архитектор** | `1c-architecture-design` (`PLAT`/`PERF`/`COMPAT`), `1c-data-model-design` (выбор метаданных и ловушки схемы), `1c-archify` (Mermaid-диаграммы), `1c-impact-analysis`, `1c-openspec-flow`, `1c-deep-dive`, `1c-merge-vendor-update` |
| **Разработчик 1С** | `1c-implement-feature`, `1c-quick-fix`, `1c-bsl-check-and-fix`, `1c-debug-and-diagnose`, `1c-repository-manage`, `1c-layout-from-excel`, `1c-change-package`, `1c-merge-vendor-update`, `1c-write-tests`, `1c-self-review-and-docs` + `cc-1c-skills` |
| **Ревьюер** | `1c-code-review`, `1c-review-lens` (4-линзовое ревью), `1c-impact-analysis`, `1c-bsl-check-and-fix`, `1c-quick-lookup`, `1c-deep-dive` |
| **QA-инженер** | `1c-qa-test-plan`, `1c-write-tests` (YAxUnit + BDD), `1c-debug-and-diagnose`, `1c-quick-lookup`, `1c-user-docs` |

---

## Гарантии безопасности (Human-in-the-Loop)

- **Никаких секретов в конфигах и пресетах:** пароли стендов и Хранилища задаются только именами переменных окружения (`password_env`); временные `/@`-файлы `1cv8` и `ibcmd-db.yml` создаются с TOCTOU-free NTFS ACL только для текущего пользователя (`icacls *SID:(F)` / `chmod 0600`).
- **Никаких автокоммитов в Хранилище 1С и записей в прод:** `allowAgentCommit: false` и `allowLoadToBaseA: false` по умолчанию; `onec_stand` всегда выполняет BSL внутри транзакции с откатом (`rollback=true`), а `conf.cfg` блокирует wildcard `.*` и продовые маски.
- **Полная проверяемость в CI:** каждый коммит проходит `check-oss-hygiene.py`, проверку PowerShell AST, 43 Python-теста (`pytest`), 32 Node-теста, 6-ступенчатый pre-publish gate (`verify-plugin-release.mjs` со strict Cordis Proxy и headless Mini-React smoke-рендером) и регрессию скиллов (`skill-eval.mjs`).

---

## Документация и лицензия

- [ARCHITECTURE.md](ARCHITECTURE.md) — архитектура, контракты MCP и переменные окружения.
- [TESTING.md](TESTING.md) — запуск автотестов, pre-publish gate и живое тестирование в изолированном DSH.
- [AGENT-INSTALL.md](AGENT-INSTALL.md) — инструкция установки комплекта силами самого ИИ-агента.
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — сведения о сторонних открытых компонентах (`onec-vecgraph`, `bsl-analyzer`, `cc-1c-skills`, `BSL Language Server`).
- Распространяется под лицензией [MIT](LICENSE).
