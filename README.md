# open-1c-ai-kit

Zero-Docker комплект MCP-серверов, clean-room правил и 27 ролевых скиллов для разработки на 1С:Предприятие 8 с участием ИИ-агента (**DSH**, **Codex**, **Antigravity**).

## Состав комплекта (v0.5)

- **`mcp/onec-bsl-mcp`** — быстрая проверка `.bsl`/`.os` и сниппетов BSL/запросов (`bsl_check_snippet`, `bsl_check_diff`, `bsl_scan_overrides`) через нативный Rust `bsl-analyzer` (без Java, с метаданными `bsl-analyzer-meta.json`, автозагрузкой с GitHub Releases / опционального зеркала и защитой от сканирования полной конфигурации `full-config scan guard` + UNC-staging), с fallback на Java `BSL Language Server`.
- **`mcp/onec-stand-mcp` + `cfe/`** — безопасный доступ к тестовому/dev стенду 1С (`stand_query`, `stand_exec_bsl` с `rollback=true` по умолчанию, `stand_eventlog_tail`).
- **`kit/`** — clean-room правила (`AGENTS.md`, 9 файлов `rules/*.md` с YAML frontmatter для Dynamic Rule Injector), каталог 6 ролей ([kit/roles.json](kit/roles.json)) и **27 ролевых скиллов** с инженерными руководствами `guides/` (включая `1c-data-model-design`, `1c-word-fill` с офлайн-движком `docx-engine.js`, `1c-word-template-author`, `1c-repository-manage`, `1c-review-lens`, `1c-quick-fix`, `1c-quick-lookup`, `1c-deep-dive`, `1c-user-docs`, `1c-archify`, `1c-caveman-brief`, YAxUnit/BDD и GAP-анализ).
- **`adapters/dsh-plugin/` (`@open-1c-ai/dsh-kit-manager`, v0.5.0)** — Workspace Cockpit v3.1 (3 вкладки + Slide-over Drawers + `KitErrorBoundary` + Light/Dark палитра + пауза скрытых поллеров):
  - **Двухбазовая CR-песочница (`cr-sandbox-sync.js` + `cr-job-tracker.js`):** База А (ХР) ↔ Git XML ↔ База Б (`ibcmd`/`1cv8`), поддержка CF + CFE, параллельные `slots[]`, живой прогресс фоновых задач с отменой и авто-восстановлением, тултипы и таймстемпы `crLastRuns`.
  - **Рантайм-защиты и Dynamic Rule Injector (`onec-guards.js` + `pii-guard.js`):** `onec_check_bsl` (с full-config & UNC guard), `sessionToggles` (отключение BSL-проверки только до перезапуска DSH), **1C / non-1C изоляция** (`onecContextMode: auto|always|preset_only|off` + per-session переключатель в `ChatKitChip` и `/1c-mode`), pre-write проверка BSL, `NotifyDescription` `Экспорт`-проверка, мягкое steering для `Ext/Form.xml`, fail-closed фильтр РФ ПДн (`/pii`), интерактивный мастер `onec_kit_configure`, полноценные слэш-команды (`/help-1c`, `/receipt`, `/opsx-propose`, `/pii`, `/bsl-guard`, `/1c-mode`, `/cr-profile`).
- **`adapters/dsh_profile.py`** — регистрация плагина в `package.json` профиля DSH, сохранение `webStartup.openBrowser`/`publicUrl` в `cordis.patch.yml` и линковка в 1 клик (`-InstallDshPlugin`).
- **`deps.json` + `adapters/deps_manager.py`** — установка и обновление `onec-lite` (`Ailirag/onec-vecgraph`, с `platform_help` на каждый workspace и `ONEC_LITE_PROFILE=full`) и 81 скилла `cc-1c-skills` (`Nikolay-Shirokov/cc-1c-skills`) с группировкой по ролям (`inspect`, `author`, `db-ops`, `web-ops`) и clean-room safety-гвардами.
- **Установщики без прав администратора (`bootstrap.ps1`, `scripts/install.ps1`):** zero-admin **PortableGit** fallback на Windows, очистка битого кэша `pnpm dlx` и опциональный флаг `-RdsMode` (снижение расхода памяти/GPU на терминальных серверах RDS).

## Установка в 1 шаг

- **Windows / DSH (1 клик или 1 строка PowerShell):**
  ```powershell
  irm https://raw.githubusercontent.com/Ailirag/open-1c-ai-kit/main/bootstrap.ps1 | iex
  ```
  Или двойной клик по `install-dsh.cmd` в корне комплекта.

- **Ручной запуск под DSH / Codex / Antigravity:**
  ```powershell
  # 1. Установить MCP-серверы (onec-bsl-mcp, onec-stand-mcp, onec-lite) и cc-1c-skills
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 -Command mcp-setup

  # 2. Настроить проект, выбранные роли и клиентов (DSH патч cordis.patch.yml + UI-плагин + глобальные скиллы)
  #    Для терминальной фермы / RDS добавьте -RdsMode
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 `
    -Command init -Clients "dsh,codex,antigravity" -Roles "developer,reviewer" `
    -ProjectRoot "D:\path\to\1c-repo" -ApplyDshPatch -InstallDshPlugin -GlobalSkills

  # 3. Проверить готовность среды и наличие обновлений
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 -Command doctor -CheckUpdates

  # 4. Обновить весь стек одной командой
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 -Command update -ProjectRoot "D:\path\to\1c-repo" -GlobalSkills
  ```

Подробнее об архитектуре и тестировании — в [ARCHITECTURE.md](ARCHITECTURE.md) и [TESTING.md](TESTING.md).
