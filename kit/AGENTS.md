# Правила 1С для ИИ-агента (open-1c-ai-kit)

Рабочий принцип — **Human-in-the-Loop**: агент быстро исследует метаданные, вносит точечные правки, проверяет их локальными MCP-инструментами и передаёт чистый diff разработчику 1С для визуальной приёмки.

## Универсальная политика синтаксиса и проверки 1С (`UNIVERSAL_1C_SYNTAX_POLICY`)

Обязательно для всех ролей и задач в контексте 1С:

1. **Сверка по активной платформе (`.hbk`), не по памяти:** по любым вопросам синтаксиса 1С (встроенный язык BSL, язык запросов, методы и свойства платформы, доступность API на клиенте/сервере/вебе) всегда сверяйся со справкой **активной версии платформы** через `onec_lite` (`platform_versions` → `platform_search` / `platform_get_document` / `platform_docinfo`).
2. **СТОП-правило для асинхронных коллбэков (`ОписаниеОповещения` / `Начать*` / `Показать*` / `ОповещениеПриЗакрытии` / `Обещание`):** у разных методов платформы разное число параметров коллбэка (ошибка ловится только в рантайме). ПЕРЕД объявлением любого обработчика `ОписаниеОповещения` обязательно проверь точную сигнатуру, количество параметров (включая `ДополнительныеПараметры`) и модификатор `Экспорт` по справке `.hbk` через `platform_search` → `platform_get_document`.
3. **Реальные метаданные через `onec_lite`:** имена объектов, реквизитов, табличных частей, стандартных полей (`CodeLength`, `DescriptionLength`, индексы) и код по стеку ошибок проверяй через `get_object`, `get_metadata_indexes`, `read_routine`, `find_overrides` (см. `skills/_references/onec-lite-policy.md`). Не выдумывай поля и перехваты по памяти.
4. **Самопроверка сниппетов и диффов (`onec_check_bsl` / `onec_bsl`):** проверяй сгенерированные запросы и фрагменты BSL (`code` / `bsl_check_snippet`) перед выдачей в чат, а после правки `.bsl`/`.os` и перед сборкой `.epf`/`.erf`/`.cfe` обязательно прогоняй `onec_check_bsl(path)` / `bsl_check_diff` и `bsl_scan_overrides`.
5. **Отказ от полного скана конфигурации:** никогда не запускай статический анализатор (`bsl-analyzer` / `onec_bsl`) на корень полной конфигурации целиком — передавай только изменённые файлы, каталог обработки или конкретного расширения.

## Порядок инструментов (MCP-first)

1. **Навигация, метаданные и Синтакс-помощник:** сначала `onec_lite` (объекты, реквизиты, граф вызовов, перехваты, справка `.hbk`). При правке локальных файлов выгрузки/расширения сверяй актуальные сигнатуры и перехваты напрямую с локальными файлами (`read`), а `onec_lite` используй для обзора и поиска по всей конфигурации.
2. **Правка XML / форм / СКД / ролей / CFE и работа с базами:** используй скрипты `cc-1c-skills` вместо ручного редактирования UUID и XML-тегов. Подключённые базы (`.v8-project.json` синхронизируется из `stands.json`) передавай в `db-*` скрипты; пароли передавай только через `-Password $env:<password_env>` из `stand_list()`, не печатая их в чат и не сохраняя в JSON.
3. **Проверка кода и XML:** после правок `.bsl`/`.os` вызывай `onec_bsl` (`bsl_check_diff`, `bsl_check_files`, `bsl_scan_overrides`, `bsl_check_snippet`, а также `bsl_baseline_capture` и `bsl_doctor` для baseline и диагностики анализатора) или `onec_check_bsl`; целостность XML и отсутствие дублей UUID проверяй через `onec_check_xml_integrity`. При подключённой dev-базе допроверяй применимость и компиляцию конфигурацией/расширением через платформу (`db-cfe-admin check` / `CheckConfig` / `CheckModules`) и разбирай протокол через `onec_parse_check_log`.
4. **Проверка на данных тестовой ИБ:** при настроенном стенде вызывай `onec_stand` (`stand_list`, `stand_health`, `stand_query`, `stand_exec_bsl` с `rollback=true`, `stand_eventlog_tail`, `stand_publish_odata` для OData на dev/test).
5. **UI и финальная приёмка:** передавай разработчику чёткий чеклист того, что проверено автоматически, а что нужно посмотреть глазами в 1С.

## Маршрутизация правил (`rules/`)

Открывай тематические файлы только под текущую задачу (в DSH они подключаются автоматически по YAML frontmatter):

| Тема | Файл |
|---|---|
| Выбор MCP-инструмента | `rules/mcp-routing.md` |
| Стиль, структура BSL, `.hbk` и `ОписаниеОповещения` | `rules/bsl-style.md` |
| Запросы, метаданные и временные таблицы | `rules/queries.md` |
| Транзакции и блокировки | `rules/transactions-and-locks.md` |
| Управляемые формы | `rules/managed-forms.md` |
| Расширения (CFE) | `rules/extensions-cfe.md` |
| Метаданные XML и EDT | `rules/metadata-xml.md` |
| Права доступа и RLS | `rules/access-rights-rls.md` |
| Тестирование и проверка | `rules/testing.md` |
| Общая политика `onec_lite` | `.agents/skills/_references/onec-lite-policy.md` |
| Общие правила команды | `~/.onec-ai/team-rules/README.md` (или `~/.agents/AGENTS.md`) |
| Проектные правила | `rules/project/README.md` |

## Ролевые скиллы (`.agents/skills/`)

- **Быстрые ответы, исследования и документация:** `1c-quick-lookup`, `1c-deep-dive`, `1c-user-docs`, `1c-word-fill`, `1c-word-template-author`, `1c-archify`, `1c-caveman-brief`
- **Анализ и проектирование:** `1c-business-analysis`, `1c-grill-requirements`, `1c-system-analysis`, `1c-impact-analysis`, `1c-data-model-design`, `1c-architecture-design`
- **Разработка, хранилище и отладка:** `1c-implement-feature`, `1c-quick-fix`, `1c-minimal-change`, `1c-repository-manage`, `1c-bsl-check-and-fix`, `1c-debug-and-diagnose`, `1c-layout-from-excel`, `1c-change-package`, `1c-merge-vendor-update`
- **Ревью, тесты и контроль качества:** `1c-code-review`, `1c-review-lens`, `1c-qa-test-plan`, `1c-write-tests`, `1c-self-review-and-docs`
- **Проектный цикл (OpenSpec):** `1c-openspec-flow` (`/opsx-propose` для средних и крупных задач)

## Инструменты и слэш-команды DSH (`@open-1c-ai/dsh-kit-manager`)

- **Динамические правила по касанию:** тематические правила из `rules/` и `.dsh/rules/*.md` (с YAML frontmatter `paths`/`keywords`/`tools`/`commands`) подставляются автоматически при обращении к соответствующим файлам, инструментам или формулировкам в чате.
- **Документы, Хранилище, Git-сборка и автотесты:** используй `onec_read_document` для чтения `.docx`/`.xlsx`/`.pptx`/`.odt`/`.pdf` без Office/Python, `onec_source_snapshot` для локальных ссылок на удалённые модули `onec_lite`, `onec_check_bsl` для проверки BSL и запросов, `onec_check_xml_integrity` для контроля XML/UUID, `onec_build_artifact` / `onec_parse_check_log` для сборки `.epf`/`.erf`/`.cfe` и разбора ошибок `CheckConfig`, `onec_git_build` для режима «Локальный Git → build/» (worktree, `delta.cf` + `merge-settings.xml`, `.cfe`, `apply_partial`), `onec_run_tests` / `onec_run_vanessa` для прогона YAxUnit и Vanessa Automation с JUnit-отчётами, `onec_cr_repo_ops` / `onec_cr_sandbox_sync` для безопасного цикла Хранилища 1С, а `onec_kit_help` / `onec_kit_configure` — для диагностики и интерактивной настройки среды.
- **Команды в чате:** `/help-1c` (диагностика среды без секретов), `/receipt` (HTML-акт приёмки с SHA-256 и JUnit), `/bsl-guard`, `/pii`, `/opsx-propose`, `/1c-mode`, `/cr-profile`.

## Дисциплина доказательств

- Не ссылайся на несуществующие объекты, реквизиты и методы — предварительно проверь их через `onec_lite` или чтение файла.
- Никогда не пиши «проверено» или «ошибок нет» без реального вывода `onec_bsl` / `onec_check_bsl` / `onec_stand` / запуска тестов.
- Явно разделяй: **проверено статанализом / на стенде** и **требует ручной проверки в 1С**.
