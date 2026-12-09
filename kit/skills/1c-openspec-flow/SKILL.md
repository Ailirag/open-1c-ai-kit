---
name: 1c-openspec-flow
description: "Управляемый файловый конвейер OpenSpec для средних и крупных задач 1С (/opsx-propose): создаёт и ведёт proposal.md, specs/, design.md и tasks.md в openspec/changes/<KEY>-<slug>/, склеивает ролевые скиллы (1c-grill-requirements -> 1c-system-analysis -> 1c-impact-analysis -> 1c-implement-feature -> 1c-code-review + 1c-review-lens -> /receipt html) и устойчив к /compact."
---

# OpenSpec 1С — файловый цикл доработки (`/opsx-propose`)

Используй этот скилл для **средних и крупных задач 1С** (новые документы/регистры, доработки подсистем, расширения CFE, интеграции) по команде `/opsx-propose <KEY> <название>` или просьбе вести задачу через файловую спецификацию. Для мелких локальных правок используй `1c-quick-fix`.

## Структура артефактов в Git

Команда `/opsx-propose <KEY> <название>` создаёт каркас каталога `openspec/changes/<KEY>-<slug>/`:
1. **`proposal.md`** — бизнес-цель, границы (`in-scope` / `out-of-scope`), критерии приёмки.
2. **`specs/spec.md`** (или `specs/<domain>/spec.md`) — формальные требования (`SHALL` / `MUST`), сценарии `GIVEN / WHEN / THEN`, права/RLS, ограничения миграции.
3. **`design.md`** — архитектурное решение по метаданным 1С (объекты, реквизиты, регистры, CFE-перехваты, план запросов и блокировок, риски).
4. **`tasks.md`** — пошаговый чеклист с привязкой к инструментам (`cc-1c-skills`, `onec_bsl`, `onec_stand`, YAxUnit/Vanessa) и статусами `[ ]` / `[x]`.

## Склейка ролевых скиллов по этапам

1. **Инициация и требования (`proposal.md` + `specs/`):**
   - Используй `1c-grill-requirements` (выявление пробелов и краевых случаев) и `1c-system-analysis` (GAP-анализ `As-Is` / `To-Be` по `onec_lite`).
2. **Технический дизайн (`design.md`):**
   - Подключи `1c-data-model-design` (если проектируются новые объекты/регистры), `1c-impact-analysis` и `1c-architecture-design`; проверь реальные объекты и перехваты в `onec_lite` (`get_object`, `read_module`, `find_overrides`, `writes_to`).
3. **Декомпозиция (`tasks.md`):**
   - Разбей дизайн на атомарные проверяемые шаги: конкретный объект/форма/роль/тест с проверкой (`meta-validate`, `form-validate`, `cfe-validate`, `bsl_check_diff`, `CheckConfig`, YAxUnit).
4. **Реализация (устойчива к `/compact`):**
   - Выполняй шаги через `1c-implement-feature`. После каждого завершённого пункта отмечай `[x]` в `tasks.md` — при сжатии контекста или смене сессии достаточно перечитать `tasks.md` и `design.md`.
5. **Ревью, тестирование и приёмка:**
   - Напиши/прогони тесты через `1c-write-tests`.
   - Прогони `1c-code-review` и `1c-review-lens`, сопоставив `git diff` с требованиями из `specs/`.
   - Сформируй HTML-акт приёмки через `/receipt html` (с SHA-256 файлов и JUnit XML).

## Правила дисциплины

- Не начинай правку кода, пока `proposal.md` и `design.md` не согласованы пользователем.
- Если в ходе реализации меняется архитектурное решение — сначала обнови `design.md` / `tasks.md`, затем код.
- После завершения задачи перенеси согласованные требования и описания в проектную документацию (`docs/` через `1c-user-docs`).
