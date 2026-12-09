# Testing Guide (`open-1c-ai-kit`)

Все проверки выполняются в **изолированном режиме** (`tmp_path` / `%TEMP%`), не затрагивая пользовательские конфиги в `~` (`~/.dsh`, `~/.codex`, `~/.gemini`, `~/.onec-lite`, `~/.agents`).

## 1. Быстрая проверка (Unit + Pre-Publish Gate + Skill Eval + OSS Hygiene + PowerShell AST)

```powershell
# 1. Clean-room и отсутствие секретов/корпоративных маркеров
python scripts/ci/check-oss-hygiene.py

# 2. PowerShell AST-проверка всех скриптов (install.ps1, bootstrap.ps1, repo-ops.ps1)
foreach ($f in @("scripts/install.ps1", "bootstrap.ps1", "adapters/dsh-plugin/scripts/repo-ops.ps1")) {
  $errs = $null
  [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $f).Path, [ref]$null, [ref]$errs) | Out-Null
  if ($errs.Count -gt 0) { throw "Syntax error in $f" }
}

# 3. MCP-серверы и адаптеры
$env:PYTHONPATH = "$PWD\mcp\onec-bsl-mcp\src"
python -m pytest mcp/onec-bsl-mcp/tests --basetemp="$env:TEMP\pytest-bsl" -v
$env:PYTHONPATH = "$PWD\mcp\onec-stand-mcp\src"
python -m pytest mcp/onec-stand-mcp/tests --basetemp="$env:TEMP\pytest-stand" -v
Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
python -m pytest adapters/tests --basetemp="$env:TEMP\pytest-adapters" -v

# 4. Все Node-тесты DSH-плагина (plugin, guards-and-tools, cr-and-platform)
$testFiles = Get-ChildItem adapters/dsh-plugin/test/*.test.mjs | Sort-Object Name | ForEach-Object FullName
node --test @testFiles

# 5. 6-ступенчатый zero-dep Pre-Publish Release Gate для DSH-плагина:
#    [1/6] node --check + merge markers
#    [2/6] static ReferenceError hazard check (client.js)
#    [3/6] API contract check (client.js <-> index.js)
#    [4/6] isolated backend boot + guards + tools + sessionToggles reboot reset
#    [5/6] slash commands smoke (/help-1c, /bsl-guard, /pii, /1c-mode, /cr-profile, /receipt)
#    [6/6] headless Mini-React smoke render всех вкладок, ChatKitChip и дроверов
node adapters/dsh-plugin/test/verify-plugin-release.mjs

# 6. Валидатор скиллов, ролей, guides/ и YAML frontmatter правил (zero-LLM)
node scripts/ci/skill-eval.mjs
```

Все 6 групп проверок автоматически запускаются в `.github/workflows/ci.yml`.

## 2. Проверка UI-плагина в реальном изолированном DeepSeek Harness

Мок-сервер `adapters/dsh-plugin/test/preview-server.mjs` подходит только для быстрой вёрстки. Перед релизом плагин проверяется в **настоящем `dsh`** с изолированным `DSH_HOME` в `%TEMP%`:

1. Создайте `%TEMP%\open1c-dsh-sandbox` с junction `dsh-runtimes` → `$HOME\.dsh\dsh-runtimes` и копией `profiles\web`.
2. Зарегистрируйте плагин через `python adapters/dsh_profile.py --plugin-dir adapters/dsh-plugin --profile-dir %TEMP%\open1c-dsh-sandbox\profiles\web --no-pnpm`.
3. Запишите `cordis.patch.yml` в UTF-8 **без BOM** с `sandboxMode: true`, путями песочницы и `webserver` на свободном локальном порту (например, `18499`).
4. Запустите `$env:DSH_HOME = "$env:TEMP\open1c-dsh-sandbox"; dsh --profile web --no-open`.
5. Пройдите в браузере (или через Playwright) все 3 вкладки (`work`, `team`, `env`), `ChatKitChip` и дроверы в Light и Dark темах:
   - Проверьте отсутствие `console.error`, `pageerror` и `ENOENT`.
   - Выполните `Применить в DSH` и `Проверить BSL`, проверьте `sessionToggles` и CR-карточку.
   - Убедитесь, что в таблице **«Подключено по факту»** `onec_lite` и `onec_bsl` переходят в статус `Подключён`.

## 3. Проверка дизайна, логической целостности и принципа индикаторов

Перед сдачей любых изменений UI-плагина проверяются 5 обязательных критериев:
1. **Проверка дизайнером:** компактная шапка, контрастная палитра Light и Dark (`body[data-ds-dark-theme] .okm`), отсутствие пустых растянутых карточек, наложения sticky-элементов и перекосов колонок.
2. **Логическая целостность:** связанные настройки находятся на одной вкладке; локальные формы не конфликтуют с глобальным Apply и не оставляют ложного `dirty`-состояния; импорт пресета обновляет формы.
3. **Удобство (Usability):** минимум ручных шагов, понятные подписи и многострочные тултипы CR-кнопок, автосворачивание завершённых карточек операций.
4. **Всё выведенное реально используется:** отсутствие мёртвых полей, фиктивных проверок и маршрутов без обработчика в `index.js` (проверяется шагом `[3/6]` `verify-plugin-release.mjs`).
5. **Автоматизируемое → чистый индикатор:** всё, что можно определить/подключить автоматически (`.hbk`, бинарники, CFE, платформа по умолчанию), отображается компактным индикатором, а ручная настройка убирается в `<details>`.
