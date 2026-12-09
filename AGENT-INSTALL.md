# Установка `open-1c-ai-kit` силами ИИ-агента (1 диалог)

Инструкция предназначена для агентов в **DSH**, **Codex** и **Antigravity**.

## Шаг 1. Проверить среду

Выполни:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 -Command doctor
```

Если отсутствуют `onec-bsl-mcp` или `onec-stand-mcp`, установи их:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 -Command mcp-setup
```

## Шаг 2. Инициализировать проект и клиентов

Запроси у пользователя только то, чего не хватает (обычно путь к выгрузке конфигурации 1С, если он отличается от корня проекта, и при желании URL тестового стенда с `stand-exec.cfe`). Затем выполни:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 `
  -Command init `
  -Clients "dsh,codex,antigravity" `
  -ProjectRoot "<ПУТЬ_К_ПРОЕКТУ>" `
  -OneCLiteRoot "<ПУТЬ_К_ВЫГРУЗКЕ_1С>" `
  -ApplyDshPatch -InstallDshPlugin -GlobalSkills
```

## Шаг 3. Обновление комплекта и зависимостей

Когда нужно обновить правила, скиллы (`cc-1c-skills`) и MCP (`onec-lite`, `onec-bsl-mcp`, `onec-stand-mcp`):
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 -Command update -ProjectRoot "<ПУТЬ_К_ПРОЕКТУ>"
```
Проверить наличие новых коммитов без установки: `install.ps1 -Command doctor -CheckUpdates`.
