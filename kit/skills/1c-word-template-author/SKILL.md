---
name: 1c-word-template-author
description: "Создание переиспользуемого Word-шаблона (.docx + .schema.json) в каталоге templates/ из готового документа Word с сохранением оригинальной вёрстки, таблиц и колонтитулов через zero-dep движок docx-engine.js."
---

# Создание шаблона Word из образца `.docx`

Скилл преобразует готовый документ Word (ТЗ, протокол приёмки, акт, заявку, регламент, инструкцию) в параметризованный шаблон `templates/<id>.docx` + описание схемы `templates/<id>.schema.json` для последующего заполнения через `1c-word-fill`.

Используемый движок: `../1c-word-fill/scripts/docx-engine.js` (чистый Node.js без внешних зависимостей).

---

## Команды движка

- Инспекция абзацев, таблиц и колонтитулов исходного файла:
  `node "<путь_к_1c-word-fill>/scripts/docx-engine.js" inspect <source.docx>`
- Подстановка тегов `{{key}}` и строковых циклов таблиц `{{#arrayKey}}...{{/arrayKey}}`:
  `node "<путь_к_1c-word-fill>/scripts/docx-engine.js" tagify <source.docx> <mapping.json> templates/<id>.docx`
- Контрольная проверка целостности шаблона, схемы и тестовых данных:
  `node "<путь_к_1c-word-fill>/scripts/docx-engine.js" check templates/<id>.docx templates/<id>.schema.json [sampleData.json]`

---

## Структура конфигурационных файлов

### `mapping.json` (для `tagify`)
```json
{
  "replacements": [
    { "find": "Петров А.В.", "placeholder": "{{author}}" },
    { "find": "TASK-205", "placeholder": "{{taskKey}}" }
  ],
  "tableRepeats": [
    { "tableIndex": 0, "rowIndex": 1, "arrayKey": "items" }
  ]
}
```

### `templates/<id>.schema.json`
```json
{
  "id": "acceptance-protocol",
  "title": "Протокол приёмки",
  "description": "Протокол приёмо-сдаточных испытаний доработки 1С",
  "fields": [
    { "key": "taskKey", "label": "Идентификатор задачи", "type": "string", "required": true },
    { "key": "author", "label": "Ответственный", "type": "string", "required": true },
    { "key": "items", "label": "Проверенные пункты", "type": "array", "required": true, "itemFields": ["name", "status", "amount"] }
  ],
  "computed": [
    { "target": "totalCount", "op": "count", "source": "items" },
    { "target": "totalAmount", "op": "sum", "source": "items", "field": "amount", "decimals": 2 },
    { "target": "docDate", "op": "today" }
  ]
}
```

---

## Порядок создания шаблона

1. **Инспекция:** запусти `inspect <source.docx>` и разбери структуру абзацев, таблиц и колонтитулов.
2. **Разметка модели полей:** отдели постоянный текст (шапка, подписи, заголовки) от подставляемых полей, повторяющихся строк таблиц и вычисляемых итогов (`computed`).
3. **Согласование:** покажи пользователю таблицу проектируемых полей (`key`, описание, тип, обязательность, формулы) и подтверди состав.
4. **Сборка:** сформируй `mapping.json`, выполни `tagify` и сохрани `templates/<id>.schema.json`.
5. **Самопроверка:** прогони `check` на `sampleData.json`. Шаблон готов только при `"ok": true` и `"leftoverTags": []`.
