---
id: metadata-xml
title: "Метаданные XML (Конфигуратор) и EDT"
paths:
  - "**/Configuration.xml"
  - "**/ConfigDumpInfo.xml"
  - "**/Predefined.xml"
  - "**/CommandInterface.xml"
  - "**/DataCompositionSchema.xml"
  - "**/Template.xml"
  - "**/*.mdo"
  - "**/Catalogs/**/*.xml"
  - "**/Documents/**/*.xml"
  - "**/CommonModules/**/*.xml"
  - "**/InformationRegisters/**/*.xml"
  - "**/AccumulationRegisters/**/*.xml"
  - "**/DataProcessors/**/*.xml"
  - "**/Reports/**/*.xml"
keywords:
  - "<MetaDataObject"
  - "<ChildObjects"
  - "v8.1c.ru"
  - "Configuration.xml"
  - "Configuration.mdo"
priority: 55
---

# Метаданные XML и EDT

## Кодировки и формат файлов

- Файлы `.bsl` и `.xml` в выгрузке Конфигуратора хранятся в **UTF-8 (с BOM для стабильной работы старых утилит 1С)** и с окончаниями строк `CRLF` на Windows.
- Не меняй без причины формат отступов и порядок несвязанных XML-узлов в больших файлах конфигурации (`Configuration.xml`, `Form.xml`), чтобы не раздувать diff.

## Работа с инструментами

- Для создания объектов метаданных, добавления реквизитов, табличных частей, форм и прав используй скрипты `cc-1c-skills` — они корректно генерируют UUID, ссылки в `ChildObjects` и структуру подчинённых каталогов.
- При работе с EDT (`.mdo`) учитывай формат проекта и проверяй корень конфигурации (`src/Configuration/Configuration.mdo`).

## Состав diff

- Перед сдачей задачи проверь `git status`: в diff не должно остаться временных файлов выгрузки, `.1cd`, `.build` или случайных правок в `Configuration.xml`.
