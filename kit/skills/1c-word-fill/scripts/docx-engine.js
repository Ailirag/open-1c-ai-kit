#!/usr/bin/env node
/**
 * docx-engine.js — чистый (zero-dependency) движок шаблонов Word (.docx / OOXML).
 *
 * Поддерживаемые команды CLI:
 *   node docx-engine.js list <templatesDir>
 *   node docx-engine.js inspect <input.docx>
 *   node docx-engine.js tagify <input.docx> <mapping.json> <output-template.docx>
 *   node docx-engine.js check <template.docx> <schema.json> [sampleData.json]
 *   node docx-engine.js fill <template.docx> <schema.json> <data.json> <output.docx>
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateRawSync, inflateRawSync } from 'node:zlib';

// ── 1. Минимальный чистый ZIP reader/writer (STORE + DEFLATE, UTF-8) ────────

const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, byteVal) => {
  let rem = byteVal;
  for (let bit = 0; bit < 8; bit += 1) {
    rem = (rem & 1) ? (0xedb88320 ^ (rem >>> 1)) : (rem >>> 1);
  }
  return rem >>> 0;
});

function crc32(bytes) {
  let acc = 0xffffffff;
  for (const b of bytes) {
    acc = CRC_TABLE[(acc ^ b) & 0xff] ^ (acc >>> 8);
  }
  return (acc ^ 0xffffffff) >>> 0;
}

export function readZipEntries(buffer) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65558); i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) throw new Error('Файл не является корректным ZIP/DOCX архивом (не найден EOCD).');
  const cdCount = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  const entries = new Map();
  let pos = cdOffset;
  for (let idx = 0; idx < cdCount; idx += 1) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) {
      throw new Error(`Повреждённый заголовок Central Directory на смещении ${pos}.`);
    }
    const method = buf.readUInt16LE(pos + 10);
    const compSize = buf.readUInt32LE(pos + 20);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localHeaderOffset = buf.readUInt32LE(pos + 42);
    const name = buf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    pos += 46 + nameLen + extraLen + commentLen;

    const lNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const lExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lNameLen + lExtraLen;
    const rawSlice = buf.subarray(dataStart, dataStart + compSize);
    let data;
    if (method === 0) {
      data = Buffer.from(rawSlice);
    } else if (method === 8) {
      data = inflateRawSync(rawSlice);
    } else {
      throw new Error(`Неподдерживаемый метод сжатия ZIP (${method}) для ${name}.`);
    }
    entries.set(name, data);
  }
  return entries;
}

export function writeZipEntries(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const [name, rawData] of entries.entries()) {
    const nameBuf = Buffer.from(name, 'utf8');
    const dataBuf = Buffer.isBuffer(rawData) ? rawData : Buffer.from(rawData, 'utf8');
    const crc = crc32(dataBuf);
    const deflated = deflateRawSync(dataBuf);
    const useDeflate = deflated.length < dataBuf.length;
    const method = useDeflate ? 8 : 0;
    const payload = useDeflate ? deflated : dataBuf;

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6); // UTF-8
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(payload.length, 18);
    local.writeUInt32LE(dataBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);

    localParts.push(local, nameBuf, payload);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(payload.length, 20);
    central.writeUInt32LE(dataBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);

    centralParts.push(central, nameBuf);
    offset += local.length + nameBuf.length + payload.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.size, 8);
  eocd.writeUInt16LE(entries.size, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

// ── 2. Работа с XML-текстом OOXML (WordprocessingML) ────────────────────────

const XML_ENCODE_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' };
const XML_DECODE_MAP = { '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'", '&amp;': '&' };

function xmlEscape(val) {
  return String(val ?? '').replace(/[&<>"]/g, (ch) => XML_ENCODE_MAP[ch]);
}

function xmlUnescape(val) {
  return String(val ?? '').replace(/&(?:lt|gt|quot|apos|amp);/g, (ent) => XML_DECODE_MAP[ent] || ent);
}

function extractParagraphText(pXml) {
  const parts = [];
  const re = /<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>|<w:tab\b[^>]*\/>|<w:br\b[^>]*\/>/g;
  let m;
  while ((m = re.exec(pXml)) !== null) {
    if (m[0].startsWith('<w:tab')) parts.push('\t');
    else if (m[0].startsWith('<w:br')) parts.push('\n');
    else parts.push(xmlUnescape(m[1]));
  }
  return parts.join('');
}

function replaceTextInsideParagraph(pXml, replacerFn) {
  const plain = extractParagraphText(pXml);
  const next = replacerFn(plain);
  if (next === plain) return pXml;

  // Извлекаем свойства абзаца (<w:pPr>...) и свойства первого текстового run (<w:rPr>...)
  const pOpenMatch = pXml.match(/^<w:p\b[^>]*>/);
  const pOpen = pOpenMatch ? pOpenMatch[0] : '<w:p>';
  const pPrMatch = pXml.match(/<w:pPr\b[\s\S]*?<\/w:pPr>/);
  const pPr = pPrMatch ? pPrMatch[0] : '';
  const firstRPrMatch = pXml.match(/<w:r\b[^>]*>[\s\S]*?(<w:rPr\b[\s\S]*?<\/w:rPr>)/);
  const rPr = firstRPrMatch ? firstRPrMatch[1] : '';

  const lines = String(next).split(/\r?\n/);
  const runParts = lines.map((line, idx) => {
    const br = idx > 0 ? '<w:br/>' : '';
    return `${br}<w:t xml:space="preserve">${xmlEscape(line)}</w:t>`;
  }).join('');
  return `${pOpen}${pPr}<w:r>${rPr}${runParts}</w:r></w:p>`;
}

function getWordXmlParts(entries) {
  return [...entries.keys()].filter(
    (name) => name === 'word/document.xml' || /^word\/(header|footer)\d*\.xml$/i.test(name),
  );
}

// ── 3. Команда inspect ──────────────────────────────────────────────────────

export function inspectDocx(docxPath) {
  const entries = readZipEntries(readFileSync(docxPath));
  const docXml = entries.get('word/document.xml')?.toString('utf8') || '';
  if (!docXml) throw new Error('В файле отсутствует word/document.xml.');

  const tables = [];
  let tableIdx = 0;
  const docWithoutTables = docXml.replace(/<w:tbl\b[\s\S]*?<\/w:tbl>/g, (tblXml) => {
    const rows = [];
    let rIdx = 0;
    const rowMatches = tblXml.match(/<w:tr\b[\s\S]*?<\/w:tr>/g) || [];
    for (const trXml of rowMatches) {
      const cells = [];
      let cIdx = 0;
      const cellMatches = trXml.match(/<w:tc\b[\s\S]*?<\/w:tc>/g) || [];
      for (const tcXml of cellMatches) {
        const pMatches = tcXml.match(/<w:p\b[\s\S]*?<\/w:p>/g) || [];
        const text = pMatches.map(extractParagraphText).join('\n').trim();
        cells.push({ ref: `T${tableIdx}.R${rIdx}.C${cIdx}`, text });
        cIdx += 1;
      }
      rows.push(cells);
      rIdx += 1;
    }
    tables.push({ tableIndex: tableIdx, rowCount: rows.length, rows });
    tableIdx += 1;
    return '';
  });

  const paragraphs = [];
  const pMatches = docWithoutTables.match(/<w:p\b[\s\S]*?<\/w:p>/g) || [];
  pMatches.forEach((pXml, idx) => {
    const text = extractParagraphText(pXml).trim();
    if (text) paragraphs.push({ ref: `P${idx}`, text });
  });

  const headersFooters = [];
  for (const part of getWordXmlParts(entries)) {
    if (part === 'word/document.xml') continue;
    const xml = entries.get(part).toString('utf8');
    const pList = (xml.match(/<w:p\b[\s\S]*?<\/w:p>/g) || [])
      .map((pXml, idx) => ({ ref: `${part}#P${idx}`, text: extractParagraphText(pXml).trim() }))
      .filter((x) => x.text);
    if (pList.length > 0) headersFooters.push({ part, paragraphs: pList });
  }

  return { ok: true, file: resolve(docxPath), paragraphs, tables, headersFooters };
}

// ── 4. Команда tagify ───────────────────────────────────────────────────────

export function tagifyDocx(inputPath, mapping, outputPath) {
  const entries = readZipEntries(readFileSync(inputPath));
  const replacements = Array.isArray(mapping?.replacements) ? mapping.replacements : [];
  const tableRepeats = Array.isArray(mapping?.tableRepeats) ? mapping.tableRepeats : [];
  let appliedCount = 0;

  for (const part of getWordXmlParts(entries)) {
    let xml = entries.get(part).toString('utf8');
    xml = xml.replace(/<w:p\b[\s\S]*?<\/w:p>/g, (pXml) => replaceTextInsideParagraph(pXml, (text) => {
      let out = text;
      for (const rep of replacements) {
        if (!rep?.find || !rep?.placeholder) continue;
        if (out.includes(rep.find)) {
          out = out.split(rep.find).join(rep.placeholder);
          appliedCount += 1;
        }
      }
      return out;
    }));

    if (part === 'word/document.xml' && tableRepeats.length > 0) {
      let tIdx = 0;
      xml = xml.replace(/<w:tbl\b[\s\S]*?<\/w:tbl>/g, (tblXml) => {
        const currentT = tIdx;
        tIdx += 1;
        const matchingRepeats = tableRepeats.filter((r) => Number(r.tableIndex) === currentT);
        if (matchingRepeats.length === 0) return tblXml;
        let rIdx = 0;
        return tblXml.replace(/<w:tr\b[\s\S]*?<\/w:tr>/g, (trXml) => {
          const currentR = rIdx;
          rIdx += 1;
          const rep = matchingRepeats.find((r) => Number(r.rowIndex) === currentR);
          if (!rep || !rep.arrayKey) return trXml;
          let cellIndex = 0;
          const cellMatches = trXml.match(/<w:tc\b[\s\S]*?<\/w:tc>/g) || [];
          const lastCellIdx = Math.max(0, cellMatches.length - 1);
          return trXml.replace(/<w:tc\b[\s\S]*?<\/w:tc>/g, (tcXml) => {
            const ci = cellIndex;
            cellIndex += 1;
            let nextTc = tcXml;
            if (ci === 0) {
              nextTc = nextTc.replace(/<w:p\b[\s\S]*?<\/w:p>/, (pXml) => replaceTextInsideParagraph(pXml, (txt) => `{{#${rep.arrayKey}}}${txt}`));
            }
            if (ci === lastCellIdx) {
              const lastPIdx = nextTc.lastIndexOf('<w:p');
              if (lastPIdx >= 0) {
                const head = nextTc.slice(0, lastPIdx);
                const tail = nextTc.slice(lastPIdx).replace(/<w:p\b[\s\S]*?<\/w:p>/, (pXml) => replaceTextInsideParagraph(pXml, (txt) => `${txt}{{/${rep.arrayKey}}}`));
                nextTc = head + tail;
              }
            }
            return nextTc;
          });
        });
      });
    }

    entries.set(part, Buffer.from(xml, 'utf8'));
  }

  mkdirSync(dirname(resolve(outputPath)), { recursive: true });
  writeFileSync(outputPath, writeZipEntries(entries));
  return { ok: true, output: resolve(outputPath), appliedReplacements: appliedCount };
}

// ── 5. Вычисления, валидация схемы и заполнение fill ────────────────────────

function getByPath(obj, dotPath) {
  const parts = String(dotPath || '').split('.').filter(Boolean);
  let cur = obj;
  for (const p of parts) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    cur = cur[p];
  }
  return cur;
}

function setByPath(targetObj, dotPath, value) {
  const segments = String(dotPath || '').split('.').filter(Boolean);
  if (segments.length === 0) return;
  let node = targetObj;
  for (const seg of segments.slice(0, -1)) {
    if (!node[seg] || typeof node[seg] !== 'object') node[seg] = {};
    node = node[seg];
  }
  node[segments[segments.length - 1]] = value;
}

export function applyComputedFields(schema, rawData) {
  const data = JSON.parse(JSON.stringify(rawData || {}));
  const computed = Array.isArray(schema?.computed) ? schema.computed : [];
  for (const rule of computed) {
    if (!rule?.target || !rule?.op) continue;
    if (rule.op === 'today') {
      const d = new Date();
      const dd = String(d.getDate()).padStart(2, '0');
      const mm = String(d.getMonth() + 1).padStart(2, '0');
      const yyyy = String(d.getFullYear());
      setByPath(data, rule.target, rule.format === 'iso' ? `${yyyy}-${mm}-${dd}` : `${dd}.${mm}.${yyyy}`);
    } else if (rule.op === 'count') {
      const arr = getByPath(data, rule.source);
      setByPath(data, rule.target, Array.isArray(arr) ? arr.length : 0);
    } else if (rule.op === 'sum') {
      const arr = getByPath(data, rule.source);
      const field = rule.field;
      const total = Array.isArray(arr)
        ? arr.reduce((acc, item) => acc + (Number(field ? getByPath(item, field) : item) || 0), 0)
        : 0;
      const rounded = typeof rule.decimals === 'number' ? Number(total.toFixed(rule.decimals)) : total;
      setByPath(data, rule.target, rounded);
    } else if (rule.op === 'multiply') {
      const vals = (rule.sources || []).map((s) => Number(getByPath(data, s)) || 0);
      const prod = vals.reduce((a, b) => a * b, 1);
      const rounded = typeof rule.decimals === 'number' ? Number(prod.toFixed(rule.decimals)) : prod;
      setByPath(data, rule.target, rounded);
    } else if (rule.op === 'join') {
      const arr = getByPath(data, rule.source);
      const sep = rule.separator ?? ', ';
      setByPath(data, rule.target, Array.isArray(arr) ? arr.map((x) => (rule.field ? getByPath(x, rule.field) : x)).filter((x) => x !== undefined && x !== null && String(x) !== '').join(sep) : '');
    } else if (rule.op === 'concat') {
      const sep = rule.separator ?? ' ';
      const joined = (rule.sources || []).map((s) => getByPath(data, s)).filter((x) => x !== undefined && x !== null && String(x) !== '').join(sep);
      setByPath(data, rule.target, joined);
    }
  }
  return data;
}

export function validateDataAgainstSchema(schema, data) {
  const missingFields = [];
  const errors = [];
  const fields = Array.isArray(schema?.fields) ? schema.fields : [];

  for (const field of fields) {
    if (!field?.key) continue;
    const val = getByPath(data, field.key);
    const isEmpty = val === undefined || val === null || (typeof val === 'string' && val.trim() === '') || (Array.isArray(val) && val.length === 0);
    if (field.required && isEmpty) {
      missingFields.push({ key: field.key, label: field.label || field.key, type: field.type || 'string' });
      continue;
    }
    if (isEmpty) continue;
    if (field.type === 'number' && Number.isNaN(Number(val))) {
      errors.push(`Поле «${field.key}» должно быть числом.`);
    }
    if (field.type === 'array' && !Array.isArray(val)) {
      errors.push(`Поле «${field.key}» должно быть массивом.`);
    }
    if (Array.isArray(field.enum) && field.enum.length > 0 && !field.enum.includes(val)) {
      errors.push(`Поле «${field.key}»: значение «${val}» не входит в допустимые (${field.enum.join(', ')}).`);
    }
    if (field.pattern && typeof val === 'string' && !new RegExp(field.pattern).test(val)) {
      errors.push(`Поле «${field.key}» не соответствует шаблону ${field.pattern}.`);
    }
  }
  return { ok: missingFields.length === 0 && errors.length === 0, missingFields, errors };
}

function renderTemplateText(text, scope, rootData) {
  return text.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (match, key) => {
    const localVal = getByPath(scope, key);
    const val = localVal !== undefined ? localVal : getByPath(rootData, key);
    if (val === undefined || val === null) return match;
    return String(val);
  });
}

function expandTableLoopsAndPlaceholders(xml, data) {
  // 1. Размножаем строки таблиц с маркерами {{#arrayKey}} ... {{/arrayKey}}
  let nextXml = xml.replace(/<w:tr\b[\s\S]*?<\/w:tr>/g, (trXml) => {
    const plainRow = (trXml.match(/<w:p\b[\s\S]*?<\/w:p>/g) || []).map(extractParagraphText).join(' ');
    const loopMatch = plainRow.match(/\{\{#([a-zA-Z0-9_.-]+)\}\}[\s\S]*?\{\{\/\1\}\}/);
    if (!loopMatch) return trXml;
    const arrayKey = loopMatch[1];
    const items = getByPath(data, arrayKey);
    if (!Array.isArray(items) || items.length === 0) return '';

    const openTag = `{{#${arrayKey}}}`;
    const closeTag = `{{/${arrayKey}}}`;
    return items.map((item, idx) => {
      const rowScope = typeof item === 'object' && item !== null
        ? { ...item, _index: idx + 1 }
        : { value: item, _index: idx + 1 };
      return trXml.replace(/<w:p\b[\s\S]*?<\/w:p>/g, (pXml) => replaceTextInsideParagraph(pXml, (txt) => {
        const cleaned = txt.split(openTag).join('').split(closeTag).join('');
        return renderTemplateText(cleaned, rowScope, data);
      }));
    }).join('');
  });

  // 2. Заполняем обычные плейсхолдеры во всех абзацах
  nextXml = nextXml.replace(/<w:p\b[\s\S]*?<\/w:p>/g, (pXml) => replaceTextInsideParagraph(pXml, (txt) => renderTemplateText(txt, data, data)));
  return nextXml;
}

export function extractPlaceholdersFromDocx(docxPath) {
  const entries = readZipEntries(readFileSync(docxPath));
  const placeholders = new Set();
  const loopArrays = new Set();
  for (const part of getWordXmlParts(entries)) {
    const xml = entries.get(part).toString('utf8');
    const pMatches = xml.match(/<w:p\b[\s\S]*?<\/w:p>/g) || [];
    for (const pXml of pMatches) {
      const paragraphText = extractParagraphText(pXml);
      for (const loopHit of paragraphText.matchAll(/\{\{#([\w.-]+)\}\}/g)) loopArrays.add(loopHit[1]);
      for (const tagHit of paragraphText.matchAll(/\{\{\s*([\w.-]+)\s*\}\}/g)) {
        if (!tagHit[1].startsWith('_')) placeholders.add(tagHit[1]);
      }
    }
  }
  return { placeholders: [...placeholders].sort(), loopArrays: [...loopArrays].sort() };
}

export function fillDocxTemplate(templatePath, schema, rawData, outputPath) {
  const computedData = applyComputedFields(schema, rawData);
  const validation = validateDataAgainstSchema(schema, computedData);
  if (!validation.ok) {
    return { ok: false, ...validation };
  }

  const entries = readZipEntries(readFileSync(templatePath));
  const leftoverTags = new Set();
  for (const part of getWordXmlParts(entries)) {
    const xml = entries.get(part).toString('utf8');
    const filled = expandTableLoopsAndPlaceholders(xml, computedData);
    for (const pXml of filled.match(/<w:p\b[\s\S]*?<\/w:p>/g) || []) {
      const txt = extractParagraphText(pXml);
      for (const m of txt.matchAll(/\{\{[^}]+\}\}/g)) leftoverTags.add(m[0]);
    }
    entries.set(part, Buffer.from(filled, 'utf8'));
  }

  mkdirSync(dirname(resolve(outputPath)), { recursive: true });
  writeFileSync(outputPath, writeZipEntries(entries));
  return {
    ok: true,
    output: resolve(outputPath),
    leftoverTags: [...leftoverTags],
  };
}

export function checkDocxTemplate(templatePath, schema, sampleData = null) {
  const { placeholders, loopArrays } = extractPlaceholdersFromDocx(templatePath);
  const schemaKeys = new Set([
    ...(Array.isArray(schema?.fields) ? schema.fields.map((f) => f.key) : []),
    ...(Array.isArray(schema?.computed) ? schema.computed.map((c) => c.target) : []),
  ]);
  const arrayItemKeys = new Set();
  for (const f of schema?.fields || []) {
    if (f.type === 'array' && Array.isArray(f.itemFields)) {
      for (const sub of f.itemFields) arrayItemKeys.add(sub.key || sub);
    }
  }
  const undeclaredInSchema = placeholders.filter((p) => !schemaKeys.has(p) && !arrayItemKeys.has(p));
  const missingLoopsInSchema = loopArrays.filter((a) => !schemaKeys.has(a));
  const issues = [];
  if (undeclaredInSchema.length > 0) issues.push(`В .docx есть теги, не описанные в schema.json: ${undeclaredInSchema.join(', ')}`);
  if (missingLoopsInSchema.length > 0) issues.push(`В .docx есть циклы таблиц, не описанные в schema.json: ${missingLoopsInSchema.join(', ')}`);

  let sampleFill = null;
  if (sampleData) {
    const computedData = applyComputedFields(schema, sampleData);
    const val = validateDataAgainstSchema(schema, computedData);
    if (!val.ok) {
      issues.push(`Тестовые данные не прошли схему: ${JSON.stringify(val)}`);
    } else {
      const entries = readZipEntries(readFileSync(templatePath));
      const leftover = [];
      for (const part of getWordXmlParts(entries)) {
        const filled = expandTableLoopsAndPlaceholders(entries.get(part).toString('utf8'), computedData);
        for (const pXml of filled.match(/<w:p\b[\s\S]*?<\/w:p>/g) || []) {
          for (const m of extractParagraphText(pXml).matchAll(/\{\{[^}]+\}\}/g)) leftover.push(m[0]);
        }
      }
      sampleFill = { ok: leftover.length === 0, leftoverTags: [...new Set(leftover)] };
      if (leftover.length > 0) issues.push(`После пробного заполнения остались незаполненные теги: ${[...new Set(leftover)].join(', ')}`);
    }
  }

  return {
    ok: issues.length === 0,
    placeholders,
    loopArrays,
    issues,
    sampleFill,
  };
}

export function listTemplatesDir(templatesDir) {
  const absDir = resolve(templatesDir);
  if (!existsSync(absDir)) return { ok: true, templatesDir: absDir, count: 0, templates: [] };
  const files = readdirSync(absDir);
  const docxFiles = files.filter((f) => f.toLowerCase().endsWith('.docx'));
  const templates = [];
  for (const f of docxFiles) {
    const id = f.slice(0, -5);
    const schemaPath = join(absDir, `${id}.schema.json`);
    if (!existsSync(schemaPath)) continue;
    let schema = {};
    try {
      schema = JSON.parse(readFileSync(schemaPath, 'utf8'));
    } catch {
      schema = { error: 'Некорректный JSON схемы' };
    }
    templates.push({
      id,
      title: schema.title || id,
      description: schema.description || '',
      templatePath: join(absDir, f),
      schemaPath,
      fieldsCount: Array.isArray(schema.fields) ? schema.fields.length : 0,
      requiredFields: Array.isArray(schema.fields) ? schema.fields.filter((x) => x.required).map((x) => x.key) : [],
    });
  }
  return { ok: true, templatesDir: absDir, count: templates.length, templates };
}

// ── 6. CLI точка входа ──────────────────────────────────────────────────────

function main() {
  const [cmd, ...args] = process.argv.slice(2);
  try {
    if (cmd === 'list') {
      const res = listTemplatesDir(args[0] || 'templates');
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    if (cmd === 'inspect') {
      if (!args[0]) throw new Error('Использование: inspect <input.docx>');
      console.log(JSON.stringify(inspectDocx(args[0]), null, 2));
      return;
    }
    if (cmd === 'tagify') {
      if (args.length < 3) throw new Error('Использование: tagify <input.docx> <mapping.json> <output-template.docx>');
      const mapping = JSON.parse(readFileSync(args[1], 'utf8'));
      console.log(JSON.stringify(tagifyDocx(args[0], mapping, args[2]), null, 2));
      return;
    }
    if (cmd === 'check') {
      if (args.length < 2) throw new Error('Использование: check <template.docx> <schema.json> [sampleData.json]');
      const schema = JSON.parse(readFileSync(args[1], 'utf8'));
      const sample = args[2] ? JSON.parse(readFileSync(args[2], 'utf8')) : null;
      const res = checkDocxTemplate(args[0], schema, sample);
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exitCode = 2;
      return;
    }
    if (cmd === 'fill') {
      if (args.length < 4) throw new Error('Использование: fill <template.docx> <schema.json> <data.json> <output.docx>');
      const schema = JSON.parse(readFileSync(args[1], 'utf8'));
      const data = JSON.parse(readFileSync(args[2], 'utf8'));
      const res = fillDocxTemplate(args[0], schema, data, args[3]);
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exitCode = 2;
      return;
    }
    console.error('Использование: node docx-engine.js <list|inspect|tagify|check|fill> ...');
    process.exitCode = 1;
  } catch (err) {
    console.error(JSON.stringify({ ok: false, error: String(err?.message || err) }, null, 2));
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  main();
}
