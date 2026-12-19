import { existsSync, readFileSync, statSync } from 'node:fs';
import { basename, extname, resolve } from 'node:path';
import { inflateRawSync, inflateSync } from 'node:zlib';

/**
 * Clean-room Zero-Dependency Office & PDF Document Reader (`onec_read_document`)
 * Supports: .docx, .xlsx, .pptx, .odt, .pdf, .txt, .md, .csv, .tsv, .json, .xml, .yml, .yaml, .log
 * Works 100% offline with zero Python/OfficeCLI/npm dependencies and ZIP/PDF bomb caps.
 */

const MAX_FILE_BYTES = 25 * 1024 * 1024; // 25 MB safety cap

function readZipEntriesMap(buf) {
  const entries = new Map();
  let eocdOffset = -1;
  const minOffset = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOffset; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error('Файл не является корректным ZIP/OOXML архивом.');
  }
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  let pos = cdOffset;
  const end = Math.min(buf.length, cdOffset + cdSize);

  const MAX_ZIP_ENTRIES = 2000;
  const MAX_ENTRY_BYTES = 16 * 1024 * 1024;
  const MAX_TOTAL_BYTES = 32 * 1024 * 1024;
  let entryCount = 0;
  let totalUncompressed = 0;

  while (pos + 46 <= end) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) break;
    entryCount += 1;
    if (entryCount > MAX_ZIP_ENTRIES) {
      throw new Error(`Архив содержит слишком много записей (> ${MAX_ZIP_ENTRIES}) — отклонён защитой от ZIP-бомб.`);
    }
    const compression = buf.readUInt16LE(pos + 10);
    const compSize = buf.readUInt32LE(pos + 20);
    const uncompSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localHeaderOffset = buf.readUInt32LE(pos + 42);
    const name = buf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    pos += 46 + nameLen + extraLen + commentLen;

    if (name.endsWith('/') || localHeaderOffset + 30 > buf.length) continue;
    if (buf.readUInt32LE(localHeaderOffset) !== 0x04034b50) continue;
    if (uncompSize > MAX_ENTRY_BYTES) {
      throw new Error(`Запись «${name}» превышает лимит распаковки (${MAX_ENTRY_BYTES} байт).`);
    }
    const localNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const slice = buf.subarray(dataStart, dataStart + compSize);
    let outBuf = null;
    if (compression === 0) {
      if (slice.length > MAX_ENTRY_BYTES) throw new Error(`Запись «${name}» превышает лимит размера.`);
      outBuf = slice;
    } else if (compression === 8) {
      try {
        outBuf = inflateRawSync(slice, { maxOutputLength: MAX_ENTRY_BYTES });
      } catch (err) {
        if (err?.code === 'ERR_BUFFER_TOO_LARGE') {
          throw new Error(`Запись «${name}» превысила лимит распаковки (${MAX_ENTRY_BYTES} байт) — защита от ZIP-бомб.`);
        }
        // skip corrupted stream
      }
    }
    if (outBuf) {
      totalUncompressed += outBuf.length;
      if (totalUncompressed > MAX_TOTAL_BYTES) {
        throw new Error(`Суммарный размер распакованного архива превысил ${MAX_TOTAL_BYTES} байт — защита от ZIP-бомб.`);
      }
      entries.set(name, outBuf);
    }
  }
  return entries;
}

function safeFromCodePoint(code) {
  if (!Number.isInteger(code) || code < 0 || code > 0x10FFFF) return '';
  try {
    return String.fromCodePoint(code);
  } catch {
    return '';
  }
}

function decodeXmlEntities(str) {
  return String(str || '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex) => safeFromCodePoint(Number.parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_m, dec) => safeFromCodePoint(Number.parseInt(dec, 10)))
    .replace(/&amp;/g, '&');
}

function extractDirectXmlTags(xml, tagName) {
  const results = [];
  const rx = new RegExp(`<(\\/?)${tagName}(?=[\\s/>])[^>]*>`, 'g');
  let m;
  let depth = 0;
  let start = -1;
  let openEnd = -1;
  while ((m = rx.exec(xml)) !== null) {
    const isClose = m[1] === '/';
    const isSelfClosing = m[0].endsWith('/>');
    if (!isClose && !isSelfClosing) {
      if (depth === 0) {
        start = m.index;
        openEnd = m.index + m[0].length;
      }
      depth += 1;
    } else if (isClose && depth > 0) {
      depth -= 1;
      if (depth === 0 && start >= 0) {
        results.push(xml.slice(openEnd, m.index));
        start = -1;
      }
    }
  }
  return results;
}

function extractParagraphText(xmlFrag) {
  const runs = [];
  const tokenRx = /<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>|<w:tab\b[^>]*\/>|<w:br\b[^>]*\/>/g;
  let m;
  while ((m = tokenRx.exec(xmlFrag)) !== null) {
    if (m[1] !== undefined) runs.push(decodeXmlEntities(m[1]));
    else if (m[0].startsWith('<w:tab')) runs.push('\t');
    else runs.push('\n');
  }
  return runs.join('').trim();
}

function parseDocxBuffer(buf, { maxChars = 40000 } = {}) {
  const entries = readZipEntriesMap(buf);
  const docXml = entries.get('word/document.xml')?.toString('utf8') || '';
  if (!docXml) throw new Error('В .docx отсутствует word/document.xml.');

  const out = [];
  const bodyMatch = docXml.match(/<w:body\b[^>]*>([\s\S]*?)<\/w:body>/);
  const bodyXml = bodyMatch ? bodyMatch[1] : docXml;

  // Walk top-level <w:tbl> (stack-aware for nested tables) and <w:p> in document order
  const blocks = [];
  const tagRx = /<(\/?)w:(tbl|p)(?=[\s/>])[^>]*>/g;
  let tm;
  let tblDepth = 0;
  let tblStart = -1;
  let pStart = -1;
  while ((tm = tagRx.exec(bodyXml)) !== null) {
    const isClose = tm[1] === '/';
    const tag = tm[2];
    const isSelfClosing = tm[0].endsWith('/>');
    if (tag === 'tbl') {
      if (!isClose && !isSelfClosing) {
        if (tblDepth === 0) tblStart = tm.index;
        tblDepth += 1;
      } else if (isClose && tblDepth > 0) {
        tblDepth -= 1;
        if (tblDepth === 0 && tblStart >= 0) {
          blocks.push({ kind: 'tbl', chunk: bodyXml.slice(tblStart, tm.index + tm[0].length) });
          tblStart = -1;
        }
      }
    } else if (tag === 'p' && tblDepth === 0) {
      if (!isClose && !isSelfClosing) {
        pStart = tm.index;
      } else if (isClose && pStart >= 0) {
        blocks.push({ kind: 'p', chunk: bodyXml.slice(pStart, tm.index + tm[0].length) });
        pStart = -1;
      }
    }
  }

  let tablesCount = 0;
  for (const blk of blocks) {
    const chunk = blk.chunk;
    if (blk.kind === 'tbl') {
      tablesCount += 1;
      const innerTbl = chunk.replace(/^<w:tbl\b[^>]*>|<\/w:tbl>$/g, '');
      const rows = [];
      for (const rowXml of extractDirectXmlTags(innerTbl, 'w:tr')) {
        const cells = [];
        for (const cellXml of extractDirectXmlTags(rowXml, 'w:tc')) {
          const pTexts = [];
          const pRx = /<w:p\b[^>]*>([\s\S]*?)<\/w:p>/g;
          let pm;
          while ((pm = pRx.exec(cellXml)) !== null) {
            const pt = extractParagraphText(pm[1]);
            if (pt) pTexts.push(pt);
          }
          cells.push(pTexts.join(' / ').replace(/\|/g, '\\|').replace(/\r?\n/g, ' '));
        }
        if (cells.length > 0) rows.push(cells);
      }
      if (rows.length > 0) {
        const colCount = Math.max(...rows.map((r) => r.length));
        const padRow = (r) => {
          const padded = [...r];
          while (padded.length < colCount) padded.push('');
          return `| ${padded.join(' | ')} |`;
        };
        out.push('', padRow(rows[0]), `| ${Array(colCount).fill('---').join(' | ')} |`, ...rows.slice(1).map(padRow), '');
      }
    } else {
      const txt = extractParagraphText(chunk);
      if (!txt) continue;
      const styleMatch = chunk.match(/<w:pStyle\s+w:val="([^"]+)"/);
      const styleVal = styleMatch ? styleMatch[1] : '';
      const headingLvl = styleVal.match(/^(?:Heading|Заголовок)(\d)$/i);
      if (headingLvl) {
        out.push(`${'#'.repeat(Math.min(6, Number(headingLvl[1])))} ${txt}`);
      } else {
        out.push(txt);
      }
    }
  }

  const text = out.join('\n').replace(/\n{3,}/g, '\n\n').trim();
  const truncated = text.length > maxChars;
  return {
    format: 'docx',
    tablesCount,
    truncated,
    totalChars: text.length,
    chars: text.length,
    text: truncated ? `${text.slice(0, maxChars)}\n\n... [обрезано, всего ${text.length} симв.]` : text,
  };
}

function colRefToIndex(ref) {
  const letters = String(ref || '').replace(/[^A-Z]/gi, '').toUpperCase();
  let n = 0;
  for (let i = 0; i < letters.length; i += 1) {
    n = (n * 26) + (letters.charCodeAt(i) - 64);
  }
  return Math.max(0, n - 1);
}

function parseXlsxBuffer(buf, { sheet = '', maxRows = 150, maxChars = 40000 } = {}) {
  const entries = readZipEntriesMap(buf);
  const sharedStrings = [];
  const ssXml = entries.get('xl/sharedStrings.xml')?.toString('utf8') || '';
  if (ssXml) {
    const siRx = /<si\b[^>]*>([\s\S]*?)<\/si>/g;
    let m;
    while ((m = siRx.exec(ssXml)) !== null) {
      const tParts = [];
      const tRx = /<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g;
      let tm;
      while ((tm = tRx.exec(m[1])) !== null) tParts.push(decodeXmlEntities(tm[1]));
      sharedStrings.push(tParts.join(''));
    }
  }

  const wbXml = entries.get('xl/workbook.xml')?.toString('utf8') || '';
  const relsXml = entries.get('xl/_rels/workbook.xml.rels')?.toString('utf8') || '';
  const relTargets = new Map();
  const relRx = /<Relationship\b[^>]*Id="([^"]+)"[^>]*Target="([^"]+)"/g;
  let rlm;
  while ((rlm = relRx.exec(relsXml)) !== null) {
    relTargets.set(rlm[1], rlm[2].replace(/^\/+/, ''));
  }

  const sheets = [];
  const shRx = /<sheet\b([^>]+)\/>/g;
  let sm;
  let idx = 0;
  while ((sm = shRx.exec(wbXml)) !== null) {
    idx += 1;
    const attrs = sm[1];
    const nameM = attrs.match(/\bname="([^"]+)"/);
    const ridM = attrs.match(/\br:id="([^"]+)"/);
    const targetRel = ridM ? relTargets.get(ridM[1]) : '';
    const entryPath = targetRel
      ? (targetRel.startsWith('xl/') ? targetRel : `xl/${targetRel}`)
      : `xl/worksheets/sheet${idx}.xml`;
    sheets.push({ name: decodeXmlEntities(nameM ? nameM[1] : `Sheet${idx}`), entryPath });
  }
  if (sheets.length === 0) {
    for (const key of [...entries.keys()].sort()) {
      if (/^xl\/worksheets\/sheet\d+\.xml$/i.test(key)) {
        sheets.push({ name: basename(key, '.xml'), entryPath: key });
      }
    }
  }

  const wantedSheet = String(sheet || '').trim().toLowerCase();
  const targetSheets = wantedSheet
    ? sheets.filter((s) => s.name.toLowerCase() === wantedSheet || s.name.toLowerCase().includes(wantedSheet))
    : sheets;

  const out = [`Листы книги (${sheets.length}): ${sheets.map((s) => s.name).join(', ')}`];
  let totalRowsRendered = 0;
  for (const sh of targetSheets) {
    const xml = entries.get(sh.entryPath)?.toString('utf8') || '';
    if (!xml) continue;
    const rows = [];
    const rowRx = /<row\b[^>]*>([\s\S]*?)<\/row>/g;
    let rm;
    while ((rm = rowRx.exec(xml)) !== null && rows.length < maxRows) {
      const rowCells = new Map();
      let maxCol = -1;
      let autoCol = 0;
      const MAX_XLSX_COL = 256;
      const cellRx = /<c\b([^>]*)>([\s\S]*?)<\/c>/g;
      let cm;
      while ((cm = cellRx.exec(rm[1])) !== null) {
        const cAttrs = cm[1];
        const cBody = cm[2];
        const refM = cAttrs.match(/\br="([A-Z]{1,4}\d+)"/i);
        const typeM = cAttrs.match(/\bt="([^"]+)"/);
        const colIdx = refM ? colRefToIndex(refM[1]) : autoCol;
        autoCol = colIdx + 1;
        if (colIdx < 0 || colIdx > MAX_XLSX_COL) continue;
        const cType = typeM ? typeM[1] : '';
        let val = '';
        if (cType === 's') {
          const vM = cBody.match(/<v>([\s\S]*?)<\/v>/);
          const si = vM ? Number(vM[1]) : -1;
          val = sharedStrings[si] ?? '';
        } else if (cType === 'inlineStr') {
          const tParts = [];
          const tRx = /<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g;
          let tm;
          while ((tm = tRx.exec(cBody)) !== null) tParts.push(decodeXmlEntities(tm[1]));
          val = tParts.join('');
        } else {
          const vM = cBody.match(/<v>([\s\S]*?)<\/v>/);
          val = vM ? decodeXmlEntities(vM[1]) : '';
        }
        rowCells.set(colIdx, val.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim());
        if (colIdx > maxCol) maxCol = colIdx;
      }
      if (maxCol >= 0) {
        const dense = [];
        for (let c = 0; c <= Math.min(maxCol, 40); c += 1) dense.push(rowCells.get(c) || '');
        if (dense.some(Boolean)) rows.push(dense);
      }
    }
    totalRowsRendered += rows.length;
    out.push('', `## Лист: ${sh.name} (строк: ${rows.length})`);
    if (rows.length > 0) {
      const colCount = Math.max(...rows.map((r) => r.length));
      const pad = (r) => {
        const cp = [...r];
        while (cp.length < colCount) cp.push('');
        return `| ${cp.join(' | ')} |`;
      };
      out.push(pad(rows[0]), `| ${Array(colCount).fill('---').join(' | ')} |`, ...rows.slice(1).map(pad));
    }
  }

  const text = out.join('\n').trim();
  const truncated = text.length > maxChars;
  return {
    format: 'xlsx',
    sheets: sheets.map((s) => s.name),
    rowsRendered: totalRowsRendered,
    truncated,
    totalChars: text.length,
    chars: text.length,
    text: truncated ? `${text.slice(0, maxChars)}\n\n... [обрезано, всего ${text.length} симв. — укажи параметр sheet или уменьши maxRows]` : text,
  };
}

function parsePptxBuffer(buf, { maxChars = 40000 } = {}) {
  const entries = readZipEntriesMap(buf);
  const slideKeys = [...entries.keys()]
    .filter((k) => /^ppt\/slides\/slide\d+\.xml$/i.test(k))
    .sort((a, b) => Number(a.match(/\d+/)?.[0] || 0) - Number(b.match(/\d+/)?.[0] || 0));

  const out = [];
  for (let i = 0; i < slideKeys.length; i += 1) {
    const xml = entries.get(slideKeys[i]).toString('utf8');
    const paras = [];
    const pRx = /<a:p\b[^>]*>([\s\S]*?)<\/a:p>/g;
    let pm;
    while ((pm = pRx.exec(xml)) !== null) {
      const runs = [];
      const tRx = /<a:t(?:\s[^>]*)?>([\s\S]*?)<\/a:t>/g;
      let tm;
      while ((tm = tRx.exec(pm[1])) !== null) runs.push(decodeXmlEntities(tm[1]));
      const line = runs.join('').trim();
      if (line) paras.push(line);
    }
    out.push(`## Слайд ${i + 1}`, ...(paras.length ? paras : ['(пусто)']), '');
  }
  const text = out.join('\n').trim();
  const truncated = text.length > maxChars;
  return {
    format: 'pptx',
    slidesCount: slideKeys.length,
    truncated,
    totalChars: text.length,
    chars: text.length,
    text: truncated ? `${text.slice(0, maxChars)}\n\n... [обрезано]` : text,
  };
}

function parseOdtBuffer(buf, { maxChars = 40000 } = {}) {
  const entries = readZipEntriesMap(buf);
  const xml = entries.get('content.xml')?.toString('utf8') || '';
  if (!xml) throw new Error('В .odt отсутствует content.xml.');
  const paras = [];
  const rx = /<text:(?:h|p)\b[^>]*>([\s\S]*?)<\/text:(?:h|p)>/g;
  let m;
  while ((m = rx.exec(xml)) !== null) {
    const plain = decodeXmlEntities(m[1].replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
    if (plain) paras.push(plain);
  }
  const text = paras.join('\n\n');
  const truncated = text.length > maxChars;
  return {
    format: 'odt',
    truncated,
    totalChars: text.length,
    chars: text.length,
    text: truncated ? `${text.slice(0, maxChars)}\n\n... [обрезано]` : text,
  };
}

function decodePdfLiteralString(raw) {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < raw.length) {
      const nxt = raw[++i];
      if (nxt === 'n') out += '\n';
      else if (nxt === 'r') out += '\r';
      else if (nxt === 't') out += '\t';
      else if (nxt >= '0' && nxt <= '7') {
        let oct = nxt;
        while (oct.length < 3 && i + 1 < raw.length && raw[i + 1] >= '0' && raw[i + 1] <= '7') {
          oct += raw[++i];
        }
        out += String.fromCharCode(Number.parseInt(oct, 8));
      } else {
        out += nxt;
      }
    } else {
      out += ch;
    }
  }
  return out;
}

function decodePdfHexString(hex) {
  const clean = hex.replace(/\s+/g, '');
  if (clean.length < 2) return '';
  const bytes = Buffer.from(clean.length % 2 ? `${clean}0` : clean, 'hex');
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    let out = '';
    for (let i = 2; i + 1 < bytes.length; i += 2) {
      out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    }
    return out;
  }
  return bytes.toString('latin1');
}

function extractTextFromPdfContentStream(streamStr) {
  const chunks = [];
  const btRx = /BT([\s\S]*?)ET/g;
  let m;
  while ((m = btRx.exec(streamStr)) !== null) {
    const block = m[1];
    const lineParts = [];
    // Match (...) Tj, <...> Tj, and [...] TJ
    const opRx = /\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj|<([0-9A-Fa-f\s]+)>\s*Tj|\[([\s\S]*?)\]\s*TJ/g;
    let om;
    while ((om = opRx.exec(block)) !== null) {
      if (om[1] !== undefined) {
        lineParts.push(decodePdfLiteralString(om[1]));
      } else if (om[2] !== undefined) {
        lineParts.push(decodePdfHexString(om[2]));
      } else if (om[3] !== undefined) {
        const innerRx = /\(([^()\\]*(?:\\.[^()\\]*)*)\)|<([0-9A-Fa-f\s]+)>/g;
        let im;
        while ((im = innerRx.exec(om[3])) !== null) {
          lineParts.push(im[1] !== undefined ? decodePdfLiteralString(im[1]) : decodePdfHexString(im[2]));
        }
      }
    }
    const line = lineParts.join('').replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, '').trim();
    if (line) chunks.push(line);
  }
  return chunks.join('\n');
}

function parsePdfBuffer(buf, { maxChars = 40000 } = {}) {
  const rawLatin1 = buf.toString('latin1');
  if (!rawLatin1.startsWith('%PDF-')) {
    throw new Error('Файл не имеет заголовка %PDF-.');
  }
  const collected = [];
  const streamRx = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
  let m;
  const MAX_PDF_STREAM_BYTES = 16 * 1024 * 1024;
  const MAX_PDF_TOTAL_BYTES = 32 * 1024 * 1024;
  let totalDecodedBytes = 0;
  while ((m = streamRx.exec(rawLatin1)) !== null) {
    const remainingBudget = MAX_PDF_TOTAL_BYTES - totalDecodedBytes;
    if (remainingBudget <= 0) break;
    const maxLen = Math.min(MAX_PDF_STREAM_BYTES, remainingBudget);
    const streamRaw = Buffer.from(m[1], 'latin1');
    let decodedStr = '';
    try {
      const decBuf = inflateSync(streamRaw, { maxOutputLength: maxLen });
      totalDecodedBytes += decBuf.length;
      decodedStr = decBuf.toString('latin1');
    } catch {
      try {
        const decBuf = inflateRawSync(streamRaw, { maxOutputLength: maxLen });
        totalDecodedBytes += decBuf.length;
        decodedStr = decBuf.toString('latin1');
      } catch {
        totalDecodedBytes += streamRaw.length;
        decodedStr = m[1];
      }
    }
    if (decodedStr.includes('BT') && (decodedStr.includes('Tj') || decodedStr.includes('TJ'))) {
      const t = extractTextFromPdfContentStream(decodedStr);
      if (t) collected.push(t);
    }
  }
  const text = collected.join('\n\n').trim();
  const isLikelyScan = text.length < 30;
  const truncated = text.length > maxChars;
  const res = {
    format: 'pdf',
    isLikelyScan,
    truncated,
    totalChars: text.length,
    chars: text.length,
    text: truncated ? `${text.slice(0, maxChars)}\n\n... [обрезано]` : text,
  };
  if (isLikelyScan) {
    res.hint = 'Текстовый слой PDF почти пуст (возможно, это скан или нестандартная кодировка шрифтов). Для распознавания сканированных страниц требуется OCR.';
  }
  return res;
}

export function readOfficeOrPdfDocument(filePath, { sheet = '', maxRows = 150, maxChars = 40000 } = {}) {
  const absPath = resolve(String(filePath || '').trim());
  if (!absPath || !existsSync(absPath)) {
    return { ok: false, error: `Файл не найден: ${absPath}` };
  }
  const st = statSync(absPath);
  if (!st.isFile()) {
    return { ok: false, error: `Указанный путь не является файлом: ${absPath}` };
  }
  if (st.size > MAX_FILE_BYTES) {
    return { ok: false, error: `Файл слишком большой (${Math.round(st.size / 1024 / 1024)} МБ, лимит 25 МБ).` };
  }

  const limit = Math.max(500, Number(maxChars) || 40000);
  const ext = extname(absPath).toLowerCase();
  const buf = readFileSync(absPath);
  try {
    if (ext === '.docx') {
      return { ok: true, path: absPath, bytes: st.size, ...parseDocxBuffer(buf, { maxChars: limit }) };
    }
    if (ext === '.xlsx') {
      return { ok: true, path: absPath, bytes: st.size, ...parseXlsxBuffer(buf, { sheet, maxRows, maxChars: limit }) };
    }
    if (ext === '.pptx') {
      return { ok: true, path: absPath, bytes: st.size, ...parsePptxBuffer(buf, { maxChars: limit }) };
    }
    if (ext === '.odt') {
      return { ok: true, path: absPath, bytes: st.size, ...parseOdtBuffer(buf, { maxChars: limit }) };
    }
    if (ext === '.pdf') {
      return { ok: true, path: absPath, bytes: st.size, ...parsePdfBuffer(buf, { maxChars: limit }) };
    }
    if (['.txt', '.md', '.csv', '.tsv', '.json', '.xml', '.yml', '.yaml', '.log'].includes(ext)) {
      const raw = buf.toString('utf8');
      const truncated = raw.length > limit;
      return {
        ok: true,
        path: absPath,
        bytes: st.size,
        format: ext.slice(1),
        truncated,
        totalChars: raw.length,
        chars: raw.length,
        text: truncated ? `${raw.slice(0, limit)}\n\n... [обрезано]` : raw,
      };
    }
    return {
      ok: false,
      error: `Неподдерживаемый формат «${ext || '(без расширения)'}». Поддерживаются: .docx, .xlsx, .pptx, .odt, .pdf, .txt, .md, .csv, .tsv, .xml, .json, .yml, .yaml, .log.`,
    };
  } catch (err) {
    return { ok: false, path: absPath, error: String(err?.message || err) };
  }
}
