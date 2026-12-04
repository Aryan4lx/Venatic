// Minimal xlsx reader: walks the zip central directory, picks the first VISIBLE
// sheet via xl/workbook.xml (+ rels), and returns its grid as string[][].
// No dependencies: stored parts are sliced, deflated parts use zlib.inflateRawSync.
import { inflateRawSync } from 'node:zlib';

interface ZipEntry {
  name: string;
  method: number;
  compSize: number;
  offset: number;
}

function readZipEntries(buf: Buffer): ZipEntry[] {
  // locate EOCD (sig 0x06054b50) scanning back over any comment
  let eocd = -1;
  const min = Math.max(0, buf.length - 65558);
  for (let i = buf.length - 22; i >= min; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error('not a zip archive (no end-of-central-directory found)');
  const count = buf.readUInt16LE(eocd + 10);
  let pos = buf.readUInt32LE(eocd + 16);
  const entries: ZipEntry[] = [];
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) throw new Error('corrupt zip central directory');
    const method = buf.readUInt16LE(pos + 10);
    const compSize = buf.readUInt32LE(pos + 20);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const offset = buf.readUInt32LE(pos + 42);
    const name = buf.toString('utf8', pos + 46, pos + 46 + nameLen);
    entries.push({ name, method, compSize, offset });
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

function entryData(buf: Buffer, e: ZipEntry): Buffer {
  const nameLen = buf.readUInt16LE(e.offset + 26);
  const extraLen = buf.readUInt16LE(e.offset + 28);
  const start = e.offset + 30 + nameLen + extraLen;
  const raw = buf.subarray(start, start + e.compSize);
  return e.method === 8 ? inflateRawSync(raw) : Buffer.from(raw);
}

function sharedStrings(xml: string): string[] {
  const out: string[] = [];
  for (const si of xml.matchAll(/<si>([\s\S]*?)<\/si>/g)) {
    const runs = [...si[1].matchAll(/<t[^>]*>([^<]*)<\/t>/g)].map((t) => t[1]);
    out.push(runs.join(''));
  }
  return out;
}

const colIndex = (ref: string): number => {
  let idx = 0;
  for (const ch of ref) idx = idx * 26 + (ch.charCodeAt(0) - 64);
  return idx - 1;
};

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const decodeEntities = (s: string): string =>
  s.replace(/&(?:#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos);/g, (m) => {
    if (m[1] === '#') {
      const n = m[2] === 'x' || m[2] === 'X' ? parseInt(m.slice(3), 16) : parseInt(m.slice(2), 10);
      return Number.isFinite(n) ? String.fromCodePoint(n) : m;
    }
    return ENTITIES[m.slice(1, -1)] ?? m;
  });

function sheetGrid(xml: string, shared: string[]): string[][] {
  const rows: string[][] = [];
  for (const rowMatch of xml.matchAll(/<row[^>]*?>([\s\S]*?)<\/row>/g)) {
    const cells: string[] = [];
    for (const c of rowMatch[1].matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
      const attrs = c[1];
      const inner = c[2] ?? '';
      const ref = /\br="([A-Z]+)\d+"/.exec(attrs)?.[1];
      let value = '';
      const t = /\bt="([^"]+)"/.exec(attrs)?.[1];
      if (t === 's') {
        const idx = Number(/<v>([^<]*)<\/v>/.exec(inner)?.[1] ?? -1);
        value = shared[idx] ?? '';
      } else if (t === 'inlineStr') {
        value = [...inner.matchAll(/<t[^>]*>([^<]*)<\/t>/g)].map((m) => m[1]).join('');
      } else if (t === 'str') {
        value = /<v>([^<]*)<\/v>/.exec(inner)?.[1] ?? '';
      } else {
        value = /<v>([^<]*)<\/v>/.exec(inner)?.[1] ?? '';
      }
      value = decodeEntities(value);
      if (ref) cells[colIndex(ref)] = value;
      else cells.push(value);
    }
    rows.push(cells);
  }
  return rows;
}

function partName(entries: ZipEntry[], target: string): string {
  const clean = target.replace(/^\//, '');
  const direct = entries.find((e) => e.name === clean);
  if (direct) return clean;
  // rels targets are relative to xl/ unless absolute
  const prefixed = `xl/${clean}`;
  return entries.some((e) => e.name === prefixed) ? prefixed : clean;
}

export function readXlsx(buf: Buffer): string[][] {
  const entries = readZipEntries(buf);
  const byName = (name: string): ZipEntry => {
    const e = entries.find((x) => x.name === name);
    if (!e) throw new Error(`xlsx is missing ${name}`);
    return e;
  };
  const findPart = (suffix: string): string => {
    const e = entries.find((x) => x.name.endsWith(suffix));
    if (!e) throw new Error(`xlsx is missing ${suffix}`);
    return e.name;
  };

  const workbookXml = entryData(buf, byName(findPart('xl/workbook.xml'))).toString('utf8');
  const relsXml = entryData(buf, byName(findPart('xl/_rels/workbook.xml.rels'))).toString('utf8');

  // first sheet without state="hidden"/"veryHidden", in workbook order
  const sheets = [...workbookXml.matchAll(/<sheet\b([^>]*?)\/?>/g)].map((m) => m[1]);
  const visible = sheets.find((attrs) => !/\bstate="(?:hidden|veryHidden)"/.test(attrs));
  if (!visible) throw new Error('xlsx has no visible sheet');
  const rid = /\br:id="([^"]+)"/.exec(visible)?.[1];
  if (!rid) throw new Error('workbook.xml sheet is missing its r:id');

  const target = new RegExp(`<Relationship[^>]*Id="${rid}"[^>]*Target="([^"]+)"`).exec(relsXml)?.[1]
    ?? new RegExp(`<Relationship[^>]*Target="([^"]+)"[^>]*Id="${rid}"`).exec(relsXml)?.[1];
  if (!target) throw new Error(`workbook.xml.rels has no target for ${rid}`);

  const sheetPart = partName(entries, target);
  const sharedName = entries.find((e) => e.name.endsWith('sharedStrings.xml'))?.name;
  const shared = sharedName ? sharedStrings(entryData(buf, byName(sharedName)).toString('utf8')) : [];
  return sheetGrid(entryData(buf, byName(sheetPart)).toString('utf8'), shared);
}
