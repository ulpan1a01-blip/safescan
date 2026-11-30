import { parseTable, buildSignatures } from './seedParser.ts';
import type { IndicatorType, Signature, SignatureFlag } from './types.ts';

export const LIMITS = { maxBytes: 5 * 1024 * 1024, maxRows: 100_000, maxValueLen: 256 };
export type ImportFormat = 'json' | 'csv' | 'txt';
export interface Rejected { line: number; raw: string; reason: string }
export interface ImportResult { format: ImportFormat; total: number; accepted: Signature[]; rejected: Rejected[] }

const TYPES: IndicatorType[] = ['android_package', 'shell_artifact', 'domain', 'ipv4', 'url', 'sha256'];
const PKG_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/;
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const KNOWN_PREFIXES = ['com.', 'br.', 'io.'];

/** Тип выводится только там, где однозначно. Домены нужно указывать явно (client.by похож и на package). */
export function inferType(value: string): IndicatorType {
  if (value.endsWith('@localhost')) return 'shell_artifact';
  if (/^[a-f0-9]{64}$/i.test(value)) return 'sha256';
  if (/^https?:\/\//i.test(value)) return 'url';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return 'ipv4';
  return 'android_package';
}

export function validate(type: IndicatorType, value: string): string | null {
  if (!value) return 'пустое значение';
  if (value.length > LIMITS.maxValueLen) return `значение длиннее ${LIMITS.maxValueLen} символов`;
  if (/[\u0000-\u001f\u007f]/.test(value)) return 'управляющие символы в значении';
  switch (type) {
    case 'android_package': return PKG_RE.test(value) ? null : 'не похоже на Android package (ожидается вид a.b.c)';
    case 'shell_artifact': return /^\S+@localhost$/.test(value) ? null : 'ожидается вид имя@localhost';
    case 'domain': return DOMAIN_RE.test(value) ? null : 'некорректное доменное имя';
    case 'ipv4': return value.split('.').length === 4 && value.split('.').every(o => /^\d{1,3}$/.test(o) && +o <= 255) ? null : 'некорректный IPv4';
    case 'url': try { return ['http:', 'https:'].includes(new URL(value).protocol) ? null : 'допустимы только http/https'; } catch { return 'некорректный URL'; }
    case 'sha256': return /^[a-f0-9]{64}$/i.test(value) ? null : 'SHA-256 должен содержать 64 hex-символа';
  }
}

function makeSig(type: IndicatorType, value: string, label: string | undefined, file: string, line: number, raw: string): Signature {
  const flags: SignatureFlag[] = [];
  if (type === 'shell_artifact') flags.push('unstable_identifier');
  if (type === 'android_package' && !KNOWN_PREFIXES.some(p => value.startsWith(p))) flags.push('nonstandard_format');
  return {
    id: `${type}:${value}`, indicatorType: type, value, label: label?.trim() || value,
    platform: type === 'android_package' || type === 'shell_artifact' ? 'android' : 'any',
    flags, altValues: [], sources: [{ file, line, raw }],
  };
}

function splitCsv(line: string): string[] {
  const out: string[] = []; let cur = ''; let q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) { if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') q = false; else cur += c; }
    else if (c === '"') q = true; else if (c === ',') { out.push(cur); cur = ''; } else cur += c;
  }
  out.push(cur); return out.map(s => s.trim());
}

export function importText(filename: string, content: string): ImportResult {
  if (Buffer.byteLength(content) > LIMITS.maxBytes) throw new Error('Файл больше 5 МБ');
  const ext = filename.toLowerCase().split('.').pop();
  if (ext !== 'json' && ext !== 'csv' && ext !== 'txt') throw new Error('Поддерживаются только .json, .csv, .txt');
  const accepted: Signature[] = []; const rejected: Rejected[] = [];
  let total = 0;

  const add = (line: number, raw: string, value: unknown, label?: unknown, type?: unknown) => {
    total++;
    if (total > LIMITS.maxRows) throw new Error(`Больше ${LIMITS.maxRows} записей`);
    if (typeof value !== 'string') return void rejected.push({ line, raw, reason: 'значение должно быть строкой' });
    const v = value.trim();
    if (type !== undefined && type !== '' && !TYPES.includes(type as IndicatorType))
      return void rejected.push({ line, raw, reason: `неизвестный тип «${String(type)}»` });
    const t = (type ? type : inferType(v)) as IndicatorType;
    const err = validate(t, v);
    if (err) return void rejected.push({ line, raw, reason: err });
    accepted.push(makeSig(t, v, typeof label === 'string' ? label : undefined, filename, line, raw));
  };

  if (ext === 'json') {
    let data: unknown;
    try { data = JSON.parse(content); } catch { throw new Error('Некорректный JSON'); }
    const list = Array.isArray(data) ? data : (data as { signatures?: unknown })?.signatures;
    if (!Array.isArray(list)) throw new Error('Ожидается массив или объект {"signatures": [...]}');
    list.forEach((it, i) => {
      const raw = JSON.stringify(it);
      if (typeof it === 'string') add(i + 1, raw, it);
      else if (it && typeof it === 'object') { const o = it as Record<string, unknown>; add(i + 1, raw, o.value, o.label, o.type ?? o.indicatorType); }
      else rejected.push({ line: i + 1, raw, reason: 'элемент должен быть строкой или объектом' }), total++;
    });
  } else if (ext === 'csv') {
    const lines = content.split(/\r?\n/);
    const header = splitCsv(lines[0] ?? '').map(h => h.toLowerCase());
    const vi = header.indexOf('value');
    if (vi < 0) throw new Error('В CSV нужна колонка value');
    const li = header.indexOf('label'), ti = header.indexOf('type');
    lines.slice(1).forEach((raw, i) => {
      if (!raw.trim()) return;
      const c = splitCsv(raw);
      add(i + 2, raw, c[vi], li >= 0 ? c[li] : undefined, ti >= 0 ? c[ti] : undefined);
    });
  } else {
    if (/^#\s*PROXIES/im.test(content)) {
      // формат исходной таблицы «Название — package» с разделами
      const parsed = parseTable(content, filename);
      for (const s of buildSignatures(parsed, [])) { total++; const err = validate(s.indicatorType, s.value); err ? rejected.push({ line: s.sources[0].line, raw: s.sources[0].raw, reason: err }) : accepted.push(s); }
    } else {
      content.split(/\r?\n/).forEach((raw, i) => {
        const line = raw.trim();
        if (!line || line.startsWith('#')) return;
        const m = line.match(/^(.+?)\s+[—–-]\s+(\S.*)$/);
        m ? add(i + 1, raw, m[2], m[1]) : add(i + 1, raw, line);
      });
    }
  }
  return { format: ext, total, accepted, rejected };
}
