import type { Signature, SignatureFlag, SourceRef } from './types.ts';

const EMOJI = /<a?:[A-Za-z0-9_]+:\d+>/g;
const KNOWN_PREFIXES = ['com.', 'br.', 'io.'];

export interface ParsedLine {
  section: 'PROXIES' | 'LOCALHOST / TERMUX';
  label: string;
  value: string;
  warning: boolean;
  note?: string;
  ref: SourceRef;
}

export function parseTable(text: string, file: string): ParsedLine[] {
  const out: ParsedLine[] = [];
  let section = '';
  text.split(/\r?\n/).forEach((rawLine, i) => {
    const line = rawLine.replace(EMOJI, '').trim();
    if (!line) return;
    if (line.startsWith('#')) { section = line.replace(/^#+\s*/, '').trim().toUpperCase(); return; }
    const ref: SourceRef = { file, line: i + 1, raw: rawLine };
    const warning = line.includes('⚠');
    const clean = line.replace(/⚠️?/g, '').replace(/^»\s*/, '').trim();
    if (section === 'PROXIES') {
      const m = clean.match(/^(.+?)\s+[—–-]\s+(\S.*)$/);
      if (m) out.push({ section, label: m[1].trim(), value: m[2].trim(), warning, ref });
    } else if (section === 'LOCALHOST / TERMUX') {
      const m = clean.match(/^(\S+@localhost)(?:\s+[—–-]\s+(.+))?$/);
      if (m) out.push({ section, label: m[2]?.trim() ?? 'localhost', value: m[1], warning, note: m[2]?.trim(), ref });
    }
    // раздел OBSERVAÇÕES и прочее — не сигнатуры
  });
  return out;
}

const compact = (s: string) => s.replace(/\s+/g, '');
const normLabel = (s: string) => s.replace(/[’‘]/g, "'").toLowerCase().trim();

/** Основной источник — без изменений значений; второй — только для поиска расхождений. */
export function buildSignatures(primary: ParsedLine[], secondary: ParsedLine[]): Signature[] {
  const secByLabel = new Map(secondary.filter(l => l.section === 'PROXIES').map(l => [normLabel(l.label), l]));
  const byId = new Map<string, Signature>();

  for (const l of primary) {
    const isShell = l.section === 'LOCALHOST / TERMUX';
    const indicatorType = isShell ? 'shell_artifact' : 'android_package';
    const id = `${indicatorType}:${l.value}`;
    const flags: SignatureFlag[] = [];
    if (l.warning) flags.push('source_warning');
    if (isShell) flags.push('unstable_identifier');
    else if (!KNOWN_PREFIXES.some(p => l.value.startsWith(p))) flags.push('nonstandard_format');

    const sig: Signature = byId.get(id) ?? {
      id, indicatorType, value: l.value, label: l.label, platform: 'android',
      flags: [], altValues: [], sources: [], note: l.note,
    };
    sig.sources.push(l.ref);
    for (const f of flags) if (!sig.flags.includes(f)) sig.flags.push(f);

    const other = isShell ? undefined : secByLabel.get(normLabel(l.label));
    if (other) {
      sig.sources.push(other.ref);
      // расхождение — только если отличается не одними пробелами (OCR вставляет пробелы)
      if (compact(other.value) !== compact(l.value)) {
        sig.altValues.push({ value: other.value, source: other.ref });
        if (!sig.flags.includes('conflict_between_sources')) sig.flags.push('conflict_between_sources');
      }
    }
    byId.set(id, sig);
  }
  return [...byId.values()];
}
