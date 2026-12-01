import { readFileSync, writeFileSync } from 'node:fs';
import { parseTable, buildSignatures } from './seedParser.ts';

const dir = new URL('../../data/seed/', import.meta.url);
const f1 = 'source_1_android_proxy_table.txt', f2 = 'source_2_ocr_copy.txt';
const sigs = buildSignatures(
  parseTable(readFileSync(new URL(f1, dir), 'utf8'), f1),
  parseTable(readFileSync(new URL(f2, dir), 'utf8'), f2),
);
writeFileSync(new URL('signatures.json', dir), JSON.stringify(sigs, null, 2));
console.log(`signatures: ${sigs.length}, conflicts: ${sigs.filter(s => s.flags.includes('conflict_between_sources')).length}`);
