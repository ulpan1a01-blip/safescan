import { DatabaseSync } from 'node:sqlite';
import type { IndicatorType, Signature, SignatureFlag, SourceRef } from './types.ts';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS signatures (
  id TEXT PRIMARY KEY, indicator_type TEXT NOT NULL, value TEXT NOT NULL, label TEXT NOT NULL,
  platform TEXT NOT NULL, flags TEXT NOT NULL DEFAULT '[]', note TEXT,
  UNIQUE (indicator_type, value)
);
CREATE TABLE IF NOT EXISTS signature_sources (
  signature_id TEXT NOT NULL REFERENCES signatures(id), file TEXT NOT NULL, line INTEGER NOT NULL, raw TEXT NOT NULL,
  UNIQUE (signature_id, file, line)
);
CREATE TABLE IF NOT EXISTS signature_alt_values (
  signature_id TEXT NOT NULL REFERENCES signatures(id), value TEXT NOT NULL, file TEXT NOT NULL, line INTEGER NOT NULL, raw TEXT NOT NULL,
  UNIQUE (signature_id, value, file, line)
);
CREATE TABLE IF NOT EXISTS imports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL, format TEXT NOT NULL, imported_at TEXT NOT NULL,
  total INTEGER NOT NULL, added INTEGER NOT NULL, merged INTEGER NOT NULL, rejected INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY, created_at TEXT NOT NULL, serial TEXT, device_name TEXT, source TEXT NOT NULL, platform TEXT NOT NULL,
  verdict TEXT NOT NULL, risk_level TEXT, risk_score INTEGER NOT NULL, coverage INTEGER NOT NULL, findings_count INTEGER NOT NULL,
  payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_serial ON scans(serial, created_at);
CREATE INDEX IF NOT EXISTS idx_sig_value ON signatures(value);
`;

export type Db = DatabaseSync;

export function openDb(path = ':memory:'): Db {
  const db = new DatabaseSync(path);
  db.exec('PRAGMA foreign_keys = ON');
  db.exec(SCHEMA);
  return db;
}

export function upsertSignatures(db: Db, sigs: Signature[]): { added: number; merged: number } {
  let added = 0, merged = 0;
  const find = db.prepare('SELECT flags FROM signatures WHERE id = ?');
  const ins = db.prepare('INSERT INTO signatures (id, indicator_type, value, label, platform, flags, note) VALUES (?,?,?,?,?,?,?)');
  const updFlags = db.prepare('UPDATE signatures SET flags = ? WHERE id = ?');
  const insSrc = db.prepare('INSERT OR IGNORE INTO signature_sources (signature_id, file, line, raw) VALUES (?,?,?,?)');
  const insAlt = db.prepare('INSERT OR IGNORE INTO signature_alt_values (signature_id, value, file, line, raw) VALUES (?,?,?,?,?)');

  db.exec('BEGIN');
  try {
    for (const s of sigs) {
      const row = find.get(s.id) as { flags: string } | undefined;
      if (row) {
        // Запись уже есть: значение и название не трогаем, добавляем только происхождение и флаги.
        const flags = new Set<SignatureFlag>(JSON.parse(row.flags));
        s.flags.forEach(f => flags.add(f));
        updFlags.run(JSON.stringify([...flags]), s.id);
        merged++;
      } else {
        ins.run(s.id, s.indicatorType, s.value, s.label, s.platform, JSON.stringify(s.flags), s.note ?? null);
        added++;
      }
      for (const r of s.sources) insSrc.run(s.id, r.file, r.line, r.raw);
      for (const a of s.altValues) insAlt.run(s.id, a.value, a.source.file, a.source.line, a.source.raw);
    }
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  return { added, merged };
}

interface SigRow { id: string; indicator_type: IndicatorType; value: string; label: string; platform: 'android' | 'any'; flags: string; note: string | null }

function hydrate(db: Db, rows: SigRow[]): Signature[] {
  const srcStmt = db.prepare('SELECT file, line, raw FROM signature_sources WHERE signature_id = ? ORDER BY file, line');
  const altStmt = db.prepare('SELECT value, file, line, raw FROM signature_alt_values WHERE signature_id = ?');
  return rows.map(r => ({
    id: r.id, indicatorType: r.indicator_type, value: r.value, label: r.label, platform: r.platform,
    flags: JSON.parse(r.flags) as SignatureFlag[], note: r.note ?? undefined,
    sources: srcStmt.all(r.id) as unknown as SourceRef[],
    altValues: (altStmt.all(r.id) as unknown as { value: string; file: string; line: number; raw: string }[])
      .map(a => ({ value: a.value, source: { file: a.file, line: a.line, raw: a.raw } })),
  }));
}

export function loadSignatures(db: Db): Signature[] {
  return hydrate(db, db.prepare('SELECT * FROM signatures ORDER BY label, value').all() as unknown as SigRow[]);
}

export interface SearchQuery { q?: string; type?: IndicatorType; flag?: SignatureFlag; limit?: number; offset?: number }

export function searchSignatures(db: Db, query: SearchQuery): { total: number; items: Signature[] } {
  const where: string[] = []; const args: (string | number)[] = [];
  if (query.q) {
    const like = `%${query.q.toLowerCase().replace(/[\\%_]/g, c => '\\' + c)}%`;
    where.push("(lower(value) LIKE ? ESCAPE '\\' OR lower(label) LIKE ? ESCAPE '\\')"); args.push(like, like);
  }
  if (query.type) { where.push('indicator_type = ?'); args.push(query.type); }
  if (query.flag) { where.push('flags LIKE ?'); args.push(`%"${query.flag}"%`); }
  const w = where.length ? 'WHERE ' + where.join(' AND ') : '';
  const total = (db.prepare(`SELECT COUNT(*) AS n FROM signatures ${w}`).get(...args) as { n: number }).n;
  const limit = Math.min(Math.max(query.limit ?? 50, 1), 500), offset = Math.max(query.offset ?? 0, 0);
  const rows = db.prepare(`SELECT * FROM signatures ${w} ORDER BY label, value LIMIT ? OFFSET ?`).all(...args, limit, offset) as unknown as SigRow[];
  return { total, items: hydrate(db, rows) };
}

export function recordImport(db: Db, r: { filename: string; format: string; total: number; added: number; merged: number; rejected: number }) {
  db.prepare('INSERT INTO imports (filename, format, imported_at, total, added, merged, rejected) VALUES (?,?,?,?,?,?,?)')
    .run(r.filename, r.format, new Date().toISOString(), r.total, r.added, r.merged, r.rejected);
}

export function signatureStats(db: Db) {
  const byType = db.prepare('SELECT indicator_type AS type, COUNT(*) AS n FROM signatures GROUP BY indicator_type').all();
  const total = (db.prepare('SELECT COUNT(*) AS n FROM signatures').get() as { n: number }).n;
  const conflicts = (db.prepare("SELECT COUNT(*) AS n FROM signatures WHERE flags LIKE '%conflict_between_sources%'").get() as { n: number }).n;
  const sources = (db.prepare('SELECT COUNT(DISTINCT file) AS n FROM signature_sources').get() as { n: number }).n;
  return { total, byType, conflicts, sources };
}
