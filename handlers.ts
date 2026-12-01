import { detect } from './engine.ts';
import { loadSignatures, recordImport, searchSignatures, signatureStats, upsertSignatures, type Db, type SearchQuery } from './db.ts';
import { importText, LIMITS } from './importer.ts';
import { compareReports, getReport, listReports, newReportId, ReportError, saveReport, toCsv, toHtml, toJson, type ReportRecord } from './reports.ts';
import { AdbError, collectAndroid, createAudit, defaultRunner, listDevices, type Audit, type Runner } from './adb.ts';
import type { DeviceSnapshot, IndicatorType, SignatureFlag } from './types.ts';

export class HttpError extends Error { status: number; constructor(status: number, msg: string) { super(msg); this.status = status; } }

export function createHandlers(db: Db, opts: { runner?: Runner; audit?: Audit } = {}) {
  const run = opts.runner ?? defaultRunner;
  const audit = opts.audit ?? createAudit();
  const adb = async <T>(fn: () => Promise<T>): Promise<T> => {
    try { return await fn(); } catch (e) { if (e instanceof AdbError) throw new HttpError(400, e.message); throw e; }
  };
  const save = (rec: Omit<ReportRecord, 'id' | 'createdAt' | 'signaturesTotal'>): string => {
    const full: ReportRecord = { ...rec, id: newReportId(), createdAt: new Date().toISOString(), signaturesTotal: signatureStats(db).total };
    saveReport(db, full); return full.id;
  };
  const rep = (id: string): ReportRecord => {
    const r = /^SCAN-[0-9]{14}-[0-9A-F]{4}$/.test(id) ? getReport(db, id) : null;
    if (!r) throw new HttpError(404, 'Отчёт не найден'); return r;
  };
  return {
    reports: () => listReports(db),
    report: (id: string) => rep(id),
    compare(a: string, b: string) { try { return compareReports(rep(a), rep(b)); } catch (e) { if (e instanceof ReportError) throw new HttpError(400, e.message); throw e; } },
    exportReport(id: string, format: string) {
      const r = rep(id);
      if (format === 'json') return { contentType: 'application/json; charset=utf-8', filename: `${r.id}.json`, body: toJson(r) };
      if (format === 'csv') return { contentType: 'text/csv; charset=utf-8', filename: `${r.id}.csv`, body: toCsv(r) };
      if (format === 'html') return { contentType: 'text/html; charset=utf-8', filename: `${r.id}.html`, body: toHtml(r) };
      throw new HttpError(400, 'format: json | csv | html');
    },
    devices: () => adb(() => listDevices(run, audit)),
    auditLog: () => audit.entries(),
    collect: (serial: string, body: { consent?: unknown } | undefined) => adb(async () => {
      const c = await collectAndroid(run, audit, serial, { ownerConfirmed: body?.consent === true });
      const scan = detect(loadSignatures(db), c.snapshot);
      const reportId = save({ source: 'adb', platform: 'android', device: c.device, appCount: c.snapshot.installedApps?.length, notes: c.notes, scan });
      return { device: c.device, notes: c.notes, scan, reportId };
    }),
    importFile(filename: string, body: Buffer | string) {
      const size = typeof body === 'string' ? Buffer.byteLength(body) : body.length;
      if (size > LIMITS.maxBytes) throw new HttpError(413, 'Файл больше 5 МБ');
      let res;
      try { res = importText(filename, typeof body === 'string' ? body : body.toString('utf8')); }
      catch (e) { throw new HttpError(400, (e as Error).message); }
      const { added, merged } = upsertSignatures(db, res.accepted);
      recordImport(db, { filename, format: res.format, total: res.total, added, merged, rejected: res.rejected.length });
      return { format: res.format, total: res.total, added, merged, rejected: res.rejected.length, rejectedItems: res.rejected.slice(0, 100) };
    },
    search(q: Record<string, string | undefined>) {
      const query: SearchQuery = {
        q: q.q, type: q.type as IndicatorType | undefined, flag: q.flag as SignatureFlag | undefined,
        limit: q.limit ? Number(q.limit) : undefined, offset: q.offset ? Number(q.offset) : undefined,
      };
      return searchSignatures(db, query);
    },
    stats: () => signatureStats(db),
    scan(snapshot: unknown) {
      const s = snapshot as DeviceSnapshot;
      if (!s || (s.platform !== 'android' && s.platform !== 'ios')) throw new HttpError(400, 'platform: android | ios');
      if (s.installedApps !== undefined && (!Array.isArray(s.installedApps) || s.installedApps.some(a => typeof a?.packageId !== 'string')))
        throw new HttpError(400, 'installedApps: массив объектов с packageId');
      const result = detect(loadSignatures(db), s);
      const reportId = save({ source: 'manual', platform: s.platform, device: null, appCount: s.installedApps?.length, notes: [], scan: result });
      return { ...result, reportId };
    },
  };
}
