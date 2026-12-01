import { fileURLToPath } from 'node:url';
// Express-обвязка. Логика — в handlers.ts (покрыта тестами). Запуск: npm run dev
import express from 'express';
import { readFileSync, existsSync, mkdirSync } from 'node:fs';
import { openDb, upsertSignatures, signatureStats } from './db.ts';
import { createHandlers, HttpError } from './handlers.ts';
import { createAudit } from './adb.ts';
import type { Signature } from './types.ts';

mkdirSync(new URL('../../data/', import.meta.url), { recursive: true });
const db = openDb(fileURLToPath(new URL('../../data/safescan.db', import.meta.url)));
const seed = new URL('../../data/seed/signatures.json', import.meta.url);
if (signatureStats(db).total === 0 && existsSync(seed)) upsertSignatures(db, JSON.parse(readFileSync(seed, 'utf8')) as Signature[]);

const h = createHandlers(db, { audit: createAudit(fileURLToPath(new URL('../../data/audit.log', import.meta.url))) });
const app = express();
const wrap = (fn: (req: express.Request) => unknown): express.RequestHandler => async (req, res) => {
  try { res.json(await fn(req)); }
  catch (e) { const st = e instanceof HttpError ? e.status : 500; res.status(st).json({ error: (e as Error).message }); }
};

app.post('/api/signatures/import', express.raw({ type: () => true, limit: '5mb' }),
  wrap(req => h.importFile(String(req.query.filename ?? ''), req.body as Buffer)));
app.get('/api/signatures', wrap(req => h.search(req.query as Record<string, string>)));
app.get('/api/signatures/stats', wrap(() => h.stats()));
app.get('/api/devices', wrap(() => h.devices()));
app.post('/api/devices/:serial/collect', express.json(), wrap(req => h.collect(req.params.serial, req.body)));
app.get('/api/audit', wrap(() => h.auditLog()));
app.get('/api/reports', wrap(() => h.reports()));
app.get('/api/reports/compare', wrap(req => h.compare(String(req.query.a), String(req.query.b))));
app.get('/api/reports/:id', wrap(req => h.report(req.params.id)));
app.get('/api/reports/:id/export', (req, res) => {
  try {
    const e = h.exportReport(req.params.id, String(req.query.format));
    const inline = req.query.inline === '1';
    res.setHeader('Content-Type', e.contentType);
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'");
    res.setHeader('Content-Disposition', `${inline ? 'inline' : 'attachment'}; filename="${e.filename}"`);
    res.send(e.body);
  } catch (e) { res.status(e instanceof HttpError ? e.status : 500).json({ error: (e as Error).message }); }
});
app.post('/api/scan', express.json({ limit: '5mb' }), wrap(req => h.scan(req.body)));

// По умолчанию только localhost: данные устройства не покидают компьютер.
app.use(express.static(fileURLToPath(new URL('../../dist/', import.meta.url))));
const port = Number(process.env.PORT ?? 3001);
app.listen(port, process.env.HOST ?? '127.0.0.1', () => console.log(`SafeScan API: http://127.0.0.1:${port}`));
