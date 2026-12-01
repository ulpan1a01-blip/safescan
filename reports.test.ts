import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openDb, upsertSignatures } from '../src/db.ts';
import { createHandlers, HttpError } from '../src/handlers.ts';
import { compareReports, getReport, listReports, newReportId, saveReport, toCsv, toHtml, toJson, ReportError, type ReportRecord } from '../src/reports.ts';
import { detect } from '../src/engine.ts';
import type { Signature } from '../src/types.ts';
import type { Runner } from '../src/adb.ts';

const sigs: Signature[] = JSON.parse(readFileSync(new URL('../../data/seed/signatures.json', import.meta.url), 'utf8'));
const mk = (apps: string[], at: string, serial = 'ABC123', total = 42): ReportRecord => ({
  id: newReportId(new Date(at)), createdAt: at, source: 'adb', platform: 'android',
  device: { serial, name: 'Google Pixel 7', androidVersion: '14' }, appCount: apps.length, notes: [], signaturesTotal: total,
  scan: detect(sigs, { platform: 'android', installedApps: apps.map(a => ({ packageId: a, installer: null })), globalHttpProxy: null, vpnActive: false, systemIndicators: [] }, new Date(at)),
});
const fresh = () => { const db = openDb(); upsertSignatures(db, sigs); return db; };

test('история: сохранение, список и чтение отчёта без потерь', () => {
  const db = openDb(); const r = mk(['com.proxyall'], '2026-10-20T10:00:00Z');
  saveReport(db, r);
  assert.equal(listReports(db)[0].findingsCount, 1);
  assert.deepEqual(getReport(db, r.id), JSON.parse(JSON.stringify(r))); // JSON не хранит undefined
  assert.equal(getReport(db, 'SCAN-nope'), null);
});

test('CSV: формулы экранируются, кавычки и запятые корректны, есть BOM', () => {
  const r = mk(['com.proxyall'], '2026-10-20T10:00:00Z');
  r.scan.findings[0].signatureLabel = '=HYPERLINK("http://x")';
  r.scan.findings[0].explanation = 'a, b';
  const csv = toCsv(r);
  assert.ok(csv.startsWith('\ufeffreport_id,'));
  assert.ok(csv.includes(`"'=HYPERLINK(""http://x"")"`));
  assert.ok(csv.includes('"a, b"'));
});

test('HTML-отчёт: экранирует данные и содержит все разделы ТЗ', () => {
  const r = mk(['com.proxyall'], '2026-10-20T10:00:00Z');
  r.scan.findings[0].signatureLabel = '<script>alert(1)</script>';
  const html = toHtml(r);
  assert.ok(!html.includes('<script>alert(1)'));
  assert.ok(html.includes('&lt;script&gt;'));
  for (const h of ['Идентификатор проверки', 'Источники диагностических данных', 'Выполненные проверки', 'Количество совпадений', 'Уровень риска', 'Ограничения проверки', 'Рекомендации по дальнейшей проверке'])
    assert.ok(html.includes(h), h);
  assert.ok(html.includes('не является подтверждением'));
  assert.equal(JSON.parse(toJson(r)).id, r.id);
});

test('отчёт без данных не выглядит «чистым»', () => {
  const r = mk([], '2026-10-20T10:00:00Z');
  r.scan = detect(sigs, { platform: 'android' });
  const html = toHtml(r);
  assert.ok(html.includes('Недостаточно данных')); assert.ok(html.includes('Не выполнено:'));
});

test('сравнение: новые, устранённые и неизменные совпадения; порядок по времени', () => {
  const a = mk(['com.proxyall', 'com.dripclient.proxy'], '2026-10-20T10:00:00Z');
  const b = mk(['com.proxyall', 'com.snoopy.proxy'], '2026-10-21T10:00:00Z', 'ABC123', 45);
  const c = compareReports(b, a); // порядок аргументов не важен
  assert.equal(c.older.id, a.id);
  assert.deepEqual(c.newFindings.map(f => f.foundValue), ['com.snoopy.proxy']);
  assert.deepEqual(c.resolvedFindings.map(f => f.foundValue), ['com.dripclient.proxy']);
  assert.deepEqual(c.unchangedFindings.map(f => f.foundValue), ['com.proxyall']);
  assert.ok(c.warnings.some(w => w.includes('База сигнатур изменилась')));
});

test('сравнение разных устройств и ручных отчётов запрещено', () => {
  const a = mk([], '2026-10-20T10:00:00Z', 'AAA'), b = mk([], '2026-10-21T10:00:00Z', 'BBB');
  assert.throws(() => compareReports(a, b), ReportError);
  const manual = { ...a, device: null };
  assert.throws(() => compareReports(manual, a), ReportError);
});

test('handlers: ручная проверка и сбор через ADB сохраняют отчёты, экспорт и сравнение работают', async () => {
  const run: Runner = async (args) => {
    if (args[0] === 'devices') return { stdout: 'List of devices attached\nABC123  device model:Pixel_7\n', code: 0 };
    const out: Record<string, string> = { getprop: '[ro.product.model]: [Pixel 7]\n', 'pm list packages -i': 'package:com.proxyall  installer=null\n', 'settings get global http_proxy': 'null', 'dumpsys connectivity': 'NetworkAgentInfo{ type: WIFI }', 'which su': '' };
    return { stdout: out[args[3]] ?? '', code: args[3] === 'which su' ? 1 : 0 };
  };
  const h = createHandlers(fresh(), { runner: run });
  const r1 = await h.collect('ABC123', { consent: true });
  const r2 = await h.collect('ABC123', { consent: true });
  const manual = h.scan({ platform: 'android', installedApps: [] });
  assert.equal(h.reports().length, 3);
  assert.equal(h.exportReport(r1.reportId, 'csv').contentType.startsWith('text/csv'), true);
  assert.equal(h.compare(r1.reportId, r2.reportId).unchangedFindings.length, 1);
  assert.throws(() => h.compare(r1.reportId, manual.reportId), (e: unknown) => e instanceof HttpError && e.status === 400);
  assert.throws(() => h.exportReport(r1.reportId, 'exe'), (e: unknown) => e instanceof HttpError && e.status === 400);
  assert.throws(() => h.report('../../etc/passwd'), (e: unknown) => e instanceof HttpError && e.status === 404);
});
