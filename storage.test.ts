import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openDb, upsertSignatures, loadSignatures, searchSignatures, signatureStats } from '../src/db.ts';
import { importText, validate } from '../src/importer.ts';
import { createHandlers, HttpError } from '../src/handlers.ts';
import type { Signature } from '../src/types.ts';

const seed: Signature[] = JSON.parse(readFileSync(new URL('../../data/seed/signatures.json', import.meta.url), 'utf8'));
const freshDb = () => { const db = openDb(); upsertSignatures(db, seed); return db; };

// Синтетические данные — не из реальной базы.
const FAKE_HASH = 'a'.repeat(64);

test('сид загружается в SQLite без потерь и повторная загрузка ничего не дублирует', () => {
  const db = freshDb();
  assert.equal(signatureStats(db).total, 42);
  const again = upsertSignatures(db, seed);
  assert.deepEqual(again, { added: 0, merged: 42 });
  assert.equal(signatureStats(db).total, 42);
  assert.equal(loadSignatures(db).find(s => s.value === 'com.proxyall')!.sources.length, 2);
});

test('данные из БД сохраняют конфликты и альтернативные значения', () => {
  const s = loadSignatures(freshDb()).find(x => x.label === 'Proxy Free')!;
  assert.ok(s.flags.includes('conflict_between_sources'));
  assert.equal(s.altValues[0].value, 'com.proxy.tree');
});

test('поиск и фильтры', () => {
  const db = freshDb();
  assert.equal(searchSignatures(db, { q: 'dreamxiter' }).total, 2);
  assert.equal(searchSignatures(db, { type: 'shell_artifact' }).total, 3);
  assert.equal(searchSignatures(db, { flag: 'conflict_between_sources' }).total, 3);
  assert.equal(searchSignatures(db, { q: '%' }).total, 0); // спецсимвол LIKE экранирован
});

test('импорт JSON: валидные принимаются, мусор отклоняется с причиной', () => {
  const r = importText('t.json', JSON.stringify([
    { value: 'com.test.synthetic', label: 'Synthetic' },
    { value: FAKE_HASH, type: 'sha256' },
    { value: 'not a package' },
    { value: 'x.y', type: 'weird' },
    42,
  ]));
  assert.equal(r.accepted.length, 2);
  assert.equal(r.rejected.length, 3);
  assert.match(r.rejected[1].reason, /неизвестный тип/);
});

test('импорт CSV с кавычками и обязательной колонкой value', () => {
  const r = importText('t.csv', 'value,label,type\ncom.test.one,"Name, with comma",\nbad value,x,\nevil.example.org,Dom,domain\n');
  assert.equal(r.accepted.length, 2);
  assert.equal(r.accepted[0].label, 'Name, with comma');
  assert.equal(r.accepted[1].indicatorType, 'domain');
  assert.equal(r.rejected.length, 1);
  assert.throws(() => importText('t.csv', 'a,b\n1,2'), /value/);
});

test('импорт TXT: «Название — значение», просто значение, комментарии', () => {
  const r = importText('t.txt', '# комментарий\nMy App — com.test.app\ncom.test.other\n192.168.1.300\n');
  assert.equal(r.accepted.length, 2);
  assert.equal(r.accepted[0].label, 'My App');
  assert.equal(r.rejected.length, 1); // 192.168.1.300 — неверный IPv4
});

test('TXT в формате исходной таблицы разбирается так же, как сид', () => {
  const text = readFileSync(new URL('../../data/seed/source_1_android_proxy_table.txt', import.meta.url), 'utf8');
  assert.equal(importText('again.txt', text).accepted.length, 42);
});

test('валидаторы: домен, URL, IPv4, управляющие символы, длина', () => {
  assert.equal(validate('domain', 'example.org'), null);
  assert.ok(validate('domain', 'exa mple'));
  assert.ok(validate('url', 'javascript:alert(1)'));
  assert.equal(validate('ipv4', '10.0.0.255'), null);
  assert.ok(validate('ipv4', '10.0.0.256'));
  assert.ok(validate('android_package', 'com.a\u0000b'));
  assert.ok(validate('android_package', 'com.' + 'a'.repeat(300)));
});

test('повторный импорт объединяет происхождение, значение и название не меняются', () => {
  const db = freshDb();
  const h = createHandlers(db);
  const res = h.importFile('extra.json', JSON.stringify([{ value: 'com.proxyall', label: 'Другое имя' }, { value: 'com.test.new' }]));
  assert.equal(res.added, 1); assert.equal(res.merged, 1);
  const s = loadSignatures(db).find(x => x.value === 'com.proxyall')!;
  assert.equal(s.label, 'HG Cheats');
  assert.ok(s.sources.some(x => x.file === 'extra.json'));
});

test('обработчики: ограничения размера, формата и сканирование', () => {
  const h = createHandlers(freshDb());
  assert.throws(() => h.importFile('big.txt', Buffer.alloc(5 * 1024 * 1024 + 1)), (e: unknown) => e instanceof HttpError && e.status === 413);
  assert.throws(() => h.importFile('x.exe', 'abc'), (e: unknown) => e instanceof HttpError && e.status === 400);
  assert.throws(() => h.scan({ platform: 'windows' }), (e: unknown) => e instanceof HttpError && e.status === 400);
  const r = h.scan({ platform: 'android', installedApps: [{ packageId: 'com.proxyall', installer: null }] });
  assert.equal(r.verdict, 'matches_found');
});
