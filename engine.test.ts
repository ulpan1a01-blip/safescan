import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { detect } from '../src/engine.ts';
import { parseTable, buildSignatures } from '../src/seedParser.ts';
import type { DeviceSnapshot, Signature } from '../src/types.ts';

const seed = new URL('../../data/seed/', import.meta.url);
const read = (f: string) => readFileSync(new URL(f, seed), 'utf8');
const sigs: Signature[] = buildSignatures(
  parseTable(read('source_1_android_proxy_table.txt'), 'source_1'),
  parseTable(read('source_2_ocr_copy.txt'), 'source_2'),
);
const android = (apps: DeviceSnapshot['installedApps'], extra: Partial<DeviceSnapshot> = {}): DeviceSnapshot =>
  ({ platform: 'android', installedApps: apps, ...extra });

// ---- Парсер и база ----
test('в базе 39 Android-пакетов и 3 shell-артефакта, значения не изменены', () => {
  assert.equal(sigs.filter(s => s.indicatorType === 'android_package').length, 39);
  assert.equal(sigs.filter(s => s.indicatorType === 'shell_artifact').length, 3);
  assert.ok(sigs.some(s => s.value === 'com.Sx2.Team.Ban'));
});
test('расхождения между источниками найдены ровно у трёх записей', () => {
  const c = sigs.filter(s => s.flags.includes('conflict_between_sources')).map(s => s.label).sort();
  assert.deepEqual(c, ['MthTeam', 'Netflix', 'Proxy Free']);
});
test('лишние пробелы OCR не считаются расхождением (Sx2 Team Ban)', () => {
  assert.ok(!sigs.find(s => s.label === 'Sx2 Team Ban')!.flags.includes('conflict_between_sources'));
});
test('нестандартные форматы и ⚠️ помечены', () => {
  assert.ok(sigs.find(s => s.value === 'Prf.Cheats')!.flags.includes('nonstandard_format'));
  assert.ok(sigs.find(s => s.value === 'com.facebook.lite')!.flags.includes('source_warning'));
});

// ---- Движок ----
test('точное совпадение даёт finding с доказательствами, но не «подтверждено»', () => {
  const r = detect(sigs, android([{ packageId: 'com.proxyall', installer: 'com.android.vending' }]));
  assert.equal(r.verdict, 'matches_found');
  assert.equal(r.findings[0].confidence, 'medium');
  assert.equal(r.findings[0].location, 'Список установленных приложений');
  assert.notEqual(r.risk.level, 'critical');
});
test('настоящие Spotify/Netflix не совпадают с look-alike пакетами', () => {
  const r = detect(sigs, android([{ packageId: 'com.spotify.music' }, { packageId: 'com.netflix.mediaclient' }]));
  assert.equal(r.verdict, 'no_matches');
});
test('регистр важен: com.ProxyAll не совпадает с com.proxyall', () => {
  assert.equal(detect(sigs, android([{ packageId: 'com.ProxyAll' }])).findings.length, 0);
});
test('Facebook Lite — только слабое совпадение, риск informational', () => {
  const r = detect(sigs, android([{ packageId: 'com.facebook.lite', installer: 'com.android.vending' }]));
  assert.equal(r.findings[0].confidence, 'low');
  assert.equal(r.risk.level, 'informational');
});
test('вариант из второго источника (com.proxy.tree) помечается как слабое совпадение', () => {
  const r = detect(sigs, android([{ packageId: 'com.proxy.tree' }]));
  assert.equal(r.findings[0].confidence, 'low');
  assert.match(r.findings[0].explanation, /расходятся/);
});
test('независимые признаки повышают риск, а VPN/прокси без совпадений — нет', () => {
  const alone = detect(sigs, android([], { vpnActive: true, globalHttpProxy: '10.0.0.1:8080' }));
  assert.equal(alone.risk.level, null);
  assert.equal(alone.deviceSignals.length, 2);
  const base = detect(sigs, android([{ packageId: 'com.proxyall', installer: 'com.android.vending' }]));
  const more = detect(sigs, android([{ packageId: 'com.proxyall', installer: null }], { vpnActive: true, globalHttpProxy: 'x:1' }));
  assert.ok(more.risk.score > base.risk.score);
});
test('shell-артефакты (u0_aXXX@localhost) не сопоставляются автоматически', () => {
  const r = detect(sigs, android([{ packageId: 'u0_a576@localhost' }]));
  assert.equal(r.findings.length, 0);
});
test('нет данных ≠ чисто: без списка приложений вердикт insufficient_data', () => {
  const r = detect(sigs, { platform: 'android' });
  assert.equal(r.verdict, 'insufficient_data');
  assert.equal(r.risk.level, null);
  assert.equal(r.coverage.percent, 0);
});
test('iOS: проверки недоступны, это прямо указано', () => {
  const r = detect(sigs, { platform: 'ios' });
  assert.equal(r.verdict, 'insufficient_data');
  assert.equal(r.coverage.percent, 0);
  assert.match(r.coverage.checks[0].reason!, /iOS/);
});
test('покрытие считается отдельно от риска', () => {
  const r = detect(sigs, android([{ packageId: 'com.example.safe', installer: 'com.android.vending' }]));
  assert.equal(r.coverage.percent, 40); // пакеты + установщик есть; прокси, VPN и система не собраны
  assert.equal(r.verdict, 'no_matches');
});
