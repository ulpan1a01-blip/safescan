import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openDb, upsertSignatures } from '../src/db.ts';
import { createHandlers, HttpError } from '../src/handlers.ts';
import { assertAllowed, collectAndroid, createAudit, parseDevices, parsePackages, parseProxy, parseVpn, systemIndicators, type Runner } from '../src/adb.ts';

// Синтетические фикстуры (не снимки реальных устройств).
const DEVICES = 'List of devices attached\nABC123  device usb:1-1 product:x model:Pixel_7 device:x transport_id:1\nXYZ789  unauthorized usb:1-2 transport_id:2\n\n';
const PROPS = '[ro.product.model]: [Pixel 7]\n[ro.product.manufacturer]: [Google]\n[ro.build.version.release]: [14]\n[ro.build.version.sdk]: [34]\n[ro.build.tags]: [release-keys]\n[ro.debuggable]: [0]\n[ro.secure]: [1]\n[ro.boot.verifiedbootstate]: [green]\n';
const PKGS = 'package:com.android.chrome  installer=com.android.vending\npackage:com.proxyall  installer=null\npackage:com.old.app\n';
const VPN = 'NetworkAgentInfo{ ni{[type: WIFI[], state: CONNECTED/CONNECTED]} }\nNetworkAgentInfo{ ni{[type: VPN[], state: CONNECTED/CONNECTED]} }\n';

function fakeRunner(over: Record<string, { stdout: string; code?: number }> = {}) {
  const calls: string[][] = [];
  const table: Record<string, { stdout: string; code?: number }> = {
    getprop: { stdout: PROPS }, 'pm list packages -i': { stdout: PKGS }, 'settings get global http_proxy': { stdout: 'null\n' },
    'dumpsys connectivity': { stdout: VPN }, 'which su': { stdout: '', code: 1 }, ...over,
  };
  const run: Runner = async (args) => {
    calls.push(args);
    if (args[0] === 'devices') return { stdout: DEVICES, code: 0 };
    const r = table[args[3]]; return { stdout: r?.stdout ?? '', code: r?.code ?? 0 };
  };
  return { run, calls };
}

test('парсеры: устройства, пакеты, прокси, VPN', () => {
  assert.deepEqual(parseDevices(DEVICES).map(d => [d.serial, d.state]), [['ABC123', 'device'], ['XYZ789', 'unauthorized']]);
  assert.equal(parseDevices(DEVICES)[0].model, 'Pixel 7');
  const apps = parsePackages(PKGS);
  assert.deepEqual([apps[0].installer, apps[1].installer, apps[2].installer], ['com.android.vending', null, undefined]);
  assert.equal(parseProxy('null\n'), null); assert.equal(parseProxy(':0'), null); assert.equal(parseProxy('10.0.0.1:8080'), '10.0.0.1:8080');
  assert.equal(parseVpn(VPN), true);
  assert.equal(parseVpn('NetworkAgentInfo{ ni{[type: WIFI[], state: CONNECTED/CONNECTED]} }'), false);
  assert.equal(parseVpn('неизвестный формат'), undefined);
});

test('без подтверждения владельца диагностика не запускается и это попадает в журнал', async () => {
  const { run, calls } = fakeRunner(); const audit = createAudit();
  await assert.rejects(collectAndroid(run, audit, 'ABC123', { ownerConfirmed: false }), /подтверждение/);
  assert.equal(calls.length, 0);
  assert.ok(audit.entries().some(e => e.action === 'consent_denied'));
});

test('полный сбор: снимок, прокси/VPN, журнал действий', async () => {
  const { run } = fakeRunner(); const audit = createAudit();
  const r = await collectAndroid(run, audit, 'ABC123', { ownerConfirmed: true });
  assert.equal(r.device.name, 'Google Pixel 7'); assert.equal(r.device.androidVersion, '14');
  assert.equal(r.snapshot.installedApps!.length, 3);
  assert.equal(r.snapshot.globalHttpProxy, null); assert.equal(r.snapshot.vpnActive, true);
  assert.deepEqual(r.snapshot.systemIndicators, []);
  assert.ok(audit.entries().some(e => e.action === 'consent_granted') && audit.entries().some(e => e.action === 'collect_done'));
});

test('выполняются только разрешённые read-only команды', async () => {
  const { run, calls } = fakeRunner();
  await collectAndroid(run, createAudit(), 'ABC123', { ownerConfirmed: true });
  for (const c of calls) assert.doesNotThrow(() => assertAllowed(c));
  assert.ok(!calls.flat().join(' ').match(/uninstall|rm |install|pm clear|su -c/));
});

test('allowlist отклоняет опасные команды и подозрительные серийники', () => {
  assert.throws(() => assertAllowed(['-s', 'ABC123', 'shell', 'pm uninstall com.a']), /не разрешена/);
  assert.throws(() => assertAllowed(['-s', 'ABC;rm', 'shell', 'getprop']), /не разрешена/);
  assert.throws(() => assertAllowed(['uninstall', 'com.a']), /не разрешена/);
});

test('сбой одной команды не превращается в «чисто»: поле остаётся undefined', async () => {
  const { run } = fakeRunner({ 'dumpsys connectivity': { stdout: '', code: 255 } });
  const r = await collectAndroid(run, createAudit(), 'ABC123', { ownerConfirmed: true });
  assert.equal(r.snapshot.vpnActive, undefined);
  assert.ok(r.notes.some(n => n.includes('VPN')));
});

test('неавторизованное и отсутствующее устройство дают понятные ошибки', async () => {
  const { run } = fakeRunner();
  await assert.rejects(collectAndroid(run, createAudit(), 'XYZ789', { ownerConfirmed: true }), /не авторизовано/);
  await assert.rejects(collectAndroid(run, createAudit(), 'NOPE1', { ownerConfirmed: true }), /не найдено/);
});

test('системные признаки: test-keys, su, разблокированный загрузчик', () => {
  const ind = systemIndicators({ 'ro.build.tags': 'test-keys', 'ro.boot.flash.locked': '0', 'ro.secure': '1' }, true);
  assert.equal(ind.length, 3);
});

test('handlers.collect: сбор + движок, совпадение com.proxyall с доп. признаком установки не из магазина', async () => {
  const db = openDb();
  upsertSignatures(db, JSON.parse(readFileSync(new URL('../../data/seed/signatures.json', import.meta.url), 'utf8')));
  const h = createHandlers(db, { runner: fakeRunner().run });
  const res = await h.collect('ABC123', { consent: true });
  assert.equal(res.scan.verdict, 'matches_found');
  assert.equal(res.scan.coverage.percent, 100);
  assert.ok(res.scan.findings[0].corroboration.length === 1);
  await assert.rejects(h.collect('ABC123', {}), (e: unknown) => e instanceof HttpError && e.status === 400);
});
