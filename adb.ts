// Безопасный модуль работы с ADB. Только чтение, только фиксированные команды, без shell-интерполяции.
import { execFile } from 'node:child_process';
import { appendFileSync } from 'node:fs';
import type { DeviceSnapshot, InstalledApp } from './types.ts';

export class AdbError extends Error {}
export interface RunResult { stdout: string; code: number }
export type Runner = (args: string[]) => Promise<RunResult>;

/** Единственные команды оболочки устройства, которые вообще можно выполнить (все — чтение). */
export const ALLOWED_SHELL = [
  'getprop', 'pm list packages -i', 'settings get global http_proxy', 'dumpsys connectivity', 'which su',
] as const;
const SERIAL_RE = /^[A-Za-z0-9._:-]{1,64}$/;

export function assertAllowed(args: string[]): void {
  const listing = args.length === 2 && args[0] === 'devices' && args[1] === '-l';
  const shell = args.length === 4 && args[0] === '-s' && SERIAL_RE.test(args[1]) && args[2] === 'shell' && (ALLOWED_SHELL as readonly string[]).includes(args[3]);
  if (!listing && !shell) throw new AdbError(`Команда ADB не разрешена: ${args.join(' ')}`);
}

export const defaultRunner: Runner = (args) => new Promise((resolve, reject) => {
  execFile('adb', args, { timeout: 30_000, maxBuffer: 20 * 1024 * 1024 }, (err, stdout) => {
    const e = err as (NodeJS.ErrnoException & { code?: number | string }) | null;
    if (e?.code === 'ENOENT') return reject(new AdbError('adb не найден. Установите: brew install android-platform-tools'));
    resolve({ stdout: String(stdout), code: e ? (typeof e.code === 'number' ? e.code : 1) : 0 });
  });
});

export interface Audit { log(action: string, detail?: string): void; entries(): { at: string; action: string; detail?: string }[] }
export function createAudit(file?: string): Audit {
  const list: { at: string; action: string; detail?: string }[] = [];
  return {
    log(action, detail) {
      const e = { at: new Date().toISOString(), action, detail }; list.push(e);
      if (file) try { appendFileSync(file, JSON.stringify(e) + '\n'); } catch { /* журнал не должен ломать проверку */ }
    },
    entries: () => list.slice(-500),
  };
}

// ---------- Парсеры (чистые функции) ----------
export interface AdbDevice { serial: string; state: string; model?: string }

export function parseDevices(out: string): AdbDevice[] {
  return out.split(/\r?\n/).slice(1).map(l => l.trim()).filter(Boolean).flatMap(l => {
    const [serial, state, ...rest] = l.split(/\s+/);
    if (!serial || !state || serial.startsWith('*')) return [];
    return [{ serial, state, model: rest.join(' ').match(/model:(\S+)/)?.[1]?.replace(/_/g, ' ') }];
  });
}

export function parseProps(out: string): Record<string, string> {
  const props: Record<string, string> = {};
  for (const m of out.matchAll(/^\[([^\]]+)\]: \[(.*)\]$/gm)) props[m[1]] = m[2];
  return props;
}

export function parsePackages(out: string): InstalledApp[] {
  const apps: InstalledApp[] = [];
  for (const l of out.split(/\r?\n/)) {
    const m = l.trim().match(/^package:(\S+?)(?:\s+installer=(\S+))?(?:\s|$)/);
    if (!m) continue;
    apps.push({ packageId: m[1], installer: m[2] === undefined ? undefined : m[2] === 'null' ? null : m[2] });
  }
  return apps;
}

export function parseProxy(out: string): string | null {
  const v = out.trim();
  return !v || v === 'null' || v === ':0' ? null : v;
}

/** true/false только если формат вывода распознан; иначе undefined («не удалось определить»). */
export function parseVpn(out: string): boolean | undefined {
  const agents = out.split(/\r?\n/).filter(l => /NetworkAgentInfo/.test(l));
  if (agents.length === 0) return undefined;
  return agents.some(l => /\bVPN\b/.test(l) && /CONNECTED/.test(l));
}

export function systemIndicators(p: Record<string, string>, suFound: boolean): string[] {
  const out: string[] = [];
  if (p['ro.build.tags']?.includes('test-keys')) out.push('сборка подписана тестовыми ключами (test-keys)');
  if (p['ro.debuggable'] === '1') out.push('отладочная сборка (ro.debuggable=1)');
  if (p['ro.secure'] === '0') out.push('ro.secure=0');
  if (p['ro.boot.verifiedbootstate'] && p['ro.boot.verifiedbootstate'] !== 'green') out.push(`Verified Boot: ${p['ro.boot.verifiedbootstate']}`);
  if (p['ro.boot.flash.locked'] === '0') out.push('загрузчик разблокирован');
  if (suFound) out.push('найден исполняемый файл su');
  return out;
}

// ---------- Сбор данных ----------
export interface DeviceInfo { serial: string; name: string; androidVersion?: string; sdk?: string }
export interface CollectResult { device: DeviceInfo; snapshot: DeviceSnapshot; notes: string[] }

export async function listDevices(run: Runner, audit: Audit): Promise<AdbDevice[]> {
  const args = ['devices', '-l']; assertAllowed(args); audit.log('adb_command', args.join(' '));
  return parseDevices((await run(args)).stdout);
}

export async function collectAndroid(run: Runner, audit: Audit, serial: string, consent: { ownerConfirmed?: boolean } | undefined): Promise<CollectResult> {
  if (!SERIAL_RE.test(serial ?? '')) throw new AdbError('Некорректный серийный номер устройства');
  if (consent?.ownerConfirmed !== true) {
    audit.log('consent_denied', serial);
    throw new AdbError('Нужно явное подтверждение: устройство принадлежит вам или владелец дал согласие на диагностику');
  }
  audit.log('consent_granted', serial);

  const dev = (await listDevices(run, audit)).find(d => d.serial === serial);
  if (!dev) throw new AdbError('Устройство не найдено. Проверьте USB-кабель и отладку по USB');
  if (dev.state === 'unauthorized') throw new AdbError('Устройство не авторизовано: подтвердите запрос отладки по USB на экране телефона');
  if (dev.state !== 'device') throw new AdbError(`Устройство в состоянии «${dev.state}», диагностика невозможна`);

  const notes: string[] = [];
  const shell = async (cmd: typeof ALLOWED_SHELL[number], title: string, okCodes: number[] = [0]): Promise<string | undefined> => {
    const args = ['-s', serial, 'shell', cmd]; assertAllowed(args); audit.log('adb_command', `${serial}: ${cmd}`);
    try {
      const r = await run(args);
      if (!okCodes.includes(r.code)) { notes.push(`${title}: команда завершилась с ошибкой`); return undefined; }
      return r.stdout;
    } catch (e) { if (e instanceof AdbError) throw e; notes.push(`${title}: не удалось выполнить`); return undefined; }
  };

  const propsOut = await shell('getprop', 'Системные свойства');
  const pkgOut = await shell('pm list packages -i', 'Список приложений');
  const proxyOut = await shell('settings get global http_proxy', 'Глобальный прокси');
  const vpnOut = await shell('dumpsys connectivity', 'Состояние VPN');
  const suOut = await shell('which su', 'Проверка su', [0, 1]);

  const props = propsOut !== undefined ? parseProps(propsOut) : undefined;
  let vpnActive: boolean | undefined;
  if (vpnOut !== undefined) { vpnActive = parseVpn(vpnOut); if (vpnActive === undefined) notes.push('Состояние VPN: формат вывода не распознан'); }

  const snapshot: DeviceSnapshot = {
    platform: 'android',
    installedApps: pkgOut !== undefined ? parsePackages(pkgOut) : undefined,
    globalHttpProxy: proxyOut !== undefined ? parseProxy(proxyOut) : undefined,
    vpnActive,
    systemIndicators: props && suOut !== undefined ? systemIndicators(props, suOut.trim().length > 0) : undefined,
  };
  const name = [props?.['ro.product.manufacturer'], props?.['ro.product.model']].filter(Boolean).join(' ') || dev.model || serial;
  audit.log('collect_done', `${serial}: приложений ${snapshot.installedApps?.length ?? 'нет данных'}, заметок ${notes.length}`);
  return { device: { serial, name, androidVersion: props?.['ro.build.version.release'], sdk: props?.['ro.build.version.sdk'] }, snapshot, notes };
}
