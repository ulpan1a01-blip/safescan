import { randomBytes } from 'node:crypto';
import type { Db } from './db.ts';
import type { Finding, ScanResult } from './types.ts';

export class ReportError extends Error {}

export interface ReportRecord {
  id: string; createdAt: string; source: 'adb' | 'manual'; platform: 'android' | 'ios';
  device: { serial?: string; name: string; androidVersion?: string } | null;
  appCount?: number; notes: string[]; signaturesTotal: number; scan: ScanResult;
}
export interface ReportSummary {
  id: string; createdAt: string; deviceName: string | null; serial: string | null; source: string;
  verdict: string; riskLevel: string | null; riskScore: number; coverage: number; findingsCount: number;
}

export const newReportId = (d = new Date()) =>
  'SCAN-' + d.toISOString().replace(/[-:T]/g, '').slice(0, 14) + '-' + randomBytes(2).toString('hex').toUpperCase();

export function saveReport(db: Db, r: ReportRecord): void {
  db.prepare(`INSERT INTO scans (id, created_at, serial, device_name, source, platform, verdict, risk_level, risk_score, coverage, findings_count, payload)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(r.id, r.createdAt, r.device?.serial ?? null, r.device?.name ?? null, r.source, r.platform, r.scan.verdict,
      r.scan.risk.level, r.scan.risk.score, r.scan.coverage.percent, r.scan.findings.length, JSON.stringify(r));
}

export function listReports(db: Db): ReportSummary[] {
  const rows = db.prepare('SELECT * FROM scans ORDER BY created_at DESC LIMIT 500').all() as unknown as Record<string, string | number | null>[];
  return rows.map(x => ({
    id: x.id as string, createdAt: x.created_at as string, deviceName: x.device_name as string | null, serial: x.serial as string | null,
    source: x.source as string, verdict: x.verdict as string, riskLevel: x.risk_level as string | null,
    riskScore: x.risk_score as number, coverage: x.coverage as number, findingsCount: x.findings_count as number,
  }));
}

export function getReport(db: Db, id: string): ReportRecord | null {
  const row = db.prepare('SELECT payload FROM scans WHERE id = ?').get(id) as { payload: string } | undefined;
  return row ? JSON.parse(row.payload) as ReportRecord : null;
}

// ---------- Экспорт ----------
const RISK_RU: Record<string, string> = { critical: 'Критический', high: 'Высокий', medium: 'Средний', low: 'Низкий', informational: 'Информационный' };
const VERDICT_RU: Record<string, string> = { matches_found: 'Найдены совпадения', no_matches: 'Совпадений не найдено', insufficient_data: 'Недостаточно данных' };

export const toJson = (r: ReportRecord) => JSON.stringify(r, null, 2);

/** CSV с защитой от formula injection (ячейки на = + - @ получают префикс) и BOM для Excel. */
export function toCsv(r: ReportRecord): string {
  const cell = (v: unknown) => {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  const head = ['report_id', 'created_at', 'device', 'signature', 'indicator_type', 'found_value', 'source', 'location', 'method', 'confidence', 'detected_at', 'explanation', 'corroboration'];
  const rows = r.scan.findings.map(f => [r.id, r.createdAt, r.device?.name ?? '', f.signatureLabel, f.indicatorType, f.foundValue, f.source, f.location, f.method, f.confidence, f.detectedAt, f.explanation, f.corroboration.join('; ')]);
  return '\ufeff' + [head, ...rows].map(row => row.map(cell).join(',')).join('\r\n') + '\r\n';
}

const esc = (v: unknown) => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));

function limitations(r: ReportRecord): string[] {
  const out = r.scan.coverage.checks.filter(c => !c.available).map(c => `Не выполнено: ${c.title}${c.reason ? ` — ${c.reason}` : ''}`);
  out.push('В базе нет хешей и подписей APK: совпадение по имени package не является подтверждением.');
  out.push('Наличие пакета не означает, что он запущен или используется.');
  if (r.platform === 'ios') out.push('iOS не позволяет обычным приложениям читать список установленных программ и сетевые настройки.');
  return out;
}

function recommendations(r: ReportRecord): string[] {
  if (r.scan.verdict === 'insufficient_data') return ['Повторите проверку после подключения устройства и подтверждения отладки по USB, чтобы получить недостающие данные.'];
  if (r.scan.verdict === 'no_matches') return ['Отсутствие совпадений со списком не гарантирует отсутствия читов: список ограничен.', 'Для полной картины дополните базу и повторите проверку.'];
  return ['Проверьте найденные приложения вручную: источник установки, подпись, поведение. Совпадение имени пакета — повод для проверки, а не доказательство.',
    'Оцените независимые признаки (источник установки, прокси, VPN) отдельно от самого совпадения.', 'Приложения автоматически не удаляются: решение принимает владелец устройства.'];
}

export function toHtml(r: ReportRecord): string {
  const li = (a: string[]) => a.length ? `<ul>${a.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : '<p>—</p>';
  const finding = (f: Finding) => `<div class="f"><b>${esc(f.signatureLabel)}</b> <code>${esc(f.foundValue)}</code>
    <table><tr><td>Тип индикатора</td><td>${esc(f.indicatorType)}</td></tr><tr><td>Источник сигнатуры</td><td>${esc(f.source)}</td></tr>
    <tr><td>Место обнаружения</td><td>${esc(f.location)}</td></tr><tr><td>Время</td><td>${esc(f.detectedAt)}</td></tr>
    <tr><td>Метод проверки</td><td>${esc(f.method)}</td></tr><tr><td>Уверенность</td><td>${f.confidence === 'low' ? 'низкая' : 'средняя'}</td></tr>
    <tr><td>Объяснение</td><td>${esc(f.explanation)}</td></tr>${f.corroboration.length ? `<tr><td>Доп. признаки</td><td>${esc(f.corroboration.join('; '))}</td></tr>` : ''}</table></div>`;
  const src = r.source === 'adb' ? 'USB/ADB: только команды чтения (getprop, pm list packages -i, settings get, dumpsys connectivity, which su)' : 'Данные устройства, введённые вручную (JSON)';
  return `<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Отчёт ${esc(r.id)}</title>
<style>body{font:14px/1.5 system-ui,sans-serif;max-width:820px;margin:24px auto;padding:0 16px;color:#111}h1{font-size:22px}h2{font-size:16px;margin-top:22px;border-bottom:1px solid #ccc}
table{border-collapse:collapse;width:100%;margin:6px 0}td{border:1px solid #ddd;padding:4px 8px;vertical-align:top}td:first-child{width:32%;color:#555}.f{border:1px solid #e0a0a0;border-radius:6px;padding:8px;margin:8px 0;break-inside:avoid}code{background:#f2f2f2;padding:0 4px}</style></head><body>
<h1>Отчёт проверки SafeScan</h1>
<h2>1–3. Идентификатор, дата, устройство</h2><table><tr><td>Идентификатор проверки</td><td>${esc(r.id)}</td></tr><tr><td>Дата и время</td><td>${esc(r.createdAt)}</td></tr>
<tr><td>Устройство</td><td>${esc(r.device?.name ?? 'Нет данных')}${r.device?.androidVersion ? `, Android ${esc(r.device.androidVersion)}` : ''}</td></tr>
<tr><td>Платформа</td><td>${esc(r.platform)}</td></tr><tr><td>Проверено приложений</td><td>${r.appCount ?? 'Нет данных'}</td></tr><tr><td>Записей в базе на момент проверки</td><td>${r.signaturesTotal}</td></tr></table>
<h2>4. Источники диагностических данных</h2><p>${esc(src)}</p>
<h2>5. Выполненные проверки</h2><ul>${r.scan.coverage.checks.map(c => `<li>${c.available ? 'выполнена' : 'недоступна'}: ${esc(c.title)}</li>`).join('')}</ul><p>Покрытие доступных проверок: ${r.scan.coverage.percent}% (отдельно от оценки риска)</p>
<h2>6. Количество совпадений</h2><p>${r.scan.findings.length} — ${esc(VERDICT_RU[r.scan.verdict])}</p>
<h2>7. Подробности обнаруженных индикаторов</h2>${r.scan.findings.length ? r.scan.findings.map(finding).join('') : '<p>Нет совпадений.</p>'}${li(r.scan.deviceSignals)}
<h2>8. Уровень риска</h2><p>${r.scan.risk.level ? `${esc(RISK_RU[r.scan.risk.level])} (${r.scan.risk.score})` : 'Нет данных'}</p>${li(r.scan.risk.breakdown)}
<h2>9. Ограничения проверки</h2>${li([...limitations(r), ...r.notes])}
<h2>10. Рекомендации по дальнейшей проверке</h2>${li(recommendations(r))}
</body></html>`;
}

// ---------- Сравнение двух отчётов одного устройства ----------
const fkey = (f: Finding) => `${f.indicatorType}|${f.foundValue}`;

export function compareReports(x: ReportRecord, y: ReportRecord) {
  if (!x.device?.serial || x.device.serial !== y.device?.serial)
    throw new ReportError('Сравнивать можно только отчёты одного и того же устройства, полученные через ADB');
  const [a, b] = x.createdAt <= y.createdAt ? [x, y] : [y, x];
  const ak = new Map(a.scan.findings.map(f => [fkey(f), f])), bk = new Map(b.scan.findings.map(f => [fkey(f), f]));
  const diff = (p: string[], q: string[]) => q.filter(s => !p.includes(s));
  return {
    older: { id: a.id, createdAt: a.createdAt }, newer: { id: b.id, createdAt: b.createdAt },
    newFindings: [...bk].filter(([k]) => !ak.has(k)).map(([, f]) => f),
    resolvedFindings: [...ak].filter(([k]) => !bk.has(k)).map(([, f]) => f),
    unchangedFindings: [...bk].filter(([k]) => ak.has(k)).map(([, f]) => f),
    risk: { from: a.scan.risk.level, to: b.scan.risk.level, scoreFrom: a.scan.risk.score, scoreTo: b.scan.risk.score },
    coverage: { from: a.scan.coverage.percent, to: b.scan.coverage.percent },
    appCount: { from: a.appCount ?? null, to: b.appCount ?? null },
    signalsAdded: diff(a.scan.deviceSignals, b.scan.deviceSignals), signalsRemoved: diff(b.scan.deviceSignals, a.scan.deviceSignals),
    warnings: [
      ...(a.signaturesTotal !== b.signaturesTotal ? [`База сигнатур изменилась (${a.signaturesTotal} → ${b.signaturesTotal}): часть различий может быть вызвана обновлением базы`] : []),
      ...(a.scan.coverage.percent !== b.scan.coverage.percent ? ['Покрытие проверок различается: сравнение неполное'] : []),
    ],
  };
}
