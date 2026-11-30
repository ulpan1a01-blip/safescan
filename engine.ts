import type {
  CheckStatus, DeviceSnapshot, Finding, RiskLevel, ScanResult, Signature,
} from './types.ts';

const STORE_INSTALLERS = new Set([
  'com.android.vending', 'com.sec.android.app.samsungapps', 'com.amazon.venezia',
]);

const WEIGHTS = { match: 25, weakMatch: 10, sideload: 15, globalProxy: 15, vpn: 10 };

function levelFor(score: number): RiskLevel {
  // 'critical' намеренно недостижим: он требует подтверждения по хешу/сертификату,
  // а в текущей базе таких индикаторов нет. Совпадение по имени пакета — не доказательство.
  if (score >= 60) return 'high';
  if (score >= 35) return 'medium';
  if (score >= 15) return 'low';
  return 'informational';
}

function buildChecks(s: DeviceSnapshot): CheckStatus[] {
  const iosReason = 'iOS не отдаёт обычным приложениям список пакетов и сетевые настройки; в базе только Android-индикаторы';
  const android = s.platform === 'android';
  const mk = (id: string, title: string, ok: boolean, why: string): CheckStatus =>
    ({ id, title, available: android && ok, reason: android ? (ok ? undefined : why) : iosReason });
  return [
    mk('package_exact_match', 'Точное совпадение package со списком', s.installedApps !== undefined, 'список приложений не собран'),
    mk('installer_source', 'Источник установки приложения', !!s.installedApps?.some(a => a.installer !== undefined), 'установщик не получен'),
    mk('proxy_setting', 'Глобальный прокси в настройках', s.globalHttpProxy !== undefined, 'настройка не получена'),
    mk('vpn_state', 'Состояние VPN', s.vpnActive !== undefined, 'состояние VPN не получено'),
    mk('system_integrity', 'Признаки изменения системы', s.systemIndicators !== undefined, 'системные свойства не получены'),
  ];
}

export function detect(signatures: Signature[], snapshot: DeviceSnapshot, now = new Date()): ScanResult {
  const checks = buildChecks(snapshot);
  const coverage = {
    percent: Math.round((checks.filter(c => c.available).length / checks.length) * 100),
    checks,
  };
  const deviceSignals: string[] = [];
  if (snapshot.platform === 'android') {
    if (snapshot.globalHttpProxy) deviceSignals.push(`В настройках задан глобальный прокси: ${snapshot.globalHttpProxy}`);
    if (snapshot.vpnActive) deviceSignals.push('Активно VPN-подключение (само по себе не нарушение)');
    for (const i of snapshot.systemIndicators ?? []) deviceSignals.push(`Системный признак: ${i} (информационно, не доказательство читов)`);
  }

  if (!checks[0].available) {
    return {
      verdict: 'insufficient_data', findings: [], deviceSignals, coverage,
      risk: { level: null, score: 0, breakdown: ['Основная проверка недоступна — оценка риска не вычислялась'] },
    };
  }

  // Только точное, регистрозависимое сравнение полного package. Без нечёткого поиска.
  const index = new Map<string, { sig: Signature; viaAlt: boolean }>();
  for (const sig of signatures) {
    if (sig.indicatorType !== 'android_package') continue; // shell-артефакты не сопоставляются автоматически
    index.set(sig.value, { sig, viaAlt: false });
  }
  for (const sig of signatures) {
    if (sig.indicatorType !== 'android_package') continue;
    for (const alt of sig.altValues) if (!index.has(alt.value)) index.set(alt.value, { sig, viaAlt: true });
  }

  const findings: Finding[] = [];
  const breakdown: string[] = [];
  let score = 0;

  for (const app of snapshot.installedApps ?? []) {
    const hit = index.get(app.packageId);
    if (!hit) continue;
    const { sig, viaAlt } = hit;
    const weak = viaAlt || sig.flags.includes('source_warning') || sig.flags.includes('conflict_between_sources');
    const corroboration: string[] = [];
    let pts = weak ? WEIGHTS.weakMatch : WEIGHTS.match;

    if (app.installer !== undefined && (app.installer === null || !STORE_INSTALLERS.has(app.installer))) {
      corroboration.push(app.installer === null ? 'Установлено не из магазина (установщик не указан)' : `Установщик: ${app.installer}`);
      pts += WEIGHTS.sideload;
    }

    const why: string[] = [`Package «${app.packageId}» полностью совпал с записью «${sig.label}» из списка.`];
    if (viaAlt) why.push('Совпало с вариантом значения из второго источника; источники расходятся — нужна ручная проверка.');
    else if (sig.flags.includes('conflict_between_sources')) why.push('Значение этой записи в источниках расходится — достоверность снижена.');
    if (sig.flags.includes('source_warning')) why.push('Автор списка сам пометил запись предупреждением: возможен легальный пакет.');
    why.push('Хеша или подписи для подтверждения в базе нет; наличие пакета не означает, что прокси активен.');

    findings.push({
      signatureId: sig.id, signatureLabel: sig.label, indicatorType: sig.indicatorType,
      source: `${sig.sources[0].file}:${sig.sources[0].line}`,
      foundValue: app.packageId, location: 'Список установленных приложений',
      detectedAt: now.toISOString(), method: 'Точное сравнение package',
      confidence: weak ? 'low' : 'medium', explanation: why.join(' '), corroboration,
    });
    score += pts;
    breakdown.push(`${app.packageId}: +${pts}${weak ? ' (ослабленное совпадение)' : ''}`);
  }

  // Сетевые признаки учитываются только как дополнение к уже найденному совпадению.
  if (findings.length > 0) {
    if (snapshot.globalHttpProxy) { score += WEIGHTS.globalProxy; breakdown.push(`Глобальный прокси: +${WEIGHTS.globalProxy}`); }
    if (snapshot.vpnActive) { score += WEIGHTS.vpn; breakdown.push(`Активный VPN: +${WEIGHTS.vpn}`); }
  }
  score = Math.min(score, 100);

  return {
    verdict: findings.length ? 'matches_found' : 'no_matches',
    findings, deviceSignals, coverage,
    risk: findings.length
      ? { level: levelFor(score), score, breakdown }
      : { level: null, score: 0, breakdown: ['Совпадений со списком не найдено (это не гарантия отсутствия читов)'] },
  };
}
