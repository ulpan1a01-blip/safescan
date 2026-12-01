import { useEffect, useState } from 'react';
import { Home, ScanSearch, Boxes, Database, Settings2, Network, History, FileText, Cog, Shield } from 'lucide-react';
import { BarChart, Bar, LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer } from 'recharts';
import { api, type AdbDevice, type Comparison, type DeviceInfo, type ReportSummary, type ScanResult, type Sig } from './api';

const NAV = [
  { id: 'home', t: 'Главная', i: Home }, { id: 'scan', t: 'Проверка телефона', i: ScanSearch },
  { id: 'apps', t: 'Анализ приложений', i: Boxes }, { id: 'db', t: 'База хост-кодов', i: Database },
  { id: 'system', t: 'Системные изменения', i: Settings2 }, { id: 'net', t: 'Сетевая аналитика', i: Network },
  { id: 'history', t: 'История проверок', i: History }, { id: 'reports', t: 'Отчёты', i: FileText }, { id: 'settings', t: 'Настройки', i: Cog },
];
const NO_DATA = 'Нет данных';
const RISK_COLOR: Record<string, string> = { critical: 'text-red-400', high: 'text-red-400', medium: 'text-orange-400', low: 'text-yellow-300', informational: 'text-sky-300' };
const RISK_RU: Record<string, string> = { critical: 'Критический', high: 'Высокий', medium: 'Средний', low: 'Низкий', informational: 'Информационный' };

export default function App() {
  const [page, setPage] = useState('home');
  const [menu, setMenu] = useState(false);
  const navigate = (id: string) => { setPage(id); setMenu(false); window.scrollTo(0, 0); };
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [device, setDevice] = useState<{ info: DeviceInfo; at: string } | null>(null);
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><span className="brand-icon"><Shield size={25}/></span><div>SafeScan<small>DEVICE SECURITY</small></div><button className="menu-toggle" aria-expanded={menu} onClick={() => setMenu(!menu)}>☰</button></div>
        <nav className={menu ? "navigation open" : "navigation"}>
          {NAV.map(n => (
            <button key={n.id} onClick={() => navigate(n.id)}
              className={`flex items-center gap-3 whitespace-nowrap rounded-xl px-3 py-2 text-left text-sm ${page === n.id ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:bg-white/5'}`}>
              <n.i size={18} /> {n.t}
            </button>))}
        </nav>
      </aside>
      <main className="workspace">
        <header className="topbar"><span>SafeScan / {NAV.find(n => n.id === page)?.t}</span><span className="status-pill"><Shield size={15}/> Диагностика</span></header>
        {page === 'home' && <HomePage scan={scan} device={device} go={navigate} />}
        {page === 'scan' && <ScanPage onResult={setScan} onDevice={(info) => setDevice({ info, at: new Date().toISOString() })} result={scan} />}
        {page === 'db' && <DbPage />}
        {page === 'history' && <HistoryPage />}
        {page === 'reports' && <ReportsPage />}
        {!['home', 'scan', 'db', 'history', 'reports'].includes(page) && <Stub title={NAV.find(n => n.id === page)!.t} />}
      </main>
    </div>
  );
}

function HomePage({ scan, device, go }: { scan: ScanResult | null; device: { info: DeviceInfo; at: string } | null; go: (p: string) => void }) {
  const [stats, setStats] = useState<Awaited<ReturnType<typeof api.stats>> | null>(null);
  const [err, setErr] = useState('');
  const [hist, setHist] = useState<ReportSummary[]>([]);
  useEffect(() => { api.stats().then(setStats).catch(e => setErr(e.message)); api.reports().then(setHist).catch(() => {}); }, [scan]);
  const verdict = !scan ? NO_DATA : scan.verdict === 'matches_found' ? 'Найдены совпадения' : scan.verdict === 'no_matches' ? 'Совпадений не найдено' : 'Недостаточно данных';
  const color = !scan || scan.verdict === 'insufficient_data' ? 'text-slate-400' : scan.verdict === 'matches_found' ? 'text-red-400' : 'text-emerald-400';
  return (
    <div className="space-y-6">
      <div className="card hero flex flex-wrap items-center justify-between gap-4">
        <div><div className="eyebrow">ЦЕНТР БЕЗОПАСНОСТИ</div><h1 className="text-2xl font-bold">Проверка на читы и модификации</h1>
          <p className="text-sm text-slate-400">Сравнение данных устройства с базой индикаторов. Совпадение — повод для проверки, а не доказательство.</p></div>
        <button onClick={() => go('scan')} className="rounded-xl bg-indigo-600 px-5 py-2 font-semibold hover:bg-indigo-500">Начать проверку</button>
      </div>
      {err && <div className="card text-red-300">API недоступен: {err}. Запустите сервер (npm run dev).</div>}
      <div className="grid gap-4 md:grid-cols-3">
        <div className="card"><div className="text-sm text-slate-400">Статус последней проверки</div><div className={`mt-2 text-xl font-semibold ${color}`}>{verdict}</div>
          <div className="mt-2 text-sm text-slate-400">Устройство: {device ? `${device.info.name}, Android ${device.info.androidVersion ?? NO_DATA}` : NO_DATA}</div>
          <div className="text-sm text-slate-400">Последняя проверка: {device ? new Date(device.at).toLocaleString('ru-RU') : NO_DATA}</div></div>
        <div className="card"><div className="text-sm text-slate-400">Совпадений</div><div className="mt-2 text-3xl font-bold">{scan ? scan.findings.length : NO_DATA}</div></div>
        <div className="card"><div className="text-sm text-slate-400">Уровень риска / покрытие проверок</div>
          <div className={`mt-2 text-xl font-semibold ${scan?.risk.level ? RISK_COLOR[scan.risk.level] : 'text-slate-400'}`}>{scan?.risk.level ? RISK_RU[scan.risk.level] : NO_DATA}</div>
          <div className="text-sm text-slate-400">{scan ? `Покрытие: ${scan.coverage.percent}%` : ''}</div></div>
      </div>
      <div className="card"><div className="mb-2 font-semibold">История сканирования (оценка риска)</div>
        {hist.length === 0 ? <div className="text-slate-400">{NO_DATA}</div> :
          <div className="h-44"><ResponsiveContainer><LineChart data={[...hist].reverse().map(h => ({ t: new Date(h.createdAt).toLocaleDateString('ru-RU'), score: h.riskScore, findings: h.findingsCount }))}>
            <XAxis dataKey="t" stroke="#94a3b8" /><YAxis stroke="#94a3b8" allowDecimals={false} /><Tooltip />
            <Line dataKey="score" name="Оценка риска" stroke="#7c5cff" /><Line dataKey="findings" name="Совпадений" stroke="#f87171" /></LineChart></ResponsiveContainer></div>}</div>
      <div className="card">
        <div className="mb-2 font-semibold">База индикаторов: {stats ? `${stats.total} записей, источников: ${stats.sources}, конфликтов: ${stats.conflicts}` : NO_DATA}</div>
        <div className="h-48">{stats && <ResponsiveContainer><BarChart data={stats.byType}><XAxis dataKey="type" stroke="#94a3b8" /><YAxis stroke="#94a3b8" allowDecimals={false} /><Tooltip /><Bar dataKey="n" fill="#7c5cff" radius={[6, 6, 0, 0]} /></BarChart></ResponsiveContainer>}</div>
      </div>
    </div>
  );
}

const SAMPLE = JSON.stringify({ platform: 'android', installedApps: [{ packageId: 'com.example.app', installer: 'com.android.vending' }], globalHttpProxy: null, vpnActive: false }, null, 2);


function iosEvidence(report: any) {
  const out: {type:string;value:string;path:string}[] = [];
  const walk = (v: any, path: string, depth: number) => {
    if (depth > 30 || out.length >= 5000 || path.length > 300) return;
    if (typeof v === 'string' && v.length <= 2048) {
      const key = path.split('.').pop() ?? '';
      let type = '';
      if (/^(domain|hostname|host|remoteHost|serverName)$/i.test(key) && /^(?:[a-z0-9-]+\.)+[a-z]{2,63}$/i.test(v)) type = 'domain';
      else if (/^(ip|remoteAddress|remoteIP|serverIP|host)$/i.test(key) && /^\d{1,3}(\.\d{1,3}){3}$/.test(v) && v.split('.').every(x=>Number(x)<=255)) type = 'ipv4';
      else if (/^(url|requestURL|remoteURL)$/i.test(key) && /^https?:\/\//i.test(v)) type = 'url';
      else if (/^sha256$/i.test(key) && /^[a-f0-9]{64}$/i.test(v)) type = 'sha256';
      if (type) out.push({type,value:v,path});
    } else if (v && typeof v === 'object') {
      for (const [k,x] of Object.entries(v)) walk(x,path+'.'+k,depth+1);
    }
  };
  walk(report,'report',0);
  return out;
}

function parseDeviceReport(raw: string) {
  const input = raw.replace(/^\uFEFF/, '').trim();
  let parsed: any;
  try { parsed = JSON.parse(input); } catch {
    const newline = input.indexOf('\n');
    if (newline < 0) throw new Error('Некорректный JSON или отчёт Apple');
    const header = JSON.parse(input.slice(0, newline));
    const body = JSON.parse(input.slice(newline + 1));
    parsed = { ...header, ...body };
  }
  if (parsed?.platform === 'android') return parsed;
  if (parsed && (parsed.platform === 'ios' || parsed.platform === 2 || /iPhone OS|iPadOS/i.test(String(parsed.os_version ?? parsed.osVersion?.train ?? '')))) {
    return { platform: 'ios', iosEvidence: iosEvidence(parsed), analyticsSummary: [
      ['Процесс', parsed.procName ?? parsed.app_name],
      ['Версия ОС', parsed.os_version ?? parsed.osVersion?.train],
      ['Модель', parsed.modelCode],
      ['Bundle ID', parsed.bundleInfo?.CFBundleIdentifier ?? parsed.bundleID],
      ['Тип исключения', parsed.exception?.type],
      ['Причина завершения', parsed.termination?.indicator],
      ['Подсистема сбоя', parsed.os_fault?.subsystem],
      ['roots_installed (значение отчёта, не доказательство jailbreak)', parsed.roots_installed],
    ].filter(([,v]) => typeof v === 'string' || typeof v === 'number').map(([k,v]) => String(k) + ': ' + String(v).slice(0,300)) };
  }
  throw new Error('Не удалось определить формат устройства');
}

function ScanPage({ onResult, onDevice, result }: { onResult: (r: ScanResult) => void; onDevice: (d: DeviceInfo) => void; result: ScanResult | null }) {
  const [text, setText] = useState(''); const [err, setErr] = useState(''); const [iosSummary, setIosSummary] = useState<string[]>([]);
  const [devs, setDevs] = useState<AdbDevice[] | null>(null); const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false); const [notes, setNotes] = useState<string[]>([]);
  const find = async () => { setErr(''); try { setDevs(await api.devices()); } catch (e) { setErr((e as Error).message); } };
  const check = async (serial: string) => {
    setErr(''); setNotes([]); setBusy(true);
    try { const r = await api.collect(serial, consent); onDevice(r.device); setNotes(r.notes); onResult(r.scan); }
    catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };
  const run = async () => { if (!consent) { setErr('Подтвердите согласие владельца устройства.'); return; } setErr(''); try { setIosSummary([]); const report = parseDeviceReport(text); if (report.analyticsSummary) { setIosSummary(report.analyticsSummary); onResult(await api.scan({ platform: 'ios', iosEvidence: report.iosEvidence })); } else { onResult(await api.scan(report)); } } catch (e) { setErr((e as Error).message); } };
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Проверка телефона</h1>
      <div className="card text-sm text-slate-300">
        Параметр, который не удалось собрать, считается «не собранным», а не «чистым»: это отражено в покрытии проверок.
      </div>
      <div className="card space-y-3">
        <div className="font-semibold">Android через USB (ADB)</div>
        <p className="text-sm text-slate-400">Включите «Отладку по USB» на телефоне, подключите кабель и подтвердите запрос на экране. Выполняются только команды чтения, ничего не устанавливается и не удаляется.</p>
        <label className="flex items-start gap-2 text-sm"><input type="checkbox" checked={consent} onChange={e => setConsent(e.target.checked)} className="mt-1" />
          Подтверждаю: устройство принадлежит мне либо владелец дал согласие на диагностику.</label>
        <button onClick={find} className="rounded-xl bg-white/10 px-4 py-2 text-sm hover:bg-white/20">Найти устройства</button>
        {devs && devs.length === 0 && <div className="text-sm text-slate-400">Устройства не найдены.</div>}
        {devs?.map(d => (
          <div key={d.serial} className="flex items-center justify-between rounded-xl bg-black/30 p-3 text-sm">
            <span>{d.model ?? d.serial} <span className="text-slate-400">({d.serial}, {d.state})</span></span>
            <button disabled={!consent || busy || d.state !== 'device'} onClick={() => check(d.serial)}
              className="rounded-lg bg-indigo-600 px-4 py-1.5 font-semibold disabled:opacity-40">{busy ? 'Проверка…' : 'Начать проверку'}</button>
          </div>))}
        {notes.map(n => <div key={n} className="text-sm text-orange-300">⚠ {n}</div>)}
      </div>
      {err && <div className="card text-red-300">{err}</div>}
      <div className="card"><div className="mb-2 text-sm text-slate-400">Ручной режим: Android JSON или аналитика iPhone (.ips, .json, .txt)</div><div className="flex flex-wrap gap-2 mb-3"><label className="file-button">Загрузить аналитику<input type="file" accept=".ips,.json,.txt,application/json,text/plain" className="hidden" onChange={async e => { const f = e.target.files?.[0]; if (f) { if (f.size > 5*1024*1024) { setErr('Файл слишком большой'); return; } setText(await f.text()); } }}/></label><button onClick={() => setText(SAMPLE)}>Пример JSON</button></div><textarea value={text} onChange={e => setText(e.target.value)} spellCheck={false}
        className="h-56 w-full rounded-xl bg-black/40 p-3 font-mono text-xs" />
        <button onClick={run} className="mt-3 rounded-xl bg-indigo-600 px-5 py-2 font-semibold hover:bg-indigo-500">Запустить анализ</button>
      </div>
      {iosSummary.length > 0 && <div className="card space-y-2"><div className="font-semibold">Диагностика iPhone — сведения из отчёта</div>{iosSummary.map(line => <div key={line} className="text-sm break-all">{line}</div>)}<p className="text-xs text-slate-400">Системный сбой не доказывает использование читов. Сведения извлечены локально; на сервер отправляются только выделенные индикаторы для сопоставления.</p></div>}{result && <Result r={result} />}
    </div>
  );
}

function Result({ r }: { r: ScanResult }) {
  return (
    <div className="space-y-4">
      <div className="card">
        <div className={`text-xl font-semibold ${r.verdict === 'matches_found' ? 'text-red-400' : r.verdict === 'no_matches' ? 'text-emerald-400' : 'text-slate-400'}`}>
          {r.verdict === 'matches_found' ? `Найдено совпадений: ${r.findings.length}` : r.verdict === 'no_matches' ? 'Совпадений со списком не найдено' : 'Недостаточно данных для проверки'}</div>
        <div className="mt-1 text-sm text-slate-400">Риск: {r.risk.level ? `${RISK_RU[r.risk.level]} (${r.risk.score})` : NO_DATA} · Покрытие проверок: {r.coverage.percent}%</div>
        <ul className="mt-2 list-disc pl-5 text-xs text-slate-400">{r.risk.breakdown.map(b => <li key={b}>{b}</li>)}</ul>
      </div>
      {r.findings.map(f => (
        <div key={f.foundValue} className="card border-red-500/30">
          <div className="font-semibold text-red-300">{f.signatureLabel} <span className="font-mono text-xs text-slate-400">{f.foundValue}</span></div>
          <div className="mt-1 text-sm">{f.explanation}</div>
          <div className="mt-2 text-xs text-slate-400">Источник: {f.source} · Место: {f.location} · Метод: {f.method} · Уверенность: {f.confidence === 'low' ? 'низкая' : 'средняя'} · {new Date(f.detectedAt).toLocaleString('ru-RU')}</div>
          {f.corroboration.map(c => <div key={c} className="text-xs text-orange-300">+ {c}</div>)}
        </div>))}
      {r.deviceSignals.map(s => <div key={s} className="card text-sm text-sky-300">{s}</div>)}
      <div className="card"><div className="mb-2 font-semibold">Выполненные и недоступные проверки</div>
        {r.coverage.checks.map(c => <div key={c.id} className="text-sm">{c.available ? '✅' : '⛔'} {c.title}{c.reason ? <span className="text-slate-400"> — {c.reason}</span> : null}</div>)}</div>
    </div>
  );
}

function DbPage() {
  const [q, setQ] = useState(''); const [type, setType] = useState(''); const [flag, setFlag] = useState('');
  const [data, setData] = useState<{ total: number; items: Sig[] } | null>(null); const [msg, setMsg] = useState('');
  const load = () => api.search({ ...(q && { q }), ...(type && { type }), ...(flag && { flag }), limit: '200' }).then(setData).catch(e => setMsg(e.message));
  useEffect(() => { load(); }, [q, type, flag]);
  const onFile = async (f?: File) => {
    if (!f) return; setMsg('');
    try { const r = await api.importFile(f.name, await f.text());
      setMsg(`Импорт: всего ${r.total}, добавлено ${r.added}, объединено ${r.merged}, отклонено ${r.rejected}` + (r.rejectedItems[0] ? ` (напр. строка ${r.rejectedItems[0].line}: ${r.rejectedItems[0].reason})` : '')); load();
    } catch (e) { setMsg((e as Error).message); }
  };
  const sel = 'rounded-xl bg-black/40 px-3 py-2 text-sm';
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">База хост-кодов читов</h1>
      <div className="card flex flex-wrap items-center gap-3">
        <input value={q} onChange={e => setQ(e.target.value)} placeholder="Поиск по названию или значению" className={sel + ' w-72'} />
        <select value={type} onChange={e => setType(e.target.value)} className={sel}><option value="">Все типы</option>
          {['android_package', 'shell_artifact', 'domain', 'ipv4', 'url', 'sha256'].map(t => <option key={t}>{t}</option>)}</select>
        <select value={flag} onChange={e => setFlag(e.target.value)} className={sel}><option value="">Любые пометки</option>
          {['conflict_between_sources', 'source_warning', 'nonstandard_format', 'unstable_identifier'].map(t => <option key={t}>{t}</option>)}</select>
        <label className="cursor-pointer rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold">Импорт JSON / CSV / TXT
          <input type="file" accept=".json,.csv,.txt" className="hidden" onChange={e => onFile(e.target.files?.[0])} /></label>
      </div>
      {msg && <div className="card text-sm">{msg}</div>}
      <div className="card overflow-x-auto"><div className="mb-2 text-sm text-slate-400">Найдено: {data ? data.total : NO_DATA}</div>
        <table className="w-full text-left text-sm"><thead className="text-slate-400"><tr><th className="p-2">Название</th><th>Значение</th><th>Тип</th><th>Пометки</th><th>Источники</th></tr></thead>
          <tbody>{data?.items.map(s => (
            <tr key={s.id} className="border-t border-white/5"><td className="p-2">{s.label}</td>
              <td className="font-mono text-xs">{s.value}{s.altValues.map(a => <div key={a.value} className="text-orange-300">≠ {a.value}</div>)}</td>
              <td>{s.indicatorType}</td><td className="text-xs text-orange-300">{s.flags.join(', ')}</td>
              <td className="text-xs text-slate-400">{s.sources.map(x => `${x.file}:${x.line}`).join(', ')}</td></tr>))}</tbody></table></div>
    </div>
  );
}

const when = (iso: string) => new Date(iso).toLocaleString('ru-RU');

function HistoryPage() {
  const [list, setList] = useState<ReportSummary[] | null>(null); const [sel, setSel] = useState<string[]>([]);
  const [cmp, setCmp] = useState<Comparison | null>(null); const [err, setErr] = useState('');
  useEffect(() => { api.reports().then(setList).catch(e => setErr(e.message)); }, []);
  const toggle = (id: string) => { setCmp(null); setSel(s => s.includes(id) ? s.filter(x => x !== id) : [...s, id].slice(-2)); };
  const compare = async () => { setErr(''); try { setCmp(await api.compare(sel[0], sel[1])); } catch (e) { setErr((e as Error).message); } };
  return (
    <div className="space-y-4"><h1 className="text-2xl font-bold">История проверок</h1>
      {err && <div className="card text-red-300">{err}</div>}
      <div className="card overflow-x-auto">
        {list === null ? NO_DATA : list.length === 0 ? <div className="text-slate-400">Проверок ещё не было. {NO_DATA}.</div> :
          <table className="w-full text-left text-sm"><thead className="text-slate-400"><tr><th className="p-2"></th><th>Дата</th><th>Устройство</th><th>Результат</th><th>Риск</th><th>Покрытие</th><th>Совпадений</th></tr></thead>
            <tbody>{list.map(r => <tr key={r.id} className="border-t border-white/5">
              <td className="p-2"><input type="checkbox" checked={sel.includes(r.id)} onChange={() => toggle(r.id)} /></td>
              <td>{when(r.createdAt)}</td><td>{r.deviceName ?? 'Ручной ввод'}</td>
              <td>{r.verdict === 'matches_found' ? 'Найдены совпадения' : r.verdict === 'no_matches' ? 'Совпадений нет' : 'Недостаточно данных'}</td>
              <td className={r.riskLevel ? RISK_COLOR[r.riskLevel] : 'text-slate-400'}>{r.riskLevel ? RISK_RU[r.riskLevel] : NO_DATA}</td><td>{r.coverage}%</td><td>{r.findingsCount}</td></tr>)}</tbody></table>}
        <button disabled={sel.length !== 2} onClick={compare} className="mt-3 rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold disabled:opacity-40">Сравнить два отчёта одного устройства</button>
      </div>
      {cmp && <div className="card space-y-2 text-sm">
        <div className="font-semibold">Сравнение: {when(cmp.older.createdAt)} → {when(cmp.newer.createdAt)}</div>
        <div>Риск: {cmp.risk.from ? RISK_RU[cmp.risk.from] : NO_DATA} ({cmp.risk.scoreFrom}) → {cmp.risk.to ? RISK_RU[cmp.risk.to] : NO_DATA} ({cmp.risk.scoreTo}) · Покрытие: {cmp.coverage.from}% → {cmp.coverage.to}% · Приложений: {cmp.appCount.from ?? NO_DATA} → {cmp.appCount.to ?? NO_DATA}</div>
        {cmp.warnings.map(w => <div key={w} className="text-orange-300">⚠ {w}</div>)}
        {cmp.newFindings.map(f => <div key={f.foundValue} className="text-red-300">+ Новое: {f.signatureLabel} ({f.foundValue})</div>)}
        {cmp.resolvedFindings.map(f => <div key={f.foundValue} className="text-emerald-300">− Исчезло: {f.signatureLabel} ({f.foundValue})</div>)}
        {cmp.unchangedFindings.map(f => <div key={f.foundValue} className="text-slate-300">= Без изменений: {f.signatureLabel} ({f.foundValue})</div>)}
        {cmp.signalsAdded.map(x => <div key={x} className="text-sky-300">+ {x}</div>)}{cmp.signalsRemoved.map(x => <div key={x} className="text-sky-300">− {x}</div>)}
      </div>}
    </div>);
}

function ReportsPage() {
  const [list, setList] = useState<ReportSummary[] | null>(null);
  useEffect(() => { api.reports().then(setList).catch(() => setList([])); }, []);
  const pdf = (id: string) => {
    // Печатная версия отчёта: в диалоге печати выберите «Сохранить как PDF»
    const w = window.open(`/api/reports/${id}/export?format=html&inline=1`);
    w?.addEventListener('load', () => w.print());
  };
  const btn = 'rounded-lg bg-white/10 px-3 py-1 text-xs hover:bg-white/20';
  return (
    <div className="space-y-4"><h1 className="text-2xl font-bold">Отчёты</h1>
      <div className="card">{list === null ? NO_DATA : list.length === 0 ? <div className="text-slate-400">Отчётов нет. {NO_DATA}.</div> :
        list.map(r => <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 border-t border-white/5 py-2 text-sm first:border-0">
          <div><div className="font-mono text-xs">{r.id}</div><div className="text-slate-400">{when(r.createdAt)} · {r.deviceName ?? 'Ручной ввод'} · совпадений: {r.findingsCount}</div></div>
          <div className="flex gap-2"><a className={btn} href={`/api/reports/${r.id}/export?format=json`}>JSON</a>
            <a className={btn} href={`/api/reports/${r.id}/export?format=csv`}>CSV</a><button className={btn} onClick={() => pdf(r.id)}>PDF</button></div></div>)}</div>
    </div>);
}

function Stub({ title }: { title: string }) {
  return <div className="space-y-4"><h1 className="text-2xl font-bold">{title}</h1>
    <div className="card text-slate-400">{NO_DATA}. Раздел заполнится реальными результатами после подключения сбора данных с устройства (этап 5) и истории проверок (этап 6).</div></div>;
}
