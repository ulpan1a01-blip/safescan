export interface Sig { id: string; indicatorType: string; value: string; label: string; flags: string[]; sources: { file: string; line: number }[]; altValues: { value: string }[] }
export interface Finding { signatureLabel: string; foundValue: string; source: string; location: string; method: string; confidence: string; explanation: string; detectedAt: string; corroboration: string[] }
export interface ScanResult {
  verdict: 'matches_found' | 'no_matches' | 'insufficient_data'; findings: Finding[]; deviceSignals: string[];
  risk: { level: string | null; score: number; breakdown: string[] };
  coverage: { percent: number; checks: { id: string; title: string; available: boolean; reason?: string }[] };
}
async function j<T>(r: Response): Promise<T> {
  const d = await r.json(); if (!r.ok) throw new Error(d.error ?? 'Ошибка запроса'); return d as T;
}
export interface ReportSummary { id: string; createdAt: string; deviceName: string | null; serial: string | null; source: string; verdict: string; riskLevel: string | null; riskScore: number; coverage: number; findingsCount: number }
export interface Comparison {
  older: { id: string; createdAt: string }; newer: { id: string; createdAt: string };
  newFindings: Finding[]; resolvedFindings: Finding[]; unchangedFindings: Finding[];
  risk: { from: string | null; to: string | null; scoreFrom: number; scoreTo: number }; coverage: { from: number; to: number };
  appCount: { from: number | null; to: number | null }; signalsAdded: string[]; signalsRemoved: string[]; warnings: string[];
}
export interface DeviceInfo { serial: string; name: string; androidVersion?: string }
export interface AdbDevice { serial: string; state: string; model?: string }
export const api = {
  reports: () => fetch('/api/reports').then(r => j<ReportSummary[]>(r)),
  compare: (a: string, b: string) => fetch(`/api/reports/compare?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`).then(r => j<Comparison>(r)),
  devices: () => fetch('/api/devices').then(r => j<AdbDevice[]>(r)),
  collect: (serial: string, consent: boolean) => fetch(`/api/devices/${encodeURIComponent(serial)}/collect`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ consent }) })
    .then(r => j<{ device: DeviceInfo; notes: string[]; scan: ScanResult }>(r)),
  stats: () => fetch('/api/signatures/stats').then(r => j<{ total: number; conflicts: number; sources: number; byType: { type: string; n: number }[] }>(r)),
  search: (p: Record<string, string>) => fetch('/api/signatures?' + new URLSearchParams(p)).then(r => j<{ total: number; items: Sig[] }>(r)),
  importFile: (name: string, body: string) => fetch('/api/signatures/import?filename=' + encodeURIComponent(name), { method: 'POST', body }).then(r => j<{ total: number; added: number; merged: number; rejected: number; rejectedItems: { line: number; reason: string }[] }>(r)),
  scan: (snapshot: unknown) => fetch('/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(snapshot) }).then(r => j<ScanResult>(r)),
};
