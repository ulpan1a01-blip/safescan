// Типы SafeScan. Только «стираемый» TypeScript (без enum), чтобы Node запускал .ts напрямую.

export type IndicatorType = 'android_package' | 'shell_artifact' | 'domain' | 'ipv4' | 'url' | 'sha256';

export type SignatureFlag =
  | 'source_warning'            // сам автор списка пометил запись ⚠️
  | 'conflict_between_sources'  // значения в источниках расходятся
  | 'nonstandard_format'        // package не начинается с обычного reverse-domain (com./br./io.)
  | 'unstable_identifier';      // идентификатор меняется от устройства к устройству (u0_aXXX)

export interface SourceRef { file: string; line: number; raw: string }

export interface Signature {
  id: string;                    // `${indicatorType}:${value}` — стабильный ключ
  indicatorType: IndicatorType;
  value: string;                 // значение ровно как в основном источнике, без правок
  label: string;                 // название из списка (не является признаком нарушения)
  platform: 'android' | 'any';
  flags: SignatureFlag[];
  altValues: { value: string; source: SourceRef }[]; // расходящиеся варианты из других источников
  sources: SourceRef[];
  note?: string;
}

export interface InstalledApp {
  packageId: string;
  versionName?: string;
  installer?: string | null;     // например com.android.vending; null = неизвестен/sideload; undefined = не собрано
  sha256?: string;
}

// undefined у поля = «этот параметр не удалось собрать» (а не «нет»).
export interface DeviceSnapshot {
  platform: 'android' | 'ios';
  installedApps?: InstalledApp[];
  globalHttpProxy?: string | null;   // null = собрано и пусто
  vpnActive?: boolean;
  systemIndicators?: string[];       // признаки изменения системы; [] = собрано, признаков нет
}

export type Confidence = 'low' | 'medium'; // 'high' появится только вместе с хешами/сертификатами в базе

export interface Finding {
  signatureId: string;
  signatureLabel: string;
  indicatorType: IndicatorType;
  source: string;
  foundValue: string;
  location: string;
  detectedAt: string;
  method: string;
  confidence: Confidence;
  explanation: string;
  corroboration: string[];
}

export type RiskLevel = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export interface CheckStatus { id: string; title: string; available: boolean; reason?: string }

export interface ScanResult {
  verdict: 'matches_found' | 'no_matches' | 'insufficient_data';
  findings: Finding[];
  risk: { level: RiskLevel | null; score: number; breakdown: string[] };
  coverage: { percent: number; checks: CheckStatus[] };
  deviceSignals: string[];
}
