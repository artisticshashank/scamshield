export type ScanRecord = {
  scan_id?: string;
  input_type: string;
  original_input: string;
  normalized_urls?: Array<Record<string, unknown>>;
  verdict: string;
  risk_score: number | null;
  recommendation: string;
  rule_result?: Record<string, unknown>;
  ml_result?: Record<string, unknown>;
  shap_result?: Record<string, unknown>;
  reputation_result?: Record<string, unknown>;
  domain_intelligence_result?: Record<string, unknown>;
  redirect_result?: Record<string, unknown>;
  triggered_rules?: Array<Record<string, unknown>>;
  evidence?: Array<Record<string, unknown>>;
  score_breakdown?: {
    final_score?: number | null;
    rule_score?: number | null;
    ml_score?: number | null;
    reputation_score?: number | null;
    domain_intelligence_score?: number | null;
    redirect_score?: number | null;
    weighted_contributions?: Record<string, number>;
    unavailable_signals?: string[];
  };
  timestamp?: string;
  metadata?: Record<string, unknown>;
};

export type MessageScanRecord = {
  scan_id?: string;
  input_type: "message";
  original_message: string;
  extracted_urls: string[];
  scan_results: ScanRecord[];
  overall_verdict: string;
  overall_risk_score: number | null;
  recommendation: string;
  metadata?: Record<string, unknown>;
};

export type ScanResponse = ScanRecord | MessageScanRecord;
type StoredScan = {
  id: string;
  response: ScanResponse;
  saved_at: string;
  owner_id?: string | null;
};

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_SCAMSHIELD_API_URL ?? "http://localhost:8000";

export function isMessageScan(
  response: ScanResponse,
): response is MessageScanRecord {
  return response.input_type === "message";
}

export function primaryScan(response: ScanResponse): ScanRecord | null {
  if (!isMessageScan(response)) return response;
  const severity: Record<string, number> = {
    SAFE: 0,
    SUSPICIOUS: 1,
    DANGEROUS: 2,
  };
  return response.scan_results.reduce<ScanRecord | null>((highest, current) => {
    if (!highest) return current;
    const currentKey = [current.risk_score ?? -1, severity[current.verdict.toUpperCase()] ?? -1];
    const highestKey = [highest.risk_score ?? -1, severity[highest.verdict.toUpperCase()] ?? -1];
    return currentKey[0] > highestKey[0] ||
      (currentKey[0] === highestKey[0] && currentKey[1] > highestKey[1])
      ? current
      : highest;
  }, null);
}

function readStoredScans(key: string): StoredScan[] {
  try {
    const parsed: unknown = JSON.parse(window.localStorage.getItem(key) ?? "[]");
    return Array.isArray(parsed) ? parsed as StoredScan[] : [];
  } catch {
    return [];
  }
}

function tryStore(key: string, value: string, useSessionStorage = false): void {
  try {
    const storage = useSessionStorage ? window.sessionStorage : window.localStorage;
    storage.setItem(key, value);
  } catch {
    // The server response remains usable when browser storage is full or blocked.
  }
}

export function saveScan(response: ScanResponse, ownerId: string | null = null): void {
  const savedAt = new Date().toISOString();
  const records = isMessageScan(response) ? response.scan_results : [response];
  const stored: StoredScan[] = records
    .filter((record) => Boolean(record.scan_id))
    .map((record) => ({
      id: record.scan_id as string,
      response: record,
      saved_at: savedAt,
      owner_id: ownerId,
    }));
  const item: StoredScan = {
    id: responseId(response),
    response,
    saved_at: savedAt,
    owner_id: ownerId,
  };

  const history = readStoredScans("scamshield.scan_history");
  const mergedHistory = [
    item,
    ...history.filter((existing) => existing.id !== item.id),
  ].slice(0, 100);
  tryStore("scamshield.scan_history", JSON.stringify(mergedHistory));

  const existingRecords = readStoredScans("scamshield.scan_records");
  const byId = new Map(
    [...existingRecords, ...stored].map((record) => [record.id, record]),
  );
  tryStore(
    "scamshield.scan_records",
    JSON.stringify([...byId.values()].slice(-100)),
  );
  tryStore(
    "scamshield.latest_scan",
    JSON.stringify({ response, owner_id: ownerId }),
    true,
  );
}

export function responseId(response: ScanResponse): string {
  if (isMessageScan(response)) {
    return response.scan_id ?? response.scan_results[0]?.scan_id ?? crypto.randomUUID();
  }
  return response.scan_id ?? crypto.randomUUID();
}

export function selectScan(scanId: string): string {
  return `/forensics?scan_id=${encodeURIComponent(scanId)}`;
}

export function readScanById(scanId: string, ownerId: string | null = null): ScanResponse | null {
  if (!scanId) return null;
  const belongsToOwner = (record: StoredScan) =>
    (record.owner_id ?? null) === ownerId || record.response.metadata?.demo_mode === true;
  try {
    const historyRaw = window.localStorage.getItem("scamshield.scan_history");
    if (historyRaw) {
      const history = JSON.parse(historyRaw) as StoredScan[];
      const fullScan = history.find((record) => record.id === scanId && belongsToOwner(record));
      if (fullScan) return fullScan.response;
    }
    const recordsRaw = window.localStorage.getItem("scamshield.scan_records");
    if (!recordsRaw) return null;
    const records = JSON.parse(recordsRaw) as StoredScan[];
    return records.find((record) => record.id === scanId && belongsToOwner(record))?.response ?? null;
  } catch {
    return null;
  }
}

export function readSelectedScan(ownerId: string | null = null): ScanResponse | null {
  const scanId = new URLSearchParams(window.location.search).get("scan_id");
  return scanId ? readScanById(scanId, ownerId) : readLatestScan(ownerId);
}

export function readLatestScan(ownerId: string | null = null): ScanResponse | null {
  try {
    const raw = window.sessionStorage.getItem("scamshield.latest_scan");
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== "object" || parsed === null) return null;

    if ("response" in parsed) {
      const record = parsed as { response?: ScanResponse; owner_id?: string | null };
      if (!record.response) return null;
      if ((record.owner_id ?? null) !== ownerId && record.response.metadata?.demo_mode !== true) {
        return null;
      }
      return record.response;
    }

    // Older, unscoped cache entries are guest/local only. Do not expose them
    // to a signed-in account after a user switch on the same browser.
    const legacy = parsed as ScanResponse;
    return ownerId === null || legacy.metadata?.demo_mode === true ? legacy : null;
  } catch {
    return null;
  }
}

export function formatVerdict(value: string): string {
  return value.replaceAll("_", " ").toUpperCase();
}
