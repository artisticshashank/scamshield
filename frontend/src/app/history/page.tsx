"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Download, Plus, Search, Link as LinkIcon, MessageSquare } from "lucide-react";
import { API_BASE_URL, formatVerdict, isMessageScan, responseId, selectScan, type ScanResponse } from "@/lib/scamshield";
import { useAuth } from "@/components/AuthProvider";

type HistoryItem = {
  id: string;
  request_id?: string;
  response: ScanResponse;
  saved_at: string;
  owner_id?: string | null;
};

type HistoryRow = {
  id: string;
  status: string;
  target: string;
  score: number | null;
  source: "Message" | "URL";
  time: string;
};

const PAGE_SIZE = 10;
const FILTERS = ["ALL", "DANGEROUS", "SUSPICIOUS", "SAFE", "INCONCLUSIVE", "NO URL"] as const;

function readLocalHistory(ownerId: string | null): HistoryItem[] {
  try {
    const parsed: unknown = JSON.parse(window.localStorage.getItem("scamshield.scan_history") ?? "[]");
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((item): item is HistoryItem =>
      typeof item === "object" &&
      item !== null &&
      typeof (item as HistoryItem).id === "string" &&
      typeof (item as HistoryItem).response === "object" &&
      typeof (item as HistoryItem).saved_at === "string" &&
      (((item as HistoryItem).owner_id ?? null) === ownerId ||
        (item as HistoryItem).response.metadata?.demo_mode === true)
    );
  } catch {
    return [];
  }
}

function mergeHistory(localItems: HistoryItem[], serverItems: HistoryItem[]): HistoryItem[] {
  const merged = new Map<string, HistoryItem>();
  for (const item of [...localItems, ...serverItems]) {
    const key = item.response.scan_id ?? responseId(item.response) ?? item.id;
    const previous = merged.get(key);
    if (!previous || new Date(item.saved_at).getTime() >= new Date(previous.saved_at).getTime()) {
      merged.set(key, item);
    }
  }
  return [...merged.values()].sort(
    (a, b) => new Date(b.saved_at).getTime() - new Date(a.saved_at).getTime(),
  );
}

function csvCell(value: string | number | null): string {
  const text = value === null ? "" : String(value);
  return `"${text.replaceAll('"', '""')}"`;
}

function statusTone(status: string): string {
  if (status === "DANGEROUS") return "border-red-200 bg-red-50 text-red-700";
  if (status === "SUSPICIOUS") return "border-amber-200 bg-amber-50 text-amber-800";
  if (status === "SAFE") return "border-emerald-200 bg-emerald-50 text-emerald-800";
  return "border-slate-200 bg-slate-100 text-slate-700";
}

export default function HistoryPage() {
  const { session, loading: authLoading } = useAuth();
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [filter, setFilter] = useState<(typeof FILTERS)[number]>("ALL");
  const [searchQuery, setSearchQuery] = useState("");
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    if (authLoading) return () => { active = false; };
    const localItems = readLocalHistory(session?.user.id ?? null);
    queueMicrotask(() => {
      if (active) setItems(localItems);
    });
    if (!session) {
      queueMicrotask(() => {
        if (active) setLoading(false);
      });
      return () => { active = false; };
    }

    queueMicrotask(() => {
      if (active) setLoading(true);
    });
    void fetch(`${API_BASE_URL}/history`, {
      headers: { Authorization: `Bearer ${session.access_token}` },
    }).then(async (response) => {
      if (!response.ok) {
        throw new Error(response.status === 401 ? "Your session expired. Sign in again to load cloud history." : "Cloud history could not be loaded.");
      }
      const body = await response.json() as { items?: HistoryItem[] };
      if (!active) return;
      setItems(mergeHistory(localItems, Array.isArray(body.items) ? body.items : []));
      setNotice(null);
    }).catch((error: unknown) => {
      if (!active) return;
      setNotice(error instanceof Error ? error.message : "Cloud history could not be loaded. Showing this browser's history.");
    }).finally(() => {
      if (active) setLoading(false);
    });

    return () => { active = false; };
  }, [session, authLoading]);

  const scans = useMemo<HistoryRow[]>(() => items.map((item) => {
    const response = item.response;
    const message = isMessageScan(response);
    const primary = message ? response.scan_results.reduce((highest, current) => {
      if (!highest) return current;
      const score = current.risk_score ?? -1;
      const highScore = highest.risk_score ?? -1;
      return score > highScore ? current : highest;
    }, response.scan_results[0] ?? null) : response;
    return {
      id: item.id || responseId(response),
      status: formatVerdict(message ? response.overall_verdict : primary?.verdict ?? "inconclusive"),
      target: message ? response.original_message : response.original_input,
      score: message ? response.overall_risk_score : primary?.risk_score ?? null,
      source: message ? "Message" : "URL",
      time: item.saved_at,
    };
  }), [items]);

  const filteredScans = useMemo(() => scans.filter((scan) => {
    const matchesFilter = filter === "ALL" || scan.status === filter;
    const matchesSearch = !searchQuery || scan.target.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesFilter && matchesSearch;
  }), [scans, filter, searchQuery]);

  const pageCount = Math.max(1, Math.ceil(filteredScans.length / PAGE_SIZE));
  const currentPage = Math.min(page, pageCount);
  const pageItems = filteredScans.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE);
  const dangerousCount = scans.filter((scan) => scan.status === "DANGEROUS").length;
  const suspiciousCount = scans.filter((scan) => scan.status === "SUSPICIOUS").length;
  const inconclusiveCount = scans.filter((scan) => scan.status === "INCONCLUSIVE").length;

  function exportCsv() {
    const header = ["scan_id", "status", "target", "risk_score", "source", "saved_at"];
    const rows = filteredScans.map((scan) => [
      scan.id, scan.status, scan.target, scan.score, scan.source, scan.time,
    ]);
    const csv = [header, ...rows].map((row) => row.map(csvCell).join(",")).join("\r\n");
    const blob = new Blob(["\uFEFF", csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "scamshield-history.csv";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="mx-auto max-w-6xl space-y-8 pb-12">
      <header className="flex items-center justify-between border-b border-gray-200 pb-4">
        <div className="text-sm font-semibold uppercase tracking-widest text-gray-500">
          Sec Ops / <span className="text-gray-900">Scan History</span>
        </div>
      </header>

      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="mb-2 font-mono text-[10px] font-bold uppercase tracking-widest text-gray-500">
            Scan archive
          </p>
          <h1 className="text-4xl font-extrabold tracking-tight text-gray-900">Scan History</h1>
          <p className="mt-2 max-w-2xl text-gray-600">
            Review your saved URL and message scans. Signed-in scans load from your account; guest scans remain in this browser.
          </p>
        </div>
        <div className="flex gap-3">
          <button
            type="button"
            onClick={exportCsv}
            disabled={filteredScans.length === 0}
            className="flex items-center gap-2 rounded-lg border border-gray-300 bg-white px-4 py-2 text-sm font-bold text-gray-700 shadow-sm transition-colors hover:bg-gray-50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Download className="h-4 w-4" /> Export CSV
          </button>
          <Link
            href="/scanner"
            className="flex items-center gap-2 rounded-lg bg-gray-900 px-4 py-2 text-sm font-bold text-white transition-colors hover:bg-gray-800"
          >
            <Plus className="h-4 w-4" /> New Scan
          </Link>
        </div>
      </div>

      {notice && (
        <div role="status" className="rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900">
          {notice}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard label="Total scans" value={scans.length} />
        <StatCard label="Dangerous" value={dangerousCount} tone="danger" />
        <StatCard label="Suspicious" value={suspiciousCount} />
        <StatCard label="Inconclusive" value={inconclusiveCount} />
      </div>

      <div className="overflow-hidden rounded-xl border border-gray-200 bg-white shadow-sm">
        <div className="flex flex-col justify-between gap-4 border-b border-gray-200 bg-gray-50 p-4 lg:flex-row lg:items-center">
          <div className="flex flex-wrap gap-1">
            {FILTERS.map((tab) => {
              const count = tab === "ALL" ? scans.length : scans.filter((scan) => scan.status === tab).length;
              return (
                <button
                  key={tab}
                  type="button"
                  onClick={() => { setFilter(tab); setPage(1); }}
                  aria-pressed={filter === tab}
                  className={`rounded-md px-3 py-2 text-xs font-bold transition-colors ${filter === tab ? "bg-gray-900 text-white" : "text-gray-600 hover:bg-gray-200"}`}
                >
                  {tab === "ALL" ? "All" : tab} <span className="opacity-60">({count})</span>
                </button>
              );
            })}
          </div>
          <label className="relative block w-full lg:max-w-sm">
            <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-gray-400" />
            <input
              type="search"
              value={searchQuery}
              onChange={(event) => { setSearchQuery(event.target.value); setPage(1); }}
              placeholder="Search scanned URLs or messages"
              className="w-full rounded-lg border border-gray-300 bg-white py-2 pl-9 pr-3 text-sm text-gray-900 outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-100"
            />
          </label>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="border-b border-gray-200 bg-gray-50 text-[10px] font-bold uppercase tracking-widest text-gray-500">
                <th className="px-5 py-4">Status</th>
                <th className="px-5 py-4">Input</th>
                <th className="px-5 py-4">Risk score</th>
                <th className="px-5 py-4">Type</th>
                <th className="px-5 py-4">Saved</th>
                <th className="px-5 py-4 text-right">Report</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {pageItems.map((scan) => (
                <tr key={scan.id} className="transition-colors hover:bg-gray-50">
                  <td className="px-5 py-4">
                    <span className={`inline-flex rounded border px-2.5 py-1 text-[10px] font-extrabold uppercase tracking-wider ${statusTone(scan.status)}`}>
                      {scan.status}
                    </span>
                  </td>
                  <td className="max-w-lg break-all px-5 py-4 font-mono text-xs font-semibold text-gray-900">
                    {scan.target}
                  </td>
                  <td className="px-5 py-4 text-sm font-bold tabular-nums text-gray-800">
                    {scan.score === null ? "N/A" : `${scan.score.toFixed(1)} / 100`}
                  </td>
                  <td className="px-5 py-4">
                    <span className="inline-flex items-center gap-2 rounded bg-gray-100 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-gray-700">
                      {scan.source === "Message" ? <MessageSquare className="h-3.5 w-3.5" /> : <LinkIcon className="h-3.5 w-3.5" />}
                      {scan.source}
                    </span>
                  </td>
                  <td className="whitespace-nowrap px-5 py-4 text-xs text-gray-500">
                    {Number.isNaN(Date.parse(scan.time)) ? "Unknown" : new Date(scan.time).toLocaleString()}
                  </td>
                  <td className="whitespace-nowrap px-5 py-4 text-right">
                    <Link href={selectScan(scan.id)} className="text-sm font-bold text-gray-900 hover:text-blue-600 hover:underline">
                      View report →
                    </Link>
                  </td>
                </tr>
              ))}
              {!loading && pageItems.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-12 text-center text-sm text-gray-500">
                    {scans.length === 0 ? "No scans have been saved yet." : "No scans match this filter."}
                  </td>
                </tr>
              )}
              {loading && (
                <tr><td colSpan={6} className="px-5 py-12 text-center text-sm text-gray-500">Loading scan history…</td></tr>
              )}
            </tbody>
          </table>
        </div>

        <footer className="flex items-center justify-between border-t border-gray-200 bg-gray-50 px-5 py-3 text-xs text-gray-600">
          <span>
            {filteredScans.length === 0 ? "0" : `${(currentPage - 1) * PAGE_SIZE + 1}–${Math.min(currentPage * PAGE_SIZE, filteredScans.length)}`}
            {" "}of {filteredScans.length} scans
          </span>
          <div className="flex items-center gap-2">
            <button type="button" onClick={() => setPage((value) => Math.max(1, value - 1))} disabled={currentPage <= 1} className="rounded border border-gray-300 bg-white px-3 py-1.5 font-semibold disabled:opacity-40">Previous</button>
            <span className="tabular-nums">Page {currentPage} / {pageCount}</span>
            <button type="button" onClick={() => setPage((value) => Math.min(pageCount, value + 1))} disabled={currentPage >= pageCount} className="rounded border border-gray-300 bg-white px-3 py-1.5 font-semibold disabled:opacity-40">Next</button>
          </div>
        </footer>
      </div>
    </div>
  );
}

function StatCard({ label, value, tone = "normal" }: { label: string; value: number; tone?: "normal" | "danger" }) {
  return (
    <div className="rounded-xl border border-gray-200 bg-white p-5 shadow-sm">
      <p className="text-xs font-bold uppercase tracking-wider text-gray-500">{label}</p>
      <p className={`mt-2 text-3xl font-extrabold tabular-nums ${tone === "danger" ? "text-red-600" : "text-gray-900"}`}>{value}</p>
    </div>
  );
}
