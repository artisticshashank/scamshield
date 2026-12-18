"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  FileText,
  Globe,
  QrCode,
  Scan,
  ShieldCheck,
  Sparkles,
  UploadCloud,
  Zap,
} from "lucide-react";
import { API_BASE_URL, saveScan, type ScanResponse } from "@/lib/scamshield";
import { clearPendingScan, readPendingScan, savePendingScan } from "@/lib/pending-scan";
import { supabase } from "@/lib/supabase";
import { buildDemoResponse, demoSamples } from "@/lib/demo-fixtures";
import { buildQrLocalReport, decodeQrFromImageFile, parseQrPayload } from "@/lib/qr-decode";

const QUICK_EXAMPLES: Array<{
  label: string;
  tag: "SAFE" | "SUSP" | "PHISH" | "SMS";
  mode: "url" | "message";
  value: string;
}> = [
  { label: "github.com", tag: "SAFE", mode: "url", value: "https://github.com/" },
  { label: "google.com/signin", tag: "SAFE", mode: "url", value: "https://accounts.google.com/signin" },
  { label: "bit.ly short link", tag: "SUSP", mode: "url", value: "https://bit.ly/3xYzAbC" },
  { label: "paypa1 typosquat", tag: "PHISH", mode: "url", value: "https://paypa1-login.com/verify-account" },
  { label: "apple.com@evil", tag: "PHISH", mode: "url", value: "https://apple.com@evil-login.click/password" },
  { label: "HDFC KYC scam", tag: "PHISH", mode: "url", value: "http://hdfcbank-kyc-update.top/otp" },
  {
    label: "Urgent OTP SMS",
    tag: "SMS",
    mode: "message",
    value: "URGENT: Your bank account will be blocked in 10 minutes! Share your OTP or update KYC at http://sbi-kyc-alert.xyz/otp",
  },
];

const SAMPLE_QR_CODES = [
  { label: "GitHub (Safe)", file: "/demo-qr/safe-github.png", name: "safe-github.png", tone: "text-emerald-700 bg-emerald-50 border-emerald-200 hover:bg-emerald-100" },
  { label: "bit.ly (Susp)", file: "/demo-qr/suspicious-shortener.png", name: "suspicious-shortener.png", tone: "text-amber-800 bg-amber-50 border-amber-200 hover:bg-amber-100" },
  { label: "paypa1 (Phish)", file: "/demo-qr/phishing-typosquat.png", name: "phishing-typosquat.png", tone: "text-rose-700 bg-rose-50 border-rose-200 hover:bg-rose-100" },
  { label: "@-Trick (Phish)", file: "/demo-qr/phishing-at-trick.png", name: "phishing-at-trick.png", tone: "text-rose-700 bg-rose-50 border-rose-200 hover:bg-rose-100" },
  { label: "UPI Refund Scam", file: "/demo-qr/upi-refund-scam.png", name: "upi-refund-scam.png", tone: "text-indigo-700 bg-indigo-50 border-indigo-200 hover:bg-indigo-100" },
];

const SCAN_STEPS = [
  "Parsing & normalizing URL structure",
  "Running 20 security, brand & typosquat rules",
  "Scoring with ML classifier & SHAP explanations",
  "Preparing plain-English forensic report",
];

const tagStyle: Record<string, string> = {
  SAFE: "bg-emerald-50 text-emerald-700 border-emerald-200 hover:bg-emerald-100",
  SUSP: "bg-amber-50 text-amber-800 border-amber-200 hover:bg-amber-100",
  PHISH: "bg-rose-50 text-rose-700 border-rose-200 hover:bg-rose-100",
  SMS: "bg-indigo-50 text-indigo-700 border-indigo-200 hover:bg-indigo-100",
};

export default function ScannerPage() {
  const router = useRouter();
  const [inputMode, setInputMode] = useState<"url" | "message">("url");
  const [scanState, setScanState] = useState<"form" | "scanning" | "results">("form");
  const [scanStep, setScanStep] = useState(0);
  const [inputValue, setInputValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const qrFileInputRef = useRef<HTMLInputElement>(null);
  const [demoMode, setDemoMode] = useState(false);
  const [selectedDemo, setSelectedDemo] = useState<{ id: string; mode: "url" | "message" } | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [showLibrary, setShowLibrary] = useState(false);
  const [activeCategory, setActiveCategory] = useState<"SAFE" | "SUSPICIOUS" | "DANGEROUS">("DANGEROUS");
  const [qrStatus, setQrStatus] = useState<"idle" | "decoding">("idle");
  const [qrDragging, setQrDragging] = useState(false);
  const [apiHealth, setApiHealth] = useState<{ status: "checking" | "online" | "offline"; ml?: string }>({ status: "checking" });

  useEffect(() => {
    let active = true;
    fetch(`${API_BASE_URL}/health`, { cache: "no-store" })
      .then(async (res) => {
        if (!res.ok) throw new Error("offline");
        const data = (await res.json()) as { components?: { ml?: string } };
        if (active) setApiHealth({ status: "online", ml: data.components?.ml });
      })
      .catch(() => {
        if (active) setApiHealth({ status: "offline" });
      });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (scanState !== "scanning") return;
    const timer = window.setInterval(() => {
      setScanStep((current) => Math.min(SCAN_STEPS.length - 1, current + 1));
    }, 650);
    return () => window.clearInterval(timer);
  }, [scanState]);

  const handleDemoScan = (sampleId: string, mode: "url" | "message") => {
    const sample = demoSamples.find((item) => item.id === sampleId);
    if (!sample) {
      setError("The selected demonstration example could not be found.");
      return;
    }
    setError(null);
    setScanState("results");
    saveScan(buildDemoResponse(sample, mode));
    router.push("/forensics");
  };

  const copyDemoText = async (value: string, key: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(key);
      window.setTimeout(() => setCopiedId((current) => (current === key ? null : current)), 1600);
    } catch {
      setError("Clipboard access was blocked by the browser. Select and copy the text manually.");
    }
  };

  const handleScan = useCallback(async (
    value = inputValue,
    mode = inputMode,
    extraMetadata?: Record<string, unknown>,
  ) => {
    if (!value.trim()) return;
    setScanState("scanning");
    setScanStep(0);
    setError(null);
    try {
      const session = supabase ? (await supabase.auth.getSession()).data.session : null;
      const requestId = crypto.randomUUID();
      const response = await fetch(`${API_BASE_URL}/scan`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(session?.access_token ? { Authorization: `Bearer ${session.access_token}` } : {}),
        },
        body: JSON.stringify({
          input: value,
          input_type: mode,
          request_id: requestId,
        }),
      });
      const rawText = await response.text();
      let body: ScanResponse | { error?: string; detail?: unknown };
      try {
        body = JSON.parse(rawText) as ScanResponse | { error?: string; detail?: unknown };
      } catch {
        throw new Error(`ScamShield API returned HTTP ${response.status} with a non-JSON response.`);
      }
      if (!response.ok) {
        if (response.status === 401) {
          savePendingScan({ request_id: requestId, input: value, input_type: mode, return_to: "/forensics" });
          router.push("/auth/login");
          return;
        }
        const detail = "detail" in body ? body.detail : undefined;
        const message =
          ("error" in body && typeof body.error === "string" && body.error) ||
          (typeof detail === "string" && detail) ||
          (typeof detail === "object" && detail !== null && "message" in detail && typeof (detail as { message?: unknown }).message === "string"
            ? (detail as { message: string }).message
            : "Scan failed");
        throw new Error(message);
      }
      const enriched = extraMetadata
        ? ({
            ...(body as ScanResponse),
            engine_metadata: {
              ...("engine_metadata" in (body as ScanResponse) ? (body as { engine_metadata?: Record<string, unknown> }).engine_metadata : {}),
              ...extraMetadata,
            },
          } as ScanResponse)
        : (body as ScanResponse);
      saveScan(enriched);
      setScanState("results");
      router.push("/forensics");
    } catch (scanError) {
      setScanState("form");
      setError(scanError instanceof Error ? scanError.message : "Unable to reach ScamShield API");
    }
  }, [inputMode, inputValue, router]);

  useEffect(() => {
    const pending = readPendingScan();
    if (!pending || !supabase) return;
    void supabase.auth.getSession().then(({ data }) => {
      if (!data.session) return;
      void handleScan(pending.input, pending.input_type).then(() => clearPendingScan());
    });
  }, [handleScan]);

  const handleQrFile = useCallback(async (file: File | undefined) => {
    if (!file) return;
    setError(null);
    setQrStatus("decoding");

    try {
      const decodedText = await decodeQrFromImageFile(file);
      const parsed = parseQrPayload(decodedText);

      if (parsed.kind === "url") {
        setInputMode("url");
        setInputValue(parsed.url);
        setQrStatus("idle");
        await handleScan(parsed.url, "url", {
          qr_decoded: true,
          qr_kind: "url",
          qr_raw: parsed.raw,
          qr_added_scheme: parsed.addedScheme,
        });
        return;
      }

      if (parsed.kind === "message") {
        setInputMode("message");
        setInputValue(parsed.raw);
        setQrStatus("idle");
        await handleScan(parsed.raw, "message", {
          qr_decoded: true,
          qr_kind: "message",
          qr_raw: parsed.raw,
        });
        return;
      }

      const report = buildQrLocalReport(parsed);
      saveScan(report);
      setQrStatus("idle");
      setScanState("results");
      router.push("/forensics");
    } catch (scanError) {
      setQrStatus("idle");
      setScanState("form");
      setError(scanError instanceof Error ? scanError.message : "Unable to decode QR image");
    }
  }, [handleScan, router]);

  useEffect(() => {
    const onPaste = (event: ClipboardEvent) => {
      const items = event.clipboardData?.items;
      if (!items) return;
      for (const item of Array.from(items)) {
        if (item.type.startsWith("image/")) {
          const file = item.getAsFile();
          if (file) {
            event.preventDefault();
            void handleQrFile(file);
            return;
          }
        }
      }
    };
    window.addEventListener("paste", onPaste);
    return () => window.removeEventListener("paste", onPaste);
  }, [handleQrFile]);

  const categorySamples = demoSamples.filter((sample) => sample.category === activeCategory);

  return (
    <div className="max-w-6xl mx-auto space-y-6 pb-16 pt-2">
      {/* Top Header */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/80 pb-4 animate-fade-in-up">
        <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-widest text-slate-500">
          <Sparkles className="w-3.5 h-3.5 text-indigo-600" />
          ScamShield / <span className="text-slate-900">Threat Inspector</span>
        </div>
        <div className="flex items-center gap-3 text-xs font-semibold text-slate-600">
          <div className="flex items-center gap-2 px-3 py-1.5 bg-white rounded-full border border-slate-200 shadow-xs">
            <span className={`w-2 h-2 rounded-full ${
              apiHealth.status === "online"
                ? "bg-emerald-500 shadow-[0_0_6px_rgba(16,185,129,0.65)]"
                : apiHealth.status === "offline"
                  ? "bg-rose-500"
                  : "bg-slate-400"
            }`} />
            <span className="uppercase tracking-wider font-bold text-[10px]">
              {apiHealth.status === "online" ? "API Online" : apiHealth.status === "offline" ? "API Offline" : "Checking"}
            </span>
          </div>
          <Link href="/history" className="hover:text-slate-900 transition-colors">History</Link>
          <Link href="/api-docs" className="hover:text-slate-900 transition-colors">API Docs</Link>
        </div>
      </header>

      {/* Hero Section */}
      <section className="rounded-3xl bg-gradient-to-br from-slate-900 via-slate-900 to-indigo-950 p-7 md:p-8 text-white shadow-lg animate-fade-in-up">
        <div className="flex flex-wrap items-end justify-between gap-6">
          <div className="max-w-2xl space-y-3">
            <div className="inline-flex items-center gap-2 rounded-full bg-white/10 border border-white/15 px-3 py-1 text-[11px] font-bold uppercase tracking-widest text-emerald-300">
              <Zap className="w-3.5 h-3.5" />
              Real-Time URL · SMS · UPI &amp; QR Protection
            </div>
            <h2 className="text-3xl md:text-4xl font-extrabold tracking-tight leading-tight">
              Spot phishing links &amp; scam QRs in seconds.
            </h2>
            <p className="text-slate-300 text-sm md:text-base leading-relaxed">
              Every scan explains <span className="text-white font-semibold">exactly why</span> a link or payment QR is safe or dangerous—in plain English, without opening the link.
            </p>
          </div>
          <div className="flex flex-wrap gap-2 text-[11px] font-mono font-semibold text-slate-200">
            <span className="rounded-lg bg-white/10 border border-white/10 px-3 py-1.5">20 Security Rules</span>
            <span className="rounded-lg bg-white/10 border border-white/10 px-3 py-1.5">Brand &amp; Typosquat</span>
            <span className="rounded-lg bg-white/10 border border-white/10 px-3 py-1.5">ML + SHAP</span>
            <span className="rounded-lg bg-white/10 border border-white/10 px-3 py-1.5">UPI / QR Safe</span>
          </div>
        </div>
      </section>

      {/* Main Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start animate-fade-in-up-delay-1">
        {/* Left Col (Primary Scanner) */}
        <div className="lg:col-span-8 space-y-6">
          <div className="bg-white rounded-2xl border border-slate-200/90 shadow-sm relative overflow-hidden">
            {scanState === "scanning" && (
              <div className="absolute inset-0 bg-white/95 backdrop-blur-sm z-20 flex flex-col items-center justify-center p-8">
                <div className="relative w-14 h-14 mb-5">
                  <div className="absolute inset-0 rounded-full border-4 border-slate-200" />
                  <div className="absolute inset-0 rounded-full border-4 border-transparent border-t-indigo-600 animate-spin" />
                  <ShieldCheck className="absolute inset-0 m-auto w-6 h-6 text-slate-800" />
                </div>
                <h3 className="text-lg font-extrabold text-slate-900">Inspecting threat signals…</h3>
                <div className="mt-5 w-full max-w-sm space-y-2.5">
                  {SCAN_STEPS.map((label, index) => {
                    const done = index < scanStep;
                    const active = index === scanStep;
                    return (
                      <div key={label} className={`flex items-center gap-3 text-xs font-medium transition-opacity ${done || active ? "opacity-100" : "opacity-35"}`}>
                        <span className={`w-5 h-5 rounded-full flex items-center justify-center text-[10px] font-bold shrink-0 ${
                          done
                            ? "bg-emerald-100 text-emerald-700"
                            : active
                              ? "bg-indigo-600 text-white animate-pulse"
                              : "bg-slate-100 text-slate-400"
                        }`}>
                          {done ? <Check className="w-3 h-3" /> : index + 1}
                        </span>
                        <span className={active ? "text-slate-900 font-semibold" : "text-slate-600"}>{label}</span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="p-6 md:p-8 space-y-5">
              {/* Mode Toggle */}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex gap-1.5 bg-slate-100 p-1 rounded-xl border border-slate-200/80">
                  <button
                    onClick={() => { setInputMode("url"); setSelectedDemo(null); }}
                    className={`px-4 py-2 rounded-lg text-xs uppercase tracking-wider font-bold flex items-center gap-2 transition-all ${
                      inputMode === "url" ? "bg-white text-slate-900 shadow-xs" : "text-slate-500 hover:text-slate-800"
                    }`}
                  >
                    <Globe className="w-4 h-4" />
                    URL / Domain
                  </button>
                  <button
                    onClick={() => { setInputMode("message"); setSelectedDemo(null); }}
                    className={`px-4 py-2 rounded-lg text-xs uppercase tracking-wider font-bold flex items-center gap-2 transition-all ${
                      inputMode === "message" ? "bg-white text-slate-900 shadow-xs" : "text-slate-500 hover:text-slate-800"
                    }`}
                  >
                    <FileText className="w-4 h-4" />
                    SMS / Message
                  </button>
                </div>
                <span className="text-[10px] font-mono font-bold text-slate-400 uppercase tracking-widest">
                  Never opens links
                </span>
              </div>

              {/* Input Area */}
              {inputMode === "url" ? (
                <div className="flex flex-col sm:flex-row gap-3">
                  <div className="flex-1 flex items-center bg-slate-50 border border-slate-300 rounded-xl px-4 h-14 focus-within:border-indigo-500 focus-within:ring-4 focus-within:ring-indigo-100 transition-all">
                    <Globe className="w-5 h-5 text-slate-400 mr-3 shrink-0" />
                    <input
                      type="text"
                      value={inputValue}
                      onChange={(e) => { setInputValue(e.target.value); setSelectedDemo(null); }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && inputValue.trim()) {
                          e.preventDefault();
                          if (demoMode && selectedDemo?.mode === inputMode) {
                            handleDemoScan(selectedDemo.id, inputMode);
                          } else {
                            void handleScan();
                          }
                        }
                      }}
                      placeholder="Paste any suspicious link (e.g. https://paypa1-login.com/verify)"
                      className="bg-transparent border-none outline-none w-full text-slate-900 font-mono text-sm placeholder:text-slate-400"
                    />
                  </div>
                  <button
                    onClick={() => demoMode && selectedDemo?.mode === inputMode ? handleDemoScan(selectedDemo.id, inputMode) : void handleScan()}
                    disabled={!inputValue.trim()}
                    className="bg-slate-900 text-white px-7 h-14 rounded-xl font-bold text-sm flex items-center justify-center gap-2 hover:bg-indigo-700 transition-all disabled:opacity-40 disabled:cursor-not-allowed shadow-sm shrink-0 cursor-pointer"
                  >
                    <Scan className="w-4 h-4" />
                    {demoMode && selectedDemo?.mode === "url" ? "Show Demo" : "Deep Scan"}
                  </button>
                </div>
              ) : (
                <div className="space-y-3">
                  <textarea
                    rows={4}
                    value={inputValue}
                    onChange={(e) => { setInputValue(e.target.value); setSelectedDemo(null); }}
                    placeholder="Paste an SMS, WhatsApp, or email message to extract links and detect OTP/KYC/urgency tactics..."
                    className="w-full bg-slate-50 border border-slate-300 rounded-xl p-4 font-mono text-sm text-slate-900 focus:outline-none focus:border-indigo-500 focus:ring-4 focus:ring-indigo-100 transition-all resize-none placeholder:text-slate-400"
                  />
                  <button
                    onClick={() => demoMode && selectedDemo?.mode === inputMode ? handleDemoScan(selectedDemo.id, inputMode) : void handleScan()}
                    disabled={!inputValue.trim()}
                    className="bg-slate-900 text-white h-13 rounded-xl font-bold text-sm flex items-center justify-center gap-2 hover:bg-indigo-700 transition-all disabled:opacity-40 disabled:cursor-not-allowed shadow-sm w-full cursor-pointer"
                  >
                    <Scan className="w-4 h-4" />
                    {demoMode && selectedDemo?.mode === "message" ? "Show Demo Result" : "Extract & Deep Scan"}
                  </button>
                </div>
              )}

              {/* One-Click Live Examples */}
              <div className="pt-1">
                <p className="text-[10px] font-bold uppercase tracking-widest text-slate-400 mb-2.5">
                  Try a live example (1 click)
                </p>
                <div className="flex flex-wrap gap-2">
                  {QUICK_EXAMPLES.map((ex) => (
                    <button
                      key={ex.label}
                      type="button"
                      onClick={() => {
                        setInputMode(ex.mode);
                        setInputValue(ex.value);
                        setSelectedDemo(null);
                        void handleScan(ex.value, ex.mode);
                      }}
                      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-semibold transition-all cursor-pointer ${tagStyle[ex.tag]}`}
                    >
                      <span className="text-[9px] font-black tracking-wider opacity-80">{ex.tag}</span>
                      <span>{ex.label}</span>
                    </button>
                  ))}
                </div>
              </div>

              {error && (
                <p role="alert" className="text-sm font-medium text-rose-800 bg-rose-50 border border-rose-200 rounded-xl p-3.5">
                  {error}
                </p>
              )}
            </div>

            {/* Collapsible Demo Fixture Library */}
            <div className="border-t border-slate-200 bg-slate-50/70">
              <div className="px-6 py-4 flex flex-wrap items-center justify-between gap-3">
                <button
                  type="button"
                  onClick={() => setShowLibrary((open) => !open)}
                  className="flex items-center gap-2 text-xs font-bold text-slate-700 hover:text-slate-900 cursor-pointer"
                >
                  {showLibrary ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                  Demo Test Library ({demoSamples.length} URL &amp; message fixtures)
                </button>
                <button
                  type="button"
                  aria-pressed={demoMode}
                  onClick={() => {
                    setDemoMode((value) => !value);
                    setSelectedDemo(null);
                    if (!showLibrary) setShowLibrary(true);
                  }}
                  className={`rounded-lg border px-3 py-1.5 text-[11px] font-bold transition-colors cursor-pointer ${
                    demoMode
                      ? "border-indigo-300 bg-indigo-50 text-indigo-800"
                      : "border-slate-300 bg-white text-slate-600 hover:bg-slate-100"
                  }`}
                >
                  Demo Mode: {demoMode ? "ON" : "OFF"}
                </button>
              </div>

              {showLibrary && (
                <div className="px-6 pb-6 space-y-4">
                  {demoMode && (
                    <div className="rounded-lg border border-indigo-200 bg-indigo-50 p-3 text-xs leading-5 text-indigo-900">
                      <strong>DEMO MODE ACTIVE.</strong> Use a fixture&apos;s Show URL result or Show message result button for a predefined presentation result. Manual input always uses the live backend.
                    </div>
                  )}

                  <div className="flex gap-2">
                    {(["DANGEROUS", "SUSPICIOUS", "SAFE"] as const).map((cat) => (
                      <button
                        key={cat}
                        type="button"
                        onClick={() => setActiveCategory(cat)}
                        className={`rounded-lg px-3 py-1.5 text-[11px] font-bold uppercase tracking-wider border transition-all cursor-pointer ${
                          activeCategory === cat
                            ? cat === "SAFE"
                              ? "bg-emerald-600 text-white border-emerald-600"
                              : cat === "SUSPICIOUS"
                                ? "bg-amber-500 text-white border-amber-500"
                                : "bg-rose-600 text-white border-rose-600"
                            : "bg-white text-slate-600 border-slate-200 hover:bg-slate-100"
                        }`}
                      >
                        {cat} (10)
                      </button>
                    ))}
                  </div>

                  <div className="grid gap-3 md:grid-cols-2">
                    {categorySamples.map((sample, index) => {
                      const urlCopyKey = `${sample.id}-url`;
                      const messageCopyKey = `${sample.id}-message`;
                      return (
                        <article key={sample.id} className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-2xs">
                          <div className="mb-2 flex items-center justify-between gap-2">
                            <p className="text-xs font-bold text-slate-900">{index + 1}. {sample.title}</p>
                            <button
                              type="button"
                              onClick={() => void copyDemoText(sample.url, urlCopyKey)}
                              aria-label="Copy URL"
                              className="rounded border border-slate-200 p-1 text-slate-500 hover:bg-slate-100"
                            >
                              {copiedId === urlCopyKey ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                            </button>
                          </div>
                          <code className="block break-all rounded bg-slate-50 p-2 text-[11px] text-slate-700 mb-2">
                            {sample.url}
                          </code>
                          <div className="flex flex-wrap gap-1.5">
                            <button
                              type="button"
                              onClick={() => { setInputMode("url"); setInputValue(sample.url); setSelectedDemo({ id: sample.id, mode: "url" }); }}
                              className="rounded-md border border-slate-300 px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-50 cursor-pointer"
                            >
                              Load URL
                            </button>
                            <button
                              type="button"
                              onClick={() => { setInputMode("message"); setInputValue(sample.message); setSelectedDemo({ id: sample.id, mode: "message" }); }}
                              className="rounded-md border border-slate-300 px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-50 cursor-pointer"
                            >
                              Load SMS
                            </button>
                            <button
                              type="button"
                              onClick={() => void copyDemoText(sample.message, messageCopyKey)}
                              className="rounded-md border border-slate-200 px-2 py-1 text-[11px] font-semibold text-slate-500 hover:bg-slate-50 cursor-pointer"
                            >
                              {copiedId === messageCopyKey ? "Copied" : "Copy SMS"}
                            </button>
                            {demoMode && (
                              <>
                                <button
                                  type="button"
                                  onClick={() => handleDemoScan(sample.id, "url")}
                                  className="rounded-md bg-slate-900 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-slate-700 cursor-pointer"
                                >
                                  URL Result
                                </button>
                                <button
                                  type="button"
                                  onClick={() => handleDemoScan(sample.id, "message")}
                                  className="rounded-md bg-indigo-700 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-indigo-600 cursor-pointer"
                                >
                                  SMS Result
                                </button>
                              </>
                            )}
                          </div>
                        </article>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Right Col (QR Inspector + Engine Summary) */}
        <div className="lg:col-span-4 space-y-6">
          <div className="bg-white rounded-2xl p-6 border border-slate-200/90 shadow-sm flex flex-col min-h-[330px]">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-base font-extrabold text-slate-900 flex items-center gap-2">
                <QrCode className="w-5 h-5 text-indigo-600" />
                QR &amp; UPI Inspector
              </h3>
              <span className="text-[10px] font-mono font-bold text-emerald-700 uppercase tracking-widest bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded">
                Local
              </span>
            </div>
            <p className="text-xs text-slate-600 mb-4 leading-relaxed">
              Drop, paste (<kbd className="rounded bg-slate-100 border border-slate-200 px-1 py-0.5 font-mono text-[10px]">Ctrl+V</kbd>), or browse a QR screenshot. Supports <strong>phishing URLs, UPI payments, dark-mode QRs, Wi-Fi &amp; SMS</strong>.
            </p>
            <input
              ref={qrFileInputRef}
              type="file"
              accept="image/png,image/jpeg,image/webp,image/gif,image/bmp"
              className="sr-only"
              tabIndex={-1}
              onChange={(event) => {
                void handleQrFile(event.target.files?.[0]);
                event.target.value = "";
              }}
            />
            <button
              type="button"
              onClick={() => qrFileInputRef.current?.click()}
              onDragOver={(event) => { event.preventDefault(); setQrDragging(true); }}
              onDragLeave={() => setQrDragging(false)}
              onDrop={(event) => {
                event.preventDefault();
                setQrDragging(false);
                void handleQrFile(event.dataTransfer.files?.[0]);
              }}
              className={`border-2 border-dashed rounded-xl flex-1 flex flex-col items-center justify-center text-center cursor-pointer transition-all group w-full p-5 ${
                qrDragging
                  ? "border-indigo-500 bg-indigo-50 scale-[1.01]"
                  : "border-slate-300 bg-slate-50/70 hover:bg-indigo-50/40 hover:border-indigo-400"
              }`}
            >
              {qrStatus === "decoding" ? (
                <>
                  <div className="w-7 h-7 border-3 border-slate-300 border-t-indigo-600 rounded-full animate-spin mb-3" />
                  <p className="text-sm font-bold text-slate-900">Decoding QR code…</p>
                  <p className="text-[11px] text-slate-500 mt-1">Running multi-pass contrast &amp; invert scan</p>
                </>
              ) : (
                <>
                  <UploadCloud className={`w-8 h-8 mb-3 transition-transform group-hover:-translate-y-0.5 ${qrDragging ? "text-indigo-600" : "text-slate-400 group-hover:text-indigo-600"}`} />
                  <p className="text-sm font-bold text-slate-800">{qrDragging ? "Release to scan QR" : "Drop QR image, paste, or browse"}</p>
                  <p className="text-[10px] font-mono text-slate-400 mt-2 font-bold tracking-widest uppercase">PNG, JPG, WEBP · Max 10MB</p>
                </>
              )}
            </button>

            <div className="mt-4 pt-4 border-t border-slate-100">
              <p className="text-[10px] font-bold uppercase tracking-widest text-slate-400 mb-2">
                Try a sample QR (1 click)
              </p>
              <div className="flex flex-wrap gap-1.5">
                {SAMPLE_QR_CODES.map((qr) => (
                  <button
                    key={qr.file}
                    type="button"
                    onClick={async () => {
                      try {
                        const res = await fetch(qr.file);
                        if (!res.ok) throw new Error("Could not load sample QR");
                        const blob = await res.blob();
                        const file = new File([blob], qr.name, { type: "image/png" });
                        await handleQrFile(file);
                      } catch (err) {
                        setError(err instanceof Error ? err.message : "Could not load sample QR");
                      }
                    }}
                    className={`rounded-full border px-2.5 py-1 text-[11px] font-semibold transition-colors cursor-pointer ${qr.tone}`}
                  >
                    {qr.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="bg-white rounded-2xl p-6 border border-slate-200/90 shadow-sm">
            <h3 className="font-extrabold text-sm text-slate-900 mb-4 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-600" />
              Risk Verdict Scale
            </h3>
            <div className="space-y-2.5 text-xs">
              <div className="flex items-center justify-between rounded-lg bg-emerald-50 border border-emerald-200 px-3 py-2">
                <span className="font-bold text-emerald-800">0 – 29 · SAFE</span>
                <span className="text-emerald-700">Low risk / official</span>
              </div>
              <div className="flex items-center justify-between rounded-lg bg-amber-50 border border-amber-200 px-3 py-2">
                <span className="font-bold text-amber-800">30 – 49 · SUSPICIOUS</span>
                <span className="text-amber-700">Verify before clicking</span>
              </div>
              <div className="flex items-center justify-between rounded-lg bg-rose-50 border border-rose-200 px-3 py-2">
                <span className="font-bold text-rose-800">50 – 100 · DANGEROUS</span>
                <span className="text-rose-700">Avoid &amp; do not pay</span>
              </div>
            </div>
            <p className="mt-4 text-[11px] leading-5 text-slate-500">
              ML model: <strong className="text-slate-700">{apiHealth.ml === "available" ? "Active with SHAP" : apiHealth.status === "offline" ? "Offline" : "Ready"}</strong> · External lookups time-boxed for fast response.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
