"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import {
  AlertOctagon,
  AlertTriangle,
  Check,
  CheckCircle,
  Clock,
  Copy,
  FileJson,
  Info,
  Link2,
  QrCode,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  formatVerdict,
  isMessageScan,
  primaryScan,
  readSelectedScan,
  type ScanRecord,
  type ScanResponse,
} from "@/lib/scamshield";

function score(value: unknown): string {
  return typeof value === "number" ? value.toFixed(1) : "N/A";
}

function verdictTheme(verdictRaw: string) {
  const verdict = formatVerdict(verdictRaw);
  if (verdict === "DANGEROUS") {
    return {
      label: "DANGEROUS",
      badge: "bg-red-600 text-white",
      softBg: "bg-red-50 border-red-200",
      text: "text-red-900",
      bar: "bg-red-600",
      Icon: ShieldAlert,
    };
  }
  if (verdict === "SUSPICIOUS") {
    return {
      label: "SUSPICIOUS",
      badge: "bg-amber-500 text-white",
      softBg: "bg-amber-50 border-amber-200",
      text: "text-amber-900",
      bar: "bg-amber-500",
      Icon: AlertTriangle,
    };
  }
  if (verdict === "SAFE") {
    return {
      label: "SAFE",
      badge: "bg-emerald-600 text-white",
      softBg: "bg-emerald-50 border-emerald-200",
      text: "text-emerald-900",
      bar: "bg-emerald-600",
      Icon: ShieldCheck,
    };
  }
  return {
    label: verdict || "INFO",
    badge: "bg-slate-600 text-white",
    softBg: "bg-slate-50 border-slate-200",
    text: "text-slate-900",
    bar: "bg-slate-400",
    Icon: Info,
  };
}

const friendlyRuleTitles: Record<string, string> = {
  URL_RESERVED_INVALID_TLD: "Reserved / Fake .invalid Domain",
  URL_IP_HOST: "Raw IP Address Instead of Domain",
  URL_USERINFO_TRICK: "Deceptive '@' Hidden Destination",
  URL_PUNYCODE: "Encoded Lookalike Characters (Punycode)",
  URL_HOMOGLYPH_SIGNAL: "Homoglyph Lookalike Signal",
  URL_TYPOSQUAT_DOMAIN: "Lookalike / Typosquat Brand Domain",
  URL_EMBEDDED_DOMAIN_SPOOF: "Subdomain Spoofing (Fake Parent Domain)",
  URL_EXCESSIVE_SUBDOMAINS: "Excessive Subdomain Nesting",
  URL_SUSPICIOUS_TLD: "High-Risk Domain Ending",
  URL_SUSPICIOUS_PORT: "Unusual Network Port",
  URL_NO_HTTPS: "Unencrypted HTTP Connection",
  URL_OBFUSCATION: "Hidden / Encoded URL Characters",
  URL_EXCESSIVE_LENGTH: "Unusually Long Web Address",
  URL_SUSPICIOUS_KEYWORDS: "Sensitive Account Wording",
  URL_CREDENTIAL_KEYWORDS: "Login / Password / KYC Wording",
  URL_PAYMENT_KEYWORDS: "Payment / Refund / Prize Wording",
  URL_URGENCY_KEYWORDS: "Urgency / Panic Wording",
  URL_SHORTENER: "Hidden-Destination URL Shortener",
  URL_DOUBLE_SLASH_PATH: "Unusual Double-Slash Redirect Path",
  URL_BRAND_IMPERSONATION: "Brand Name on Unofficial Website",
};

const severityBadge: Record<string, string> = {
  critical: "bg-red-700 text-white",
  high: "bg-red-100 text-red-800 border border-red-200",
  medium: "bg-amber-100 text-amber-800 border border-amber-200",
  low: "bg-slate-100 text-slate-700 border border-slate-200",
};

function RiskGauge({ value, verdictLabel }: { value: number | null; verdictLabel: string }) {
  const clamped = value === null ? 0 : Math.max(0, Math.min(100, value));
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (clamped / 100) * circumference;
  const strokeColor =
    value === null
      ? "#94a3b8"
      : verdictLabel === "DANGEROUS"
        ? "#dc2626"
        : verdictLabel === "SUSPICIOUS"
          ? "#f59e0b"
          : "#059669";

  return (
    <div className="relative flex items-center justify-center w-32 h-32 shrink-0 rounded-2xl bg-white border border-gray-200/80 shadow-sm">
      <svg className="w-28 h-28 -rotate-90" viewBox="0 0 110 110" aria-hidden="true">
        <circle cx="55" cy="55" r={radius} fill="none" stroke="#e2e8f0" strokeWidth="10" />
        <circle
          cx="55"
          cy="55"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={{ transition: "stroke-dashoffset 700ms cubic-bezier(0.16, 1, 0.3, 1)" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="text-3xl font-black text-slate-900 leading-none">
          {value !== null ? value.toFixed(0) : "—"}
        </span>
        <span className="text-[10px] font-bold uppercase tracking-widest text-slate-400 mt-1">
          {value !== null ? "/ 100" : "no url"}
        </span>
      </div>
    </div>
  );
}

function UrlAnatomyStrip({
  rawUrl,
  destinationHost,
  verdictLabel,
  decoy,
}: {
  rawUrl: string;
  destinationHost: string;
  verdictLabel: string;
  decoy: string | null;
}) {
  let scheme = "https://";
  let path = "";
  try {
    const parsed = new URL(rawUrl.includes("://") ? rawUrl : `https://${rawUrl}`);
    scheme = `${parsed.protocol}//`;
    path = `${parsed.pathname === "/" ? "" : parsed.pathname}${parsed.search}`;
  } catch {
    return null;
  }

  const hostTone =
    verdictLabel === "DANGEROUS"
      ? "bg-red-100 text-red-900 border-red-300"
      : verdictLabel === "SUSPICIOUS"
        ? "bg-amber-100 text-amber-900 border-amber-300"
        : "bg-emerald-100 text-emerald-900 border-emerald-300";

  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
      <p className="text-[10px] font-bold uppercase tracking-widest text-slate-500 mb-2.5">
        URL Anatomy — Where this link really goes
      </p>
      <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs sm:text-sm">
        <span className="rounded-md bg-white border border-slate-200 px-2 py-1 text-slate-500">{scheme}</span>
        {decoy && (
          <span className="rounded-md bg-rose-50 border border-rose-200 px-2 py-1 text-rose-700 line-through" title="Fake decoy text ignored by browser">
            {decoy}@
          </span>
        )}
        <span className={`rounded-md border px-2.5 py-1 font-extrabold ${hostTone}`} title="Actual destination server">
          {destinationHost}
        </span>
        {path && (
          <span className="rounded-md bg-white border border-slate-200 px-2 py-1 text-slate-600 break-all max-w-full">
            {path.length > 60 ? `${path.slice(0, 60)}…` : path}
          </span>
        )}
      </div>
    </div>
  );
}

function SignalBar({ name, signal }: { name: string; signal?: Record<string, unknown> }) {
  const status = typeof signal?.status === "string" ? signal.status : "unavailable";
  const signalScore = typeof signal?.score === "number" ? signal.score : null;
  const available = status === "available" && signalScore !== null;
  const barColor = !available
    ? "bg-slate-200"
    : signalScore >= 50
      ? "bg-red-500"
      : signalScore >= 30
        ? "bg-amber-500"
        : "bg-emerald-500";

  return (
    <div className="rounded-xl border border-gray-200 bg-white p-4 shadow-sm">
      <div className="flex items-center justify-between gap-2 mb-2">
        <span className="text-xs font-bold uppercase tracking-wider text-gray-600">{name}</span>
        <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
          status === "available" ? "bg-emerald-50 text-emerald-700" : status === "failed" ? "bg-red-50 text-red-700" : "bg-slate-100 text-slate-500"
        }`}>
          {status.replaceAll("_", " ")}
        </span>
      </div>
      <div className="flex items-baseline justify-between mb-2">
        <span className="text-2xl font-extrabold text-gray-900">
          {available ? signalScore.toFixed(1) : "—"}
        </span>
        <span className="text-xs text-gray-400">{available ? "/ 100" : "no score"}</span>
      </div>
      <div className="h-2 w-full overflow-hidden rounded-full bg-gray-100">
        <div
          className={`h-full rounded-full transition-all ${barColor}`}
          style={{ width: `${available ? Math.max(4, Math.min(100, signalScore)) : 0}%` }}
        />
      </div>
    </div>
  );
}

export default function ForensicsPage() {
  const [response, setResponse] = useState<ScanResponse | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    queueMicrotask(() => setResponse(readSelectedScan()));
  }, []);

  const demoMetadata = response?.metadata;
  if (response && demoMetadata?.demo_mode === true) {
    const messageResult = isMessageScan(response);
    const demoInput = messageResult ? response.original_message : response.original_input;
    const demoVerdict = messageResult ? response.overall_verdict : response.verdict;
    const demoScore = messageResult ? response.overall_risk_score : response.risk_score;
    const theme = verdictTheme(String(demoMetadata.demo_category ?? demoVerdict));
    return (
      <div className="max-w-5xl mx-auto space-y-6 pb-20">
        <header className="flex items-center justify-between border-b border-gray-200 pb-4">
          <div className="text-sm font-semibold uppercase tracking-widest text-gray-500">SEC OPS / <span className="text-gray-900">Demo Forensics</span></div>
          <Link href="/" className="text-sm font-bold text-gray-900 hover:text-blue-600">Back to scanner</Link>
        </header>
        <section className="rounded-2xl border border-indigo-200 bg-indigo-50 p-4">
          <p className="text-xs font-black uppercase tracking-widest text-indigo-900">Demo result — not a live model prediction</p>
          <p className="mt-1 text-sm leading-6 text-indigo-900">This result is a predefined presentation fixture. Switch Demo Mode OFF and run a live scan to see real rules, ML, SHAP, and QR analysis.</p>
        </section>
        <section className="space-y-6 rounded-2xl border border-gray-200 bg-white p-8 shadow-sm">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h1 className="text-3xl font-bold text-gray-900">Threat Forensics Report</h1>
              <p className="mt-2 text-sm text-gray-500">{messageResult ? "Demonstration message scan" : "Demonstration URL scan"} · Fixture {String(demoMetadata.demo_fixture_id ?? "")}</p>
            </div>
            <span className={`rounded-lg px-4 py-2 text-sm font-bold ${theme.badge}`}>{theme.label}</span>
          </div>
          <div className="rounded-xl border border-gray-200 bg-gray-50 p-5">
            <p className="mb-2 text-xs font-bold uppercase tracking-wider text-gray-500">{messageResult ? "Demonstration message" : "Demonstration URL"}</p>
            <code className="break-all text-sm text-gray-900">{demoInput}</code>
          </div>
          <div className={`rounded-xl border p-6 ${theme.softBg}`}>
            <p className={`text-xs font-bold uppercase tracking-wider ${theme.text}`}>Predefined demo risk score</p>
            <p className="mt-1 text-5xl font-black text-gray-900">{typeof demoScore === "number" ? demoScore.toFixed(1) : "—"}<span className="text-xl text-gray-400">/100</span></p>
            <p className={`mt-3 text-sm leading-6 ${theme.text}`}>{response.recommendation}</p>
          </div>
          <div className="flex flex-wrap gap-3">
            <Link href="/" className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-700">Return to scanner</Link>
            <Link href="/history" className="rounded-lg border border-gray-300 px-4 py-2 text-sm font-semibold text-gray-700 hover:bg-gray-50">View scan history</Link>
          </div>
        </section>
      </div>
    );
  }

  const scan = response ? primaryScan(response) : null;
  const message = response && isMessageScan(response) ? response : null;

  if (!scan && !message) {
    return (
      <div className="max-w-5xl mx-auto bg-white rounded-2xl border border-gray-200 p-8 space-y-4">
        <h1 className="text-3xl font-bold text-gray-900">Threat Forensics Report</h1>
        <p className="text-gray-600">No scan is loaded yet. Scan a URL, SMS/message, or QR code to view a detailed report.</p>
        <Link href="/" className="inline-block bg-gray-900 text-white px-5 py-2.5 rounded-lg font-bold hover:bg-gray-800">
          Start a scan
        </Link>
      </div>
    );
  }

  const displayed = scan ?? ({
    input_type: "message",
    original_input: message?.original_message ?? "",
    verdict: message?.overall_verdict ?? "no_url_detected",
    risk_score: message?.overall_risk_score ?? 0,
    recommendation: message?.recommendation ?? "",
  } as ScanRecord);

  const hasNumericScore = typeof (scan ? displayed.risk_score : message?.overall_risk_score) === "number";
  const numericScore = hasNumericScore ? Number(scan ? displayed.risk_score : message?.overall_risk_score) : null;
  const theme = verdictTheme(displayed.verdict);
  const VerdictIcon = theme.Icon;

  const meta = (displayed.engine_metadata ?? displayed.metadata ?? {}) as Record<string, unknown>;
  const msgMeta = (message?.metadata ?? {}) as Record<string, unknown>;
  const messageSignals = Array.isArray(msgMeta.message_signals)
    ? (msgMeta.message_signals as Array<Record<string, unknown>>)
    : [];

  const isQr = meta.qr_decoded === true || displayed.input_type === "qr";
  const qrTitle = typeof meta.qr_title === "string" ? meta.qr_title : "Decoded from QR Code";
  const qrDetails =
    meta.qr_details && typeof meta.qr_details === "object"
      ? (meta.qr_details as Record<string, unknown>)
      : null;

  const destinationHost = typeof meta.destination_host === "string" ? meta.destination_host : null;
  const isTrustedDomain = meta.is_trusted_domain === true;
  const trustedDomain = typeof meta.trusted_domain === "string" ? meta.trusted_domain : null;
  const userinfoDecoy = typeof meta.userinfo_decoy === "string" ? meta.userinfo_decoy : null;
  const embeddedDomain = typeof meta.embedded_trusted_domain === "string" ? meta.embedded_trusted_domain : null;
  const matchedTyposquat = Array.isArray(meta.matched_typosquat) && meta.matched_typosquat.length === 2
    ? (meta.matched_typosquat as [string, string])
    : null;

  const plainSummary = typeof meta.plain_english_summary === "string"
    ? meta.plain_english_summary
    : displayed.recommendation;
  const keyReasons = Array.isArray(meta.key_reasons)
    ? meta.key_reasons.filter((item): item is string => typeof item === "string")
    : [];
  const safetyTips = Array.isArray(meta.safety_tips)
    ? meta.safety_tips.filter((item): item is string => typeof item === "string")
    : [];

  const breakdown = displayed.score_breakdown;
  const rules = displayed.evidence ?? displayed.triggered_rules ?? [];
  const original = message?.original_message ?? displayed.original_input;

  const shapSignal = displayed.shap_result;
  const shapPayload = shapSignal && typeof shapSignal.value === "object" && shapSignal.value !== null
    ? (shapSignal.value as Record<string, unknown>)
    : null;
  const shapFeatures = Array.isArray(shapPayload?.top_features)
    ? shapPayload.top_features.filter((item): item is Record<string, unknown> => typeof item === "object" && item !== null)
    : [];
  const maxShapAbs = Math.max(
    0.001,
    ...shapFeatures.map((f) => (typeof f.shap_value === "number" ? Math.abs(f.shap_value) : 0)),
  );

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(original);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="max-w-[1160px] mx-auto space-y-6 pb-20">
      <header className="flex items-center justify-between border-b border-gray-200 pb-4">
        <div className="text-sm font-semibold text-gray-500 uppercase tracking-widest">
          <Link href="/history" className="hover:text-gray-900">SEC OPS</Link> /{" "}
          <span className="text-gray-900">Threat Forensics</span>
        </div>
        <Link href="/" className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-bold uppercase tracking-wider text-white hover:bg-slate-800">
          New Scan
        </Link>
      </header>

      <section className="bg-white rounded-3xl border border-slate-200/90 shadow-sm p-6 md:p-8 space-y-8 animate-fade-in-up">
        {/* Hero Verdict Card */}
        <div className={`rounded-2xl border p-6 ${theme.softBg}`}>
          <div className="flex flex-wrap items-center justify-between gap-6">
            <div className="space-y-2.5 max-w-2xl">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1 text-xs font-extrabold uppercase tracking-wider shadow-xs ${theme.badge}`}>
                  <VerdictIcon className="h-4 w-4" />
                  {theme.label}
                </span>
                {isQr && (
                  <span className="inline-flex items-center gap-1.5 rounded-full bg-white border border-gray-200 px-3 py-1 text-xs font-bold text-gray-800">
                    <QrCode className="h-3.5 w-3.5 text-indigo-600" />
                    {qrTitle}
                  </span>
                )}
                {isTrustedDomain && theme.label === "SAFE" && (
                  <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-100 border border-emerald-200 px-3 py-1 text-xs font-bold text-emerald-800">
                    <CheckCircle className="h-3.5 w-3.5" />
                    Official Verified Domain
                  </span>
                )}
              </div>
              <h1 className="text-2xl md:text-3xl font-extrabold text-gray-900 leading-tight">
                {plainSummary}
              </h1>
              <p className="text-xs text-gray-600 flex items-center gap-1.5">
                <Clock className="h-3.5 w-3.5" />
                {displayed.timestamp ? new Date(displayed.timestamp).toLocaleString() : "Live backend scan"}
                {displayed.scan_id ? ` · ID ${displayed.scan_id.slice(0, 8)}` : ""}
              </p>
            </div>

            <RiskGauge value={numericScore} verdictLabel={theme.label} />
          </div>

          {numericScore !== null && (
            <div className="mt-5">
              <div className="relative h-3 w-full overflow-hidden rounded-full bg-white/90 border border-gray-200">
                <div
                  className={`h-full rounded-full transition-all duration-700 ${theme.bar}`}
                  style={{ width: `${Math.max(3, Math.min(100, numericScore))}%` }}
                />
                <div className="absolute top-0 bottom-0 left-[30%] w-0.5 bg-gray-500/50" title="Suspicious threshold (30)" />
                <div className="absolute top-0 bottom-0 left-[50%] w-0.5 bg-gray-800/70" title="Dangerous threshold (50)" />
              </div>
              <div className="mt-1.5 flex justify-between text-[10px] font-bold uppercase tracking-wider text-gray-600">
                <span>0 Safe</span>
                <span>30 Suspicious</span>
                <span>50 Dangerous</span>
                <span>100 Critical</span>
              </div>
            </div>
          )}
        </div>

        {/* Visual URL Anatomy */}
        {destinationHost && !message && !isQr && (
          <UrlAnatomyStrip
            rawUrl={original}
            destinationHost={destinationHost}
            verdictLabel={theme.label}
            decoy={userinfoDecoy}
          />
        )}

        {/* Scanned Input & Destination Reality Check */}
        <div className="grid gap-4 md:grid-cols-2">
          <div className="rounded-xl border border-gray-200 bg-gray-50 p-5">
            <div className="text-[10px] font-bold text-gray-500 uppercase tracking-widest mb-2">
              {message ? "Scanned Message" : isQr ? "Decoded QR Payload" : "Analyzed URL"}
            </div>
            <code className="block text-sm font-mono text-gray-900 break-all">{original}</code>
            {message && (
              <p className="mt-3 text-xs font-medium text-gray-600">
                Extracted HTTP(S) links: <strong>{message.extracted_urls.length}</strong>
              </p>
            )}
          </div>

          {destinationHost && !message && (
            <div className={`rounded-xl border p-5 ${
              userinfoDecoy || embeddedDomain || matchedTyposquat
                ? "border-red-200 bg-red-50/70"
                : isTrustedDomain
                  ? "border-emerald-200 bg-emerald-50/70"
                  : "border-gray-200 bg-gray-50"
            }`}>
              <div className="text-[10px] font-bold text-gray-500 uppercase tracking-widest mb-2">
                Real Destination Website
              </div>
              <p className="font-mono text-lg font-extrabold text-gray-900 break-all">{destinationHost}</p>
              {userinfoDecoy && (
                <p className="mt-2 text-xs font-semibold text-red-800">
                  Deception alert: The link pretends to be <code>{userinfoDecoy}</code> before the <code>@</code> symbol, but actually connects to <code>{destinationHost}</code>.
                </p>
              )}
              {embeddedDomain && (
                <p className="mt-2 text-xs font-semibold text-red-800">
                  Subdomain spoof: <code>{embeddedDomain}</code> is only a label inside the real website <code>{destinationHost}</code>.
                </p>
              )}
              {matchedTyposquat && (
                <p className="mt-2 text-xs font-semibold text-red-800">
                  Lookalike spelling: <code>{matchedTyposquat[0]}</code> imitates the real brand <strong>{matchedTyposquat[1]}</strong>.
                </p>
              )}
              {isTrustedDomain && trustedDomain && (
                <p className="mt-2 text-xs font-semibold text-emerald-800">
                  Verified official domain matching <code>{trustedDomain}</code> over encrypted HTTPS.
                </p>
              )}
              {!userinfoDecoy && !embeddedDomain && !matchedTyposquat && !isTrustedDomain && (
                <p className="mt-2 text-xs text-gray-600">
                  Always read the domain right before the first <code>/</code>—that is who actually owns the page.
                </p>
              )}
            </div>
          )}

          {qrDetails && (
            <div className="rounded-xl border border-indigo-200 bg-indigo-50/60 p-5">
              <div className="text-[10px] font-bold text-indigo-700 uppercase tracking-widest mb-3">
                Decoded QR Details
              </div>
              <dl className="space-y-2 text-sm">
                {Object.entries(qrDetails).map(([label, value]) => (
                  <div key={label} className="flex justify-between gap-4 border-b border-indigo-100 pb-1.5 last:border-none">
                    <dt className="font-semibold text-gray-600">{label}</dt>
                    <dd className="font-mono text-right text-gray-900 break-all">{String(value)}</dd>
                  </div>
                ))}
              </dl>
            </div>
          )}
        </div>

        {/* Why & What to Do Next */}
        {(keyReasons.length > 0 || safetyTips.length > 0) && (
          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-gray-200 bg-white p-6">
              <h2 className="text-base font-extrabold text-gray-900 mb-3">
                Why ScamShield gave this verdict
              </h2>
              <ul className="space-y-2.5 text-sm leading-6 text-gray-700">
                {keyReasons.map((reason, index) => (
                  <li key={index} className="flex items-start gap-2.5">
                    <span className={`mt-2 h-2 w-2 shrink-0 rounded-full ${theme.bar}`} />
                    <span>{reason}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-xl border border-gray-200 bg-slate-50 p-6">
              <h2 className="text-base font-extrabold text-gray-900 mb-3">
                What you should do next
              </h2>
              <ul className="space-y-2.5 text-sm leading-6 text-gray-700">
                {(safetyTips.length ? safetyTips : [displayed.recommendation]).map((tip, index) => (
                  <li key={index} className="flex items-start gap-2.5">
                    <CheckCircle className="mt-0.5 h-4 w-4 shrink-0 text-slate-700" />
                    <span>{tip}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}

        {/* Message Social-Engineering Cues */}
        {messageSignals.length > 0 && (
          <div className="rounded-xl border border-amber-200 bg-amber-50/50 p-6">
            <h2 className="text-base font-extrabold text-gray-900 mb-3">
              Message wording warning signs
            </h2>
            <div className="grid gap-3 md:grid-cols-2">
              {messageSignals.map((cue, index) => (
                <div key={`${String(cue.cue_id ?? index)}`} className="rounded-lg border border-amber-200 bg-white p-4">
                  <div className="flex items-center justify-between gap-2">
                    <strong className="text-sm text-gray-900">{String(cue.title ?? "Suspicious wording")}</strong>
                    <span className={`rounded px-2 py-0.5 text-[10px] font-bold uppercase ${severityBadge[String(cue.severity ?? "medium")] ?? severityBadge.medium}`}>
                      {String(cue.severity ?? "medium")}
                    </span>
                  </div>
                  <p className="mt-2 text-sm text-gray-700 leading-5">{String(cue.explanation ?? "")}</p>
                  {Array.isArray(cue.matched_phrases) && cue.matched_phrases.length > 0 && (
                    <p className="mt-2 text-xs text-gray-500">
                      Matched phrases: {cue.matched_phrases.map((p) => `"${String(p)}"`).join(", ")}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Multi-URL Results in Message */}
        {message && message.scan_results.length > 0 && (
          <div>
            <h2 className="text-lg font-bold text-gray-900 border-b border-gray-200 pb-2 mb-4">
              Links found inside this message
            </h2>
            <div className="space-y-3">
              {message.scan_results.map((item, index) => {
                const itemTheme = verdictTheme(item.verdict);
                const itemMeta = (item.engine_metadata ?? {}) as Record<string, unknown>;
                return (
                  <div key={`${item.original_input}-${index}`} className="border border-gray-200 rounded-xl p-4 bg-white">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <code className="text-sm font-mono text-gray-900 break-all">{item.original_input}</code>
                      <span className={`shrink-0 px-2.5 py-1 rounded text-xs font-bold ${itemTheme.badge}`}>
                        {itemTheme.label} · {score(item.risk_score)}/100
                      </span>
                    </div>
                    <p className="text-sm text-gray-700 mt-2">
                      {typeof itemMeta.plain_english_summary === "string" ? itemMeta.plain_english_summary : item.recommendation}
                    </p>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Security Rules Triggered */}
        {!isQr && (
          <div>
            <h2 className="text-lg font-bold text-gray-900 border-b border-gray-200 pb-2 mb-4">
              Security rule findings ({rules.length})
            </h2>
            {rules.length ? (
              <div className="space-y-3">
                {rules.map((item, index) => {
                  const ruleId = String(item.rule_id ?? item.feature ?? "evidence");
                  const sev = String(item.severity ?? "medium").toLowerCase();
                  return (
                    <div key={`${ruleId}-${index}`} className="border border-gray-200 rounded-xl p-4 bg-white">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <strong className="text-sm font-bold text-gray-900">
                            {friendlyRuleTitles[ruleId] ?? ruleId}
                          </strong>
                          <span className={`rounded px-2 py-0.5 text-[10px] font-bold uppercase ${severityBadge[sev] ?? severityBadge.low}`}>
                            {sev}
                          </span>
                        </div>
                        <span className="text-xs font-mono text-gray-500">weight +{String(item.score ?? item.contribution ?? 0)}</span>
                      </div>
                      <p className="text-sm leading-6 text-gray-700 mt-2">
                        {String(item.explanation ?? "A URL pattern matched a security rule.")}
                      </p>
                      <details className="mt-2">
                        <summary className="cursor-pointer text-xs font-semibold text-gray-400 hover:text-gray-600">Technical rule metadata</summary>
                        <p className="mt-1.5 font-mono text-[11px] text-gray-500">
                          ID: {ruleId} · Feature: {String(item.feature ?? "—")} · Value: {String(item.value ?? "—")}
                        </p>
                      </details>
                    </div>
                  );
                })}
              </div>
            ) : (
              <p className="text-sm text-emerald-700 bg-emerald-50 border border-emerald-200 rounded-xl p-4 flex items-center gap-2">
                <CheckCircle className="w-4 h-4 shrink-0" />
                No suspicious URL rules were triggered for this link.
              </p>
            )}
          </div>
        )}

        {/* Signal Breakdown Bars */}
        <div>
          <h2 className="text-lg font-bold text-gray-900 border-b border-gray-200 pb-2 mb-4">
            Detection layer breakdown
          </h2>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <SignalBar name="Rules" signal={displayed.rule_result} />
            <SignalBar name="ML Model" signal={displayed.ml_result} />
            <SignalBar name="Reputation" signal={displayed.reputation_result} />
            <SignalBar name="Domain" signal={displayed.domain_intelligence_result} />
            <SignalBar name="Redirects" signal={displayed.redirect_result} />
          </div>
          {breakdown?.unavailable_signals && breakdown.unavailable_signals.length > 0 && (
            <p className="text-xs text-gray-500 mt-3">
              Signals not available for this scan: {breakdown.unavailable_signals.join(", ")}. Missing signals are never assumed to be safe.
            </p>
          )}
        </div>

        {/* Visual SHAP Explanation */}
        {!isQr && (
          <section className="rounded-2xl border border-slate-200 bg-white p-6">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <p className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Explainable AI · SHAP</p>
                <h2 className="mt-1 text-lg font-extrabold text-slate-950">Which URL fragments influenced the ML model?</h2>
              </div>
              <span className={`rounded-full px-3 py-1 text-xs font-semibold ${shapSignal?.status === "available" ? "bg-emerald-50 text-emerald-700" : "bg-amber-50 text-amber-800"}`}>
                SHAP: {String(shapSignal?.status ?? "unavailable")}
              </span>
            </div>

            {shapPayload ? (
              <>
                <p className="mt-3 rounded-lg bg-slate-50 p-4 text-sm leading-6 text-slate-800">
                  {String(shapPayload.plain_language_summary ?? "The model returned feature-level explanations.")}
                </p>
                <div className="mt-5 space-y-3">
                  {shapFeatures.map((feature, index) => {
                    const towardPhishing = feature.direction === "phishing";
                    const val = typeof feature.shap_value === "number" ? feature.shap_value : 0;
                    const widthPct = Math.max(8, Math.round((Math.abs(val) / maxShapAbs) * 100));
                    return (
                      <article key={`${String(feature.feature)}-${index}`} className="rounded-xl border border-slate-200 p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                          <code className="rounded bg-slate-100 px-2 py-0.5 text-sm font-bold text-slate-900">{String(feature.feature)}</code>
                          <span className={`${towardPhishing ? "text-rose-700" : "text-emerald-700"} text-xs font-bold`}>
                            {towardPhishing ? "↑ Pushed toward phishing" : "↓ Pushed toward safe"}
                          </span>
                        </div>
                        <div className="h-2 w-full overflow-hidden rounded-full bg-slate-100 mb-2">
                          <div
                            className={`h-full rounded-full ${towardPhishing ? "bg-rose-500" : "bg-emerald-500"}`}
                            style={{ width: `${widthPct}%` }}
                          />
                        </div>
                        <p className="text-xs leading-5 text-slate-600">{String(feature.plain_language ?? feature.explanation ?? "")}</p>
                      </article>
                    );
                  })}
                </div>
              </>
            ) : (
              <p className="mt-4 rounded-lg bg-amber-50 p-4 text-sm text-amber-900">
                {String(shapSignal?.error ?? "SHAP explanation is not available for this scan.")}
              </p>
            )}
          </section>
        )}

        {/* Collapsible Raw JSON for technical judges */}
        <details className="rounded-xl border border-gray-200 bg-gray-50 p-4">
          <summary className="cursor-pointer text-sm font-bold text-gray-700">
            Developer / Forensic Raw JSON (score breakdown &amp; signals)
          </summary>
          <div className="mt-4 space-y-4">
            <pre className="bg-gray-900 text-gray-100 rounded-xl p-4 text-xs overflow-auto">
              {JSON.stringify(breakdown ?? {}, null, 2)}
            </pre>
            <pre className="bg-white border border-gray-200 rounded-xl p-4 text-xs overflow-auto max-h-96">
              {JSON.stringify({
                normalized_urls: displayed.normalized_urls ?? [],
                ml_result: displayed.ml_result ?? null,
                reputation_result: displayed.reputation_result ?? null,
                domain_intelligence_result: displayed.domain_intelligence_result ?? null,
                redirect_result: displayed.redirect_result ?? null,
                engine_metadata: meta,
              }, null, 2)}
            </pre>
          </div>
        </details>

        <div className="flex flex-wrap gap-3 pt-2">
          <button
            onClick={() => void handleCopy()}
            className="px-4 py-2 border border-gray-300 rounded-lg text-sm font-semibold flex items-center gap-2 hover:bg-gray-50"
          >
            {copied ? <Check className="w-4 h-4 text-emerald-600" /> : <Copy className="w-4 h-4" />}
            {copied ? "Copied!" : "Copy input"}
          </button>
          <button
            onClick={() => {
              const blob = new Blob([JSON.stringify(response, null, 2)], { type: "application/json" });
              const url = URL.createObjectURL(blob);
              const anchor = document.createElement("a");
              anchor.href = url;
              anchor.download = "scamshield-scan.json";
              anchor.click();
              URL.revokeObjectURL(url);
            }}
            className="px-4 py-2 border border-gray-300 rounded-lg text-sm font-semibold flex items-center gap-2 hover:bg-gray-50"
          >
            <FileJson className="w-4 h-4" /> Export JSON
          </button>
          <span className="px-3 py-2 text-xs text-gray-500 flex items-center gap-1.5"><Link2 className="w-4 h-4" /> No URL is opened by ScamShield UI</span>
          <span className="px-3 py-2 text-xs text-gray-500 flex items-center gap-1.5"><AlertOctagon className="w-4 h-4" /> SHAP is explanatory-only</span>
        </div>
      </section>
    </div>
  );
}
