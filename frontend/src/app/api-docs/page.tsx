"use client";

import { useState } from "react";
import { Copy, Play, Shield, Terminal } from "lucide-react";
import { API_BASE_URL, saveScan, type ScanResponse } from "@/lib/scamshield";
import { supabase } from "@/lib/supabase";

type InputMode = "url" | "message";

const requestExample = [
  "{",
  '  "input": "https://example.com/login",',
  '  "input_type": "url",',
  '  "request_id": "optional UUID"',
  "}",
].join("\n");

const healthExample = [
  "{",
  '  "status": "ok",',
  '  "version": "1.0.0",',
  '  "components": {',
  '    "normalization": "available",',
  '    "rules": "available",',
  '    "ml": "available | unavailable | failed",',
  '    "shap": "configured | not_configured"',
  '  },',
  '  "persistence": "supabase | memory"',
  "}",
  "}",
].join("\n");

const curlExample = [
  'curl -X POST "' + API_BASE_URL + '/scan" \\',
  '  -H "Content-Type: application/json" \\',
  "  -d '{\"input\":\"https://example.com/login\",\"input_type\":\"url\"}'",
].join("\n");

const nodeExample = [
  'const response = await fetch("' + API_BASE_URL + '/scan", {',
  '  method: "POST",',
  '  headers: { "Content-Type": "application/json" },',
  '  body: JSON.stringify({',
  '    input: "https://example.com/login",',
  '    input_type: "url",',
  '    request_id: crypto.randomUUID()',
  '  })',
  '});',
  'const result = await response.json();',
].join("\n");

const pythonExample = [
  "import requests",
  "import uuid",
  "",
  'response = requests.post(',
  '    "' + API_BASE_URL + '/scan",',
  '    json={',
  '        "input": "https://example.com/login",',
  '        "input_type": "url",',
  '        "request_id": str(uuid.uuid4()),',
  '    },',
  "    timeout=45,",
  ")",
  "response.raise_for_status()",
  "result = response.json()",
].join("\n");

export default function ApiDocsPage() {
  const [activeLang, setActiveLang] = useState<"cURL" | "Node.js" | "Python">("cURL");
  const [inputMode, setInputMode] = useState<InputMode>("url");
  const [inputValue, setInputValue] = useState("https://example.com/login");
  const [busy, setBusy] = useState(false);
  const [responseText, setResponseText] = useState<string | null>(null);
  const [requestError, setRequestError] = useState<string | null>(null);
  const [copyMessage, setCopyMessage] = useState<string | null>(null);

  const samples = { "cURL": curlExample, "Node.js": nodeExample, "Python": pythonExample };

  async function copyText(value: string, label: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopyMessage(label + " copied.");
    } catch {
      setCopyMessage("Clipboard access was blocked. Select and copy the code manually.");
    }
  }

  async function runLiveScan() {
    if (!inputValue.trim() || busy) return;
    setBusy(true);
    setRequestError(null);
    setResponseText(null);
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 45_000);
    try {
      const session = supabase ? (await supabase.auth.getSession()).data.session : null;
      const requestBody = {
        input: inputValue,
        input_type: inputMode,
        request_id: crypto.randomUUID(),
      };
      const response = await fetch(API_BASE_URL.replace(/\/$/, "") + "/scan", {
        method: "POST",
        credentials: "include",
        signal: controller.signal,
        headers: {
          "Content-Type": "application/json",
          ...(session?.access_token ? { Authorization: "Bearer " + session.access_token } : {}),
        },
        body: JSON.stringify(requestBody),
      });
      const body = await response.json() as ScanResponse | { detail?: unknown; error?: string };
      setResponseText(JSON.stringify(body, null, 2));
      if (response.ok) saveScan(body as ScanResponse, session?.user.id ?? null);
      if (!response.ok) {
        const detail = "detail" in body ? body.detail : "error" in body ? body.error : null;
        setRequestError(typeof detail === "string" ? detail : "Request failed with HTTP " + response.status);
      }
    } catch (error) {
      setRequestError(error instanceof Error && error.name === "AbortError"
        ? "The request exceeded the 45-second browser timeout."
        : error instanceof Error ? error.message : "Could not reach the ScamShield API.");
    } finally {
      window.clearTimeout(timeout);
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-6xl space-y-8 pb-12">
      <header className="flex items-center justify-between border-b border-gray-200 pb-4">
        <div className="text-sm font-semibold uppercase tracking-widest text-gray-500">
          Sec Ops / <span className="text-gray-900">API Documentation</span>
        </div>
      </header>

      <section className="space-y-3">
        <div className="flex items-center gap-2 text-[10px] font-mono font-bold uppercase tracking-widest text-gray-500">
          <Shield className="h-4 w-4" /> Actual application API
        </div>
        <h1 className="text-4xl font-extrabold tracking-tight text-gray-900">Use the ScamShield scan API</h1>
        <p className="max-w-3xl text-lg leading-relaxed text-gray-600">
          These examples match the FastAPI backend in this repository. The base URL is read from the frontend environment; without it, the app uses the local API at localhost:8000.
        </p>
        <div className="flex flex-wrap items-center gap-3 rounded-lg border border-gray-200 bg-white px-4 py-3 text-sm">
          <span className="font-bold text-gray-500">API base URL</span>
          <code className="break-all font-mono text-gray-900">{API_BASE_URL}</code>
          <button type="button" onClick={() => void copyText(API_BASE_URL, "API URL")} className="ml-auto inline-flex items-center gap-1 text-xs font-semibold text-gray-600 hover:text-gray-900">
            <Copy className="h-3.5 w-3.5" /> Copy
          </button>
        </div>
      </section>

      <section className="grid gap-4 md:grid-cols-2">
        <article className="rounded-xl border border-gray-200 bg-white p-5">
          <div className="mb-3 flex items-center gap-2">
            <span className="rounded bg-gray-900 px-2 py-1 font-mono text-xs font-bold text-white">POST</span>
            <code className="font-mono font-bold text-gray-900">/scan</code>
          </div>
          <p className="text-sm leading-6 text-gray-600">Analyze one URL or a message containing multiple HTTP(S) URLs. The response includes a verdict, optional risk score, evidence, component availability, and SHAP explanation when the model is loaded.</p>
          <div className="mt-4 rounded-lg bg-gray-50 p-3">
            <p className="mb-2 text-[10px] font-bold uppercase tracking-wider text-gray-500">Request body</p>
            <pre className="overflow-x-auto text-xs leading-5 text-gray-800">{requestExample}</pre>
          </div>
          <p className="mt-3 text-xs leading-5 text-gray-500">input_type accepts url, message, or auto. request_id is optional but, when supplied, must be a UUID and enables retry de-duplication for persisted requests.</p>
        </article>
        <article className="rounded-xl border border-gray-200 bg-white p-5">
          <div className="mb-3 flex items-center gap-2">
            <span className="rounded bg-slate-700 px-2 py-1 font-mono text-xs font-bold text-white">GET</span>
            <code className="font-mono font-bold text-gray-900">/health</code>
          </div>
          <p className="text-sm leading-6 text-gray-600">Returns API and component readiness, including normalization, rules, ML, SHAP, reputation, domain intelligence, and redirect analysis.</p>
          <div className="mt-4 rounded-lg bg-gray-50 p-3">
            <p className="mb-2 text-[10px] font-bold uppercase tracking-wider text-gray-500">Example response shape</p>
            <pre className="overflow-x-auto text-xs leading-5 text-gray-800">{healthExample}</pre>
          </div>
        </article>
        <article className="rounded-xl border border-gray-200 bg-white p-5">
          <div className="mb-3 flex items-center gap-2">
            <span className="rounded bg-slate-700 px-2 py-1 font-mono text-xs font-bold text-white">GET</span>
            <code className="font-mono font-bold text-gray-900">/history</code>
          </div>
          <p className="text-sm leading-6 text-gray-600">Returns saved scans for the authenticated user. Requires a Supabase access token in the Authorization: Bearer header and configured backend Supabase persistence.</p>
        </article>
        <article className="rounded-xl border border-gray-200 bg-white p-5">
          <div className="mb-3 flex items-center gap-2">
            <span className="rounded bg-slate-700 px-2 py-1 font-mono text-xs font-bold text-white">GET</span>
            <code className="break-all font-mono font-bold text-gray-900">/history/{"{scan_id}"}</code>
          </div>
          <p className="text-sm leading-6 text-gray-600">Loads one saved report, scoped to the authenticated user. Returns 404 when the scan does not belong to that account or does not exist.</p>
        </article>
      </section>

      <section className="overflow-hidden rounded-xl border border-gray-200 bg-white shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-200 bg-gray-50 p-4">
          <div className="flex items-center gap-2">
            <Terminal className="h-5 w-5 text-gray-700" />
            <h2 className="font-bold text-gray-900">Request examples</h2>
          </div>
          <div className="flex items-center gap-1">
            {(["cURL", "Node.js", "Python"] as const).map((language) => (
              <button key={language} type="button" onClick={() => setActiveLang(language)} aria-pressed={activeLang === language} className={"rounded px-3 py-2 text-xs font-bold " + (activeLang === language ? "bg-gray-900 text-white" : "text-gray-600 hover:bg-gray-200")}>
                {language}
              </button>
            ))}
            <button type="button" onClick={() => void copyText(samples[activeLang], "Code")} className="ml-2 inline-flex items-center gap-1 rounded border border-gray-300 px-3 py-2 text-xs font-semibold text-gray-700 hover:bg-white">
              <Copy className="h-3.5 w-3.5" /> Copy
            </button>
          </div>
        </div>
        <pre className="overflow-x-auto bg-slate-950 p-5 text-xs leading-6 text-emerald-300">{samples[activeLang]}</pre>
        {copyMessage && <p role="status" className="border-t border-gray-100 px-4 py-2 text-xs text-gray-600">{copyMessage}</p>}
      </section>

      <section className="rounded-xl border border-gray-200 bg-white shadow-sm">
        <div className="border-b border-gray-200 p-5">
          <div className="flex items-center gap-2">
            <Play className="h-5 w-5 text-gray-700" />
            <h2 className="text-xl font-bold text-gray-900">Live API test console</h2>
          </div>
          <p className="mt-2 text-sm leading-6 text-gray-600">This sends a real request to the configured ScamShield API. It is not a simulated result. Signed-in Supabase sessions are attached automatically when available.</p>
        </div>
        <div className="grid gap-5 p-5 lg:grid-cols-2">
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2">
              <button type="button" onClick={() => { setInputMode("url"); setInputValue("https://example.com/login"); }} aria-pressed={inputMode === "url"} className={"rounded-lg border px-3 py-2 text-xs font-bold " + (inputMode === "url" ? "border-gray-900 bg-gray-900 text-white" : "border-gray-300 text-gray-700")}>URL</button>
              <button type="button" onClick={() => { setInputMode("message"); setInputValue("Your account needs verification. Visit https://example.com/login"); }} aria-pressed={inputMode === "message"} className={"rounded-lg border px-3 py-2 text-xs font-bold " + (inputMode === "message" ? "border-gray-900 bg-gray-900 text-white" : "border-gray-300 text-gray-700")}>Message / SMS</button>
            </div>
            <label className="block text-xs font-bold uppercase tracking-wider text-gray-500">{inputMode === "url" ? "URL to inspect" : "Message to inspect"}
              <textarea rows={6} value={inputValue} onChange={(event) => setInputValue(event.target.value)} className="mt-2 w-full rounded-lg border border-gray-300 p-3 font-mono text-sm text-gray-900 outline-none focus:border-gray-700" placeholder={inputMode === "url" ? "https://example.com/login" : "Paste a message containing a link"} />
            </label>
            <button type="button" onClick={() => void runLiveScan()} disabled={busy || !inputValue.trim()} className="inline-flex items-center gap-2 rounded-lg bg-gray-900 px-5 py-3 text-sm font-bold text-white hover:bg-gray-800 disabled:cursor-not-allowed disabled:opacity-50">
              <Play className="h-4 w-4" /> {busy ? "Scanning…" : "Run real scan"}
            </button>
            <p className="text-xs leading-5 text-gray-500">Only submit content you are comfortable sending to your configured ScamShield backend. If external reputation is enabled, each extracted URL may be sent to that provider.</p>
          </div>
          <div className="min-w-0">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-bold uppercase tracking-wider text-gray-500">API response</span>
              {responseText && <button type="button" onClick={() => void copyText(responseText, "Response")} className="inline-flex items-center gap-1 text-xs font-semibold text-gray-600 hover:text-gray-900"><Copy className="h-3.5 w-3.5" /> Copy JSON</button>}
            </div>
            <div className="min-h-64 overflow-auto rounded-lg bg-slate-950 p-4">
              {busy && <p className="text-xs text-amber-300">Request in progress…</p>}
              {requestError && <p role="alert" className="mb-3 whitespace-pre-wrap text-xs text-rose-300">{requestError}</p>}
              {responseText
                ? <pre className="whitespace-pre-wrap break-words text-xs leading-5 text-emerald-300">{responseText}</pre>
                : !busy && <p className="text-xs text-slate-400">No request has been sent yet.</p>}
            </div>
          </div>
        </div>
      </section>

      <section className="rounded-xl border border-amber-200 bg-amber-50 p-5">
        <h2 className="font-bold text-amber-950">Authentication and current limits</h2>
        <p className="mt-2 text-sm leading-6 text-amber-900">There is no separate ScamShield API-key issuance service in this codebase. Guests can call POST /scan; when guest quota enforcement is enabled, the API may return 401 with AUTH_REQUIRED after the guest allowance. Signed-in requests use a Supabase access token. Cloud history requires both Supabase URL and service-role key, JWT verification, and the database migrations. The health response shows whether the backend is using durable Supabase storage or in-memory development storage. No endpoint in this API performs deep crawling or executes the destination website.</p>
      </section>
    </div>
  );
}
