import { AlertTriangle, BrainCircuit, Database, Globe, Link2, QrCode, ShieldCheck } from "lucide-react";

const stages = [
  {
    title: "1. Input and extraction",
    description: "Accepts a URL or a message. Message scans extract and de-duplicate HTTP(S) links; a message with no links is reported as NO_URL rather than SAFE. QR intake decodes a QR image in the browser before submitting the decoded content.",
  },
  {
    title: "2. URL normalization and features",
    description: "Normalizes the destination and derives structural features such as hostname shape, IP-host usage, encoding, subdomains, URL length, and credential/payment/urgency wording.",
  },
  {
    title: "3. Deterministic rules",
    description: "Evaluates explainable URL rules including user-info tricks, punycode, suspicious ports, URL shorteners, brand impersonation, and reserved test domains.",
  },
  {
    title: "4. Optional ML and SHAP",
    description: "Loads a frozen character n-gram TF-IDF and Logistic Regression model at startup. It does not train during scans. Exact linear SHAP values explain the model's text-fragment influences; they do not change the final risk score.",
  },
  {
    title: "5. External reputation",
    description: "Google Safe Browsing is optional and only runs when SCAMSHIELD_GOOGLE_SAFE_BROWSING_API_KEY is configured. In that mode the normalized URL is disclosed to the provider; the full message text is not sent.",
  },
  {
    title: "6. Domain and redirect intelligence",
    description: "Domain checks use DNS, RDAP registration data, and verified TLS inspection. Redirect inspection follows a bounded HTTP HEAD chain and blocks private, loopback, link-local, metadata, and other special IP ranges. ScamShield does not render destination pages or run their JavaScript.",
  },
  {
    title: "7. Evidence-aware risk result",
    description: "Combines only usable signals. Missing or failed components are explicitly marked unavailable; absence of evidence is not automatically scored as safe. If no usable detection evidence exists, the result is inconclusive.",
  },
];

export default function AboutPage() {
  return (
    <div className="mx-auto max-w-5xl space-y-8 pb-12">
      <header className="border-b border-gray-200 pb-4 text-sm font-semibold uppercase tracking-widest text-gray-500">
        Sec Ops / <span className="text-gray-900">About ScamShield</span>
      </header>

      <section className="space-y-3">
        <p className="text-xs font-mono font-bold uppercase tracking-widest text-gray-500">Detection architecture</p>
        <h1 className="text-4xl font-extrabold tracking-tight text-gray-900">How ScamShield works</h1>
        <p className="max-w-3xl text-lg leading-relaxed text-gray-600">ScamShield examines the structure and available intelligence around a submitted URL. It can scan links pasted directly or extract several links from an SMS/email message, then produce an evidence-backed report.</p>
      </section>

      <section className="grid gap-4 sm:grid-cols-2">
        <div className="rounded-xl border border-gray-200 bg-white p-5">
          <div className="mb-3 flex items-center gap-2"><Link2 className="h-5 w-5 text-gray-700" /><h2 className="font-bold text-gray-900">URL and message scans</h2></div>
          <p className="text-sm leading-6 text-gray-600">Message scans evaluate each extracted URL independently and use the highest-risk URL for the message-level summary. A message containing no links is marked NO_URL.</p>
        </div>
        <div className="rounded-xl border border-gray-200 bg-white p-5">
          <div className="mb-3 flex items-center gap-2"><QrCode className="h-5 w-5 text-gray-700" /><h2 className="font-bold text-gray-900">QR decoding</h2></div>
          <p className="text-sm leading-6 text-gray-600">QR images are decoded in the browser. The decoded text is then submitted as a URL scan. This is QR decoding, not OCR of all text in the screenshot.</p>
        </div>
        <div className="rounded-xl border border-gray-200 bg-white p-5">
          <div className="mb-3 flex items-center gap-2"><BrainCircuit className="h-5 w-5 text-gray-700" /><h2 className="font-bold text-gray-900">Model and explanations</h2></div>
          <p className="text-sm leading-6 text-gray-600">The bundled model is loaded once and used for inference. SHAP describes which character fragments influenced the model. Model probabilities are not calibrated and are not guarantees.</p>
        </div>
        <div className="rounded-xl border border-gray-200 bg-white p-5">
          <div className="mb-3 flex items-center gap-2"><Globe className="h-5 w-5 text-gray-700" /><h2 className="font-bold text-gray-900">Network safety</h2></div>
          <p className="text-sm leading-6 text-gray-600">Redirect and TLS analysis use bounded requests and block special/private address ranges. The target page is not opened in a headless browser and its JavaScript is not executed.</p>
        </div>
      </section>

      <section className="rounded-xl border border-gray-200 bg-white p-5 shadow-sm">
        <h2 className="mb-4 flex items-center gap-2 text-xl font-bold text-gray-900"><ShieldCheck className="h-5 w-5" /> Analysis pipeline</h2>
        <div className="space-y-4">
          {stages.map((stage) => (
            <div key={stage.title} className="border-l-2 border-slate-300 pl-4">
              <h3 className="font-semibold text-gray-900">{stage.title}</h3>
              <p className="mt-1 text-sm leading-6 text-gray-600">{stage.description}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="rounded-xl border border-amber-200 bg-amber-50 p-5">
        <h2 className="flex items-center gap-2 font-bold text-amber-950"><AlertTriangle className="h-5 w-5" /> Important limitations</h2>
        <ul className="mt-3 list-disc space-y-2 pl-5 text-sm leading-6 text-amber-900">
          <li>A SAFE verdict is not a guarantee that a destination is harmless. A DANGEROUS or SUSPICIOUS verdict should be reviewed with the evidence shown.</li>
          <li>External reputation is unavailable unless a provider is configured. Domain and redirect lookups can fail or time out.</li>
          <li>When all useful detection signals are unavailable, the engine returns an inconclusive score rather than inventing a zero-risk score.</li>
          <li>Without Supabase configuration, scans can still run locally, but account sign-in and cloud history are disabled. Guest history stays in the browser.</li>
        </ul>
      </section>
      <p className="flex items-center gap-2 text-xs text-gray-500"><Database className="h-4 w-4" /> Optional account persistence uses Supabase; it is not required for local guest scanning.</p>
    </div>
  );
}
