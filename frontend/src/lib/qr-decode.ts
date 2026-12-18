import jsQR from "jsqr";
import type { ScanRecord } from "./scamshield";

export type QrPayloadKind = "url" | "message" | "upi" | "wifi" | "tel" | "mailto" | "sms" | "text";

export type ParsedQrPayload =
  | { kind: "url"; raw: string; url: string; addedScheme: boolean }
  | { kind: "message"; raw: string }
  | {
      kind: "upi";
      raw: string;
      payeeAddress: string;
      payeeName: string;
      amount: string;
      currency: string;
      note: string;
      riskScore: number;
      verdict: "safe" | "suspicious" | "dangerous";
      reasons: string[];
      recommendation: string;
      tips: string[];
    }
  | {
      kind: "wifi" | "tel" | "mailto" | "sms" | "text";
      raw: string;
      title: string;
      summary: string;
      details: Record<string, string>;
      riskScore: number;
      verdict: "safe" | "suspicious" | "dangerous";
      reasons: string[];
      recommendation: string;
      tips: string[];
    };

function applyContrastPass(source: ImageData, threshold?: number): ImageData {
  const out = new Uint8ClampedArray(source.data.length);
  for (let i = 0; i < source.data.length; i += 4) {
    const r = source.data[i];
    const g = source.data[i + 1];
    const b = source.data[i + 2];
    let gray = 0.299 * r + 0.587 * g + 0.114 * b;
    if (threshold !== undefined) {
      gray = gray >= threshold ? 255 : 0;
    } else {
      // Gentle contrast stretch for photographed screens.
      gray = Math.max(0, Math.min(255, (gray - 128) * 1.6 + 128));
    }
    out[i] = gray;
    out[i + 1] = gray;
    out[i + 2] = gray;
    out[i + 3] = 255;
  }
  return new ImageData(out, source.width, source.height);
}

function tryJsQr(imageData: ImageData): string | null {
  const decoded = jsQR(imageData.data, imageData.width, imageData.height, {
    inversionAttempts: "attemptBoth",
  });
  return decoded?.data.trim() || null;
}

function drawResized(
  source: ImageBitmap,
  targetWidth: number,
  targetHeight: number,
  padding = 0,
): ImageData | null {
  const canvas = document.createElement("canvas");
  canvas.width = targetWidth + padding * 2;
  canvas.height = targetHeight + padding * 2;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return null;
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(source, padding, padding, targetWidth, targetHeight);
  return ctx.getImageData(0, 0, canvas.width, canvas.height);
}

/**
 * Robust multi-pass QR decoder handling:
 * - dark-mode / inverted QRs (inversionAttempts: attemptBoth)
 * - huge phone camera photos (downscaling passes)
 * - screenshots missing white quiet zones (padded white border pass)
 * - dim / low-contrast screen photos (contrast stretch & threshold passes)
 */
export async function decodeQrFromImageFile(file: File): Promise<string> {
  if (file.size > 10 * 1024 * 1024) {
    throw new Error("Image is larger than 10 MB. Please upload a smaller PNG, JPG, or WebP image.");
  }
  if (file.type && !["image/png", "image/jpeg", "image/webp", "image/gif", "image/bmp"].includes(file.type)) {
    throw new Error("Unsupported image format. Please upload a PNG, JPG, or WebP image containing a QR code.");
  }

  let bitmap: ImageBitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    throw new Error("Could not read this image file. Try exporting it as a PNG or JPG screenshot.");
  }

  try {
    const maxDim = Math.max(bitmap.width, bitmap.height);
    const scaleTargets = [
      Math.min(maxDim, 1400),
      Math.min(maxDim, 960),
      Math.min(maxDim, 640),
    ].filter((value, index, array) => value > 0 && array.indexOf(value) === index);

    for (const target of scaleTargets) {
      const ratio = target / maxDim;
      const w = Math.max(1, Math.round(bitmap.width * ratio));
      const h = Math.max(1, Math.round(bitmap.height * ratio));

      // Pass 1: clean padded image (fixes cropped screenshots missing a quiet zone)
      const padded = drawResized(bitmap, w, h, Math.max(16, Math.round(target * 0.04)));
      if (padded) {
        const hit = tryJsQr(padded);
        if (hit) return hit;

        // Pass 2: enhanced grayscale contrast
        const contrasted = applyContrastPass(padded);
        const hitContrast = tryJsQr(contrasted);
        if (hitContrast) return hitContrast;

        // Pass 3: binary threshold passes for photos of screens
        for (const cutoff of [128, 100, 160]) {
          const hitThreshold = tryJsQr(applyContrastPass(padded, cutoff));
          if (hitThreshold) return hitThreshold;
        }
      }
    }

    throw new Error(
      "No QR code found in this image. Make sure the QR code is sharp, uncropped, and clearly visible (screenshots work better than angled photos).",
    );
  } finally {
    bitmap.close();
  }
}

const UPI_SCAM_KEYWORDS = [
  "refund",
  "cashback",
  "lottery",
  "prize",
  "winner",
  "reward",
  "kyc",
  "otp",
  "verify",
  "helpdesk",
  "support",
  "customercare",
  "customer-care",
  "claim",
  "blocked",
  "urgent",
  "challan",
  "electricity",
];

const BARE_DOMAIN_REGEX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::\d{1,5})?(?:[/?#]\S*)?$/i;

function analyzeUpiQr(raw: string): ParsedQrPayload {
  let params = new URLSearchParams();
  try {
    const parsed = new URL(raw);
    params = parsed.searchParams;
  } catch {
    const qIndex = raw.indexOf("?");
    if (qIndex >= 0) params = new URLSearchParams(raw.slice(qIndex + 1));
  }

  const pa = (params.get("pa") ?? "").trim();
  const pn = (params.get("pn") ?? "").trim();
  const am = (params.get("am") ?? "").trim();
  const cu = (params.get("cu") ?? "INR").trim().toUpperCase();
  const tn = (params.get("tn") ?? "").trim();

  const reasons: string[] = [
    "Scanning a UPI QR code ONLY sends money—you NEVER need to scan a QR code or enter your UPI PIN to receive money or a refund.",
  ];
  let score = 20;

  const combined = `${pa} ${pn} ${tn}`.toLowerCase();
  const matchedWords = UPI_SCAM_KEYWORDS.filter((word) => combined.includes(word));
  if (matchedWords.length > 0) {
    score += 45;
    reasons.unshift(
      `Contains common UPI scam wording (${matchedWords.slice(0, 4).map((w) => `'${w}'`).join(", ")}) in the payee address, name, or note.`,
    );
  }

  const amountNum = Number(am);
  if (am && !Number.isNaN(amountNum) && amountNum > 0) {
    reasons.unshift(`Pre-filled payment request for ${cu} ${amountNum.toLocaleString("en-IN")}.`);
    if (amountNum >= 5000) {
      score += 25;
    } else {
      score += 10;
    }
  }

  if (!pa || !pa.includes("@")) {
    score += 20;
    reasons.unshift("The UPI payee address (VPA) is missing or malformed.");
  } else if (pn && /bank|support|refund|irctc|amazon|flipkart|paytm|phonepe|google|govt|police|electricity/i.test(pn)) {
    const handle = pa.split("@")[1]?.toLowerCase() ?? "";
    if (["ybl", "okicici", "okaxis", "oksbi", "okhdfcbank", "ibl", "axl"].includes(handle)) {
      score += 25;
      reasons.unshift(
        `Displays an organization-like name ('${pn}') while using a standard personal UPI handle ('${pa}'). Verify the recipient before paying.`,
      );
    }
  }

  score = Math.min(100, score);
  const verdict: "safe" | "suspicious" | "dangerous" =
    score >= 50 ? "dangerous" : score >= 30 ? "suspicious" : "safe";

  const recommendation =
    verdict === "dangerous"
      ? "Do NOT pay or enter your UPI PIN. If someone asked you to scan this to 'receive' money, a refund, or a prize, it is a scam."
      : verdict === "suspicious"
        ? "Verify the recipient's real name shown inside your UPI app before confirming any payment."
        : "This appears to be a standard UPI payment QR. Always double-check the payee name and amount inside your UPI app before entering your PIN.";

  return {
    kind: "upi",
    raw,
    payeeAddress: pa || "Not specified",
    payeeName: pn || "Not specified",
    amount: am ? `${cu} ${am}` : "User-entered (blank)",
    currency: cu,
    note: tn || "None",
    riskScore: score,
    verdict,
    reasons,
    recommendation,
    tips: [
      "Remember: Entering your UPI PIN always DEDUCTS money from your bank account.",
      "Confirm the verified merchant name inside your phone's UPI app before tapping Pay.",
      "Never scan QR codes sent by buyers on marketplaces or callers claiming to issue refunds/KYC.",
    ],
  };
}

export function parseQrPayload(raw: string): ParsedQrPayload {
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();

  if (lower.startsWith("http://") || lower.startsWith("https://")) {
    return { kind: "url", raw: trimmed, url: trimmed, addedScheme: false };
  }

  if (lower.startsWith("upi://")) {
    return analyzeUpiQr(trimmed);
  }

  if (lower.startsWith("wifi:")) {
    const ssid = trimmed.match(/S:([^;]*)/i)?.[1] ?? "Unknown";
    const encryption = trimmed.match(/T:([^;]*)/i)?.[1] ?? "Unknown";
    const open = encryption.toUpperCase() === "NOPASS" || !encryption;
    return {
      kind: "wifi",
      raw: trimmed,
      title: "Wi-Fi Connection QR Code",
      summary: `This QR code asks your device to join the Wi-Fi network '${ssid}' (${open ? "unencrypted" : encryption}).`,
      details: { Network: ssid, Security: open ? "Open (No password)" : encryption },
      riskScore: open ? 40 : 15,
      verdict: open ? "suspicious" : "safe",
      reasons: open
        ? ["Connects to an unencrypted open Wi-Fi network where traffic can be intercepted."]
        : ["Connects to a password-protected Wi-Fi network instead of opening a website."],
      recommendation: open
        ? "Avoid entering banking or password details on unknown open Wi-Fi networks."
        : "Only join Wi-Fi networks provided by someone you trust.",
      tips: ["Verify the network name with the venue staff before connecting."],
    };
  }

  if (lower.startsWith("smsto:") || lower.startsWith("sms:")) {
    const body = trimmed.replace(/^smsto?:/i, "");
    const [number, ...rest] = body.split(":");
    return {
      kind: "sms",
      raw: trimmed,
      title: "Pre-filled SMS QR Code",
      summary: `This QR code opens an SMS draft to '${number || "an unknown number"}'.`,
      details: { Recipient: number || "Unknown", Draft: rest.join(":") || "(empty)" },
      riskScore: 45,
      verdict: "suspicious",
      reasons: ["Pre-filled SMS QR codes can trick users into sending premium messages or SIM-binding verification texts."],
      recommendation: "Do not send a pre-filled SMS unless you initiated the action yourself.",
      tips: ["Never send bank verification SMS codes triggered by a stranger's QR code."],
    };
  }

  if (lower.startsWith("tel:")) {
    const phone = trimmed.slice(4);
    return {
      kind: "tel",
      raw: trimmed,
      title: "Phone Call QR Code",
      summary: `This QR code prompts your phone to dial '${phone}'.`,
      details: { "Phone number": phone },
      riskScore: 20,
      verdict: "safe",
      reasons: ["Initiates a phone call prompt rather than opening a website."],
      recommendation: "Confirm the phone number belongs to the official organization before calling.",
      tips: ["Scammers sometimes put fake helpline numbers on public QR stickers."],
    };
  }

  if (lower.startsWith("mailto:")) {
    const addr = trimmed.slice(7).split("?")[0];
    return {
      kind: "mailto",
      raw: trimmed,
      title: "Email Draft QR Code",
      summary: `This QR code opens an email draft to '${addr}'.`,
      details: { Recipient: addr },
      riskScore: 15,
      verdict: "safe",
      reasons: ["Opens an email draft rather than visiting a website."],
      recommendation: "Verify the email address before sending any sensitive details.",
      tips: ["Watch for lookalike email domains."],
    };
  }

  if (/https?:\/\//i.test(trimmed)) {
    return { kind: "message", raw: trimmed };
  }

  if (BARE_DOMAIN_REGEX.test(trimmed)) {
    return { kind: "url", raw: trimmed, url: `https://${trimmed}`, addedScheme: true };
  }

  return {
    kind: "text",
    raw: trimmed,
    title: "Plain Text QR Payload",
    summary: "This QR code contains plain text rather than a web link or payment request.",
    details: { Content: trimmed.slice(0, 300) },
    riskScore: 10,
    verdict: "safe",
    reasons: ["No executable URL or payment instruction was found inside this QR code."],
    recommendation: "Read the text carefully; do not follow instructions or call unknown numbers from untrusted stickers.",
    tips: ["If the text mentions an urgent refund, OTP, or bank alert, ignore it."],
  };
}

export function buildQrLocalReport(payload: Exclude<ParsedQrPayload, { kind: "url" | "message" }>): ScanRecord {
  const detailsMeta =
    payload.kind === "upi"
      ? {
          "Payee UPI ID": payload.payeeAddress,
          "Payee Name": payload.payeeName,
          Amount: payload.amount,
          Note: payload.note,
        }
      : payload.details;

  const title =
    payload.kind === "upi"
      ? "UPI Payment QR Code Analysis"
      : payload.title;

  const summary =
    payload.kind === "upi"
      ? payload.payeeName !== "Not specified"
        ? `This QR code initiates a UPI payment to '${payload.payeeName}' (${payload.payeeAddress}) for ${payload.amount}.`
        : `This QR code initiates a UPI payment to '${payload.payeeAddress}' for ${payload.amount}.`
      : payload.summary;

  return {
    scan_id: crypto.randomUUID(),
    input_type: "qr",
    original_input: payload.raw,
    verdict: payload.verdict,
    risk_score: payload.riskScore,
    recommendation: payload.recommendation,
    rule_result: {
      status: "available",
      score: payload.riskScore,
    },
    ml_result: {
      status: "not_implemented",
      score: null,
      error: "Text-URL ML model applies to HTTP(S) web links only.",
    },
    shap_result: {
      status: "unavailable",
      error: "SHAP explains the HTTP(S) URL classifier; this QR uses a non-web protocol.",
    },
    reputation_result: { status: "not_implemented" },
    domain_intelligence_result: { status: "not_implemented" },
    redirect_result: { status: "not_implemented" },
    triggered_rules: [],
    evidence: [],
    score_breakdown: {
      final_score: payload.riskScore,
      rule_score: payload.riskScore,
      ml_score: null,
      reputation_score: null,
      domain_intelligence_score: null,
      redirect_score: null,
      weighted_contributions: { rules: payload.riskScore },
      unavailable_signals: ["ml", "reputation", "domain_intelligence", "redirect"],
    },
    engine_metadata: {
      qr_decoded: true,
      qr_kind: payload.kind,
      qr_title: title,
      qr_details: detailsMeta,
      plain_english_summary: summary,
      key_reasons: payload.reasons,
      safety_tips: payload.tips,
    },
    timestamp: new Date().toISOString(),
  };
}
