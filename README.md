# ScamShield

ScamShield is a URL, SMS, and email-link inspection application. Its backend normalizes URLs, extracts structural signals, evaluates deterministic security rules, runs a frozen character n-gram TF-IDF / Logistic Regression classifier, produces exact linear SHAP explanations, and combines available evidence into a risk verdict.

It supports direct URL scans, messages containing multiple HTTP(S) links, QR-code image decoding, local scan history, signed-in cloud history, and forensic reports. It does not open the submitted destination page. Redirect inspection is a bounded HTTP HEAD analysis with SSRF protections.

## Run locally on Windows

Use Python 3.12 and Node.js 22.

### 1. Backend

Open PowerShell at the repository root:

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
$env:PYTHONPATH = "src"
python -m uvicorn api.app:app --env-file .env --reload --host 127.0.0.1 --port 8000
```

The API health endpoint is [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health). It reports whether the ML model, SHAP, reputation, domain intelligence, and redirect analysis are available. The frozen model artifact is stored in `backend/artifacts/`; the backend does not train a model during a scan.

### 2. Frontend

Open a second PowerShell window at the repository root:

```powershell
cd frontend
Copy-Item .env.local.example .env.local
npm ci
npm run dev
```

Open [http://localhost:3000](http://localhost:3000). The frontend defaults to the local API at `http://localhost:8000`, so it works without Vercel.

## Optional integrations

The scanner works locally without Supabase. In that mode, scans are available as a guest, history is stored in the current browser, and the backend reports persistence mode `memory`. Account sign-in and cloud history are disabled. When configured, both `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` are required for durable storage and automatic guest quota enforcement.

To enable accounts and durable cloud history:

1. Set `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY` in `frontend/.env.local`.
2. Set `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` in `backend/.env`. Never put the service-role key in the frontend.
3. Configure backend JWT verification with either `SUPABASE_JWKS_URL` (recommended for asymmetric signing keys) or `SUPABASE_JWT_SECRET` for legacy HS256 tokens.
4. Apply the SQL migrations in `supabase/migrations/` to the Supabase project and ensure that project is active.

Google Safe Browsing is optional. Set `SCAMSHIELD_GOOGLE_SAFE_BROWSING_API_KEY` in the backend environment to enable it. When enabled, ScamShield sends each normalized URL to Google Safe Browsing for a reputation check; it does not send the full SMS/email message. Leave the key unset to keep the reputation component explicitly unavailable and avoid external URL disclosure.

## Local test commands

Backend:

```powershell
cd backend
$env:PYTHONPATH = "src"
python -m pytest tests -q
```

Frontend:

```powershell
cd frontend
npm run lint
npx tsc --noEmit
npm run build
```

## Security and interpretation

- A missing reputation, domain, redirect, or ML signal is not treated as proof that a URL is safe.
- A low risk score is not a guarantee of safety. The model's probability is not calibrated.
- SHAP explains the classifier's text-fragment influences; it is not proof of fraud and does not alter the final risk score.
- Redirect and TLS analysis block private, loopback, link-local, metadata, and other special IP ranges and limit network requests.
- Do not submit passwords, OTPs, private tokens, or other sensitive message contents. If external reputation is enabled, the normalized URL is disclosed to that provider.
