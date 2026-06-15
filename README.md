# AEGIS APK Studio v4.2 - UI Pro & README Complete Edition

AEGIS APK Studio is a local-first APK triage and evidence-grounded AI analysis platform. It combines static APK analysis, optional Android emulator dynamic analysis, rule-based risk scoring, local Ollama LLM analysis with Mistral/Llama3, evidence lineage, analyst review, and JSON/HTML/PDF reporting.

This package is the **v4.2 UI Pro / README-complete version**. It keeps the evidence-hardened analysis flow and adds professional UI/UX, stronger dynamic analysis artifacts, evaluation metrics, and clearer reporting:

- `report.json` race-condition fix for jobs that are still running.
- Strict evidence-reference validation for AI findings.
- Anti-hallucination prompt rules for Llama3/Mistral.
- Automatic dropping of unsupported findings, including generic XSS/CSRF/SQLi claims without WebView evidence.
- MITRE Mobile style mapping on validated findings.
- Stronger static extraction for WebView and dynamic-code indicators.
- Stronger dynamic analysis artifacts: logcat, dumpsys package, dumpsys activity top, process list, network socket table, screenshot, install output.
- Artifact listing/download endpoints and GUI artifact panel.
- Delete job button in the GUI.
- Dynamic analysis auto-recompute option so dynamic evidence is folded into final AI assessment.

- Professional SOC-style UI with KPI cards, risk meter, artifact browser, evaluation tab, and clearer grouped explainability.
- Extended dynamic sandbox collection: appops, meminfo, services, connectivity, netstats, pre/post state, runtime snippets, and stronger separation between risk indicators and observations.
- Evaluation metrics endpoint and script for analyst-reviewed jobs.
- Professional HTML/PDF reports for graduation demos and portfolio presentation.

## Product flow

```text
Upload APK
  -> Intake Agent
  -> Static Analysis Agent
  -> Rule Risk Agent
  -> Evidence Normalize + Redact
  -> Feature Extraction
  -> Model Router
  -> Ollama AI Analysis: Mistral + Llama3
  -> Evidence Validation
  -> Evidence Fusion + MITRE Mapping
  -> Report Agent
  -> Dashboard + Review Queue

Optional:
Start Dynamic
  -> Install APK on emulator
  -> Launch/light interaction
  -> Capture logcat/dumpsys/process/net/screenshot
  -> Auto Recompute AI with dynamic evidence
```

## Requirements

Minimum:

- Python 3.11+
- Node.js 20+
- Ollama if you want real local LLM runs

Optional for deeper APK analysis:

- Android SDK platform tools: adb, aapt/aapt2, apksigner
- apktool
- jadx
- Android Emulator for dynamic analysis

The platform works without Android SDK tools by using ZIP/string fallback analysis, so you can test the full product loop immediately.

## 1. Start Ollama and pull models

```bash
ollama serve
ollama pull mistral
ollama pull llama3
ollama list
```

The app uses Ollama's local HTTP API at `http://127.0.0.1:11434` by default.

## 2. Backend setup

### Windows Git Bash, using env inside backend

```bash
cd ~/OneDrive/Desktop/aegis-apk-studio-product/backend
python -m venv .venv
source .venv/Scripts/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp ../.env.example .env
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level debug
```

### Linux/macOS

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp ../.env.example .env
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level debug
```

Open:

```text
http://127.0.0.1:8000/api/health
http://127.0.0.1:8000/docs
```

## 3. Frontend setup

Open a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

Open:

```text
http://127.0.0.1:5173
```

## 4. Fast local test without a real APK

Create a dummy APK-like ZIP that contains a text AndroidManifest and suspicious indicators:

```bash
python scripts/make_dummy_apk.py demo.apk
```

Upload it from the UI, or with curl:

```bash
curl -F "file=@demo.apk" "http://127.0.0.1:8000/api/jobs?sync=true"
```

Copy the returned `job_id`, then view:

```bash
curl http://127.0.0.1:8000/api/jobs/<job_id>/report | python -m json.tool
curl http://127.0.0.1:8000/api/jobs/<job_id>/ai/model-runs | python -m json.tool
curl http://127.0.0.1:8000/api/jobs/<job_id>/lineage | python -m json.tool
curl http://127.0.0.1:8000/api/jobs/<job_id>/artifacts | python -m json.tool
```

## 5. Dynamic analysis from GUI

1. Start Android Emulator.
2. Confirm ADB:

```bash
adb devices
adb shell getprop sys.boot_completed
```

The second command should return `1`.

3. Open GUI: `http://127.0.0.1:5173`.
4. Upload APK.
5. Open **Analysis**.
6. Click **Start Dynamic**.
7. Wait, click **Refresh**.

Dynamic now automatically recomputes AI by default (`DYNAMIC_AUTO_RECOMPUTE=true`).

Dynamic artifacts are saved under:

```text
storage/jobs/<job_id>/dynamic/
  install_output.txt
  logcat.txt
  dumpsys_package.txt
  dumpsys_activity_top.txt
  ps.txt
  proc_net_tcp.txt
  screenshot_001.png
  dynamic_report.json
```

## 6. Run automated tests

```bash
cd backend
python -m pytest -q
```

Or from the project root:

```bash
./scripts/test_local.sh
```

Tests run without Ollama by using deterministic local fallback outputs.

## 7. Docker compose

For local-only Ollama running on the host machine:

```bash
docker compose up --build
```

If the backend is in Docker and Ollama is running on your host, use this in `.env`:

```env
OLLAMA_BASE_URL=http://host.docker.internal:11434
```

Dynamic analysis is easiest in local mode, not Docker, especially on Windows.

## Security notes

- Do not execute unknown APKs on your host or personal phone.
- Dynamic analysis must be done inside a disposable emulator or VM.
- Do not use a personal Google account inside the emulator.
- Evidence is redacted before LLM analysis.
- Every AI finding must contain evidence references.
- Unsupported AI claims are filtered before final assessment.

## Important environment variables

```env
AI_ENABLED=true
AI_REQUIRE_OLLAMA=false
AI_FAIL_OPEN=true
AI_MAX_EVIDENCE_CHARS=28000
AI_HUMAN_REVIEW_THRESHOLD=88
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_PRIMARY_MODEL=llama3
OLLAMA_REVIEWER_MODEL=mistral
OLLAMA_LOG_TRIAGE_MODEL=mistral
DYNAMIC_ANALYSIS_ENABLED=true
DYNAMIC_DEFAULT_DURATION_SECONDS=20
DYNAMIC_MONKEY_EVENTS=12
DYNAMIC_CLEAR_LOGCAT=true
DYNAMIC_AUTO_RECOMPUTE=true
DYNAMIC_REQUIRE_EMULATOR=true
DYNAMIC_UNINSTALL_AFTER_ANALYSIS=true
DYNAMIC_FORCE_STOP_AFTER_ANALYSIS=true
DYNAMIC_CAPTURE_EXTENDED_ARTIFACTS=true
DYNAMIC_CAPTURE_NETSTATS=true
```

## API quick reference

```text
GET    /api/health
GET    /api/settings
GET    /api/tools/test
GET    /api/readiness
POST   /api/jobs
GET    /api/jobs
GET    /api/jobs/{job_id}
DELETE /api/jobs/{job_id}
GET    /api/jobs/{job_id}/events
GET    /api/jobs/{job_id}/report
GET    /api/jobs/{job_id}/report/html
GET    /api/jobs/{job_id}/report/pdf
GET    /api/jobs/{job_id}/artifacts
GET    /api/jobs/{job_id}/artifacts/{artifact_path}
POST   /api/jobs/{job_id}/dynamic
POST   /api/jobs/{job_id}/ai/recompute
GET    /api/jobs/{job_id}/ai/model-runs
GET    /api/jobs/{job_id}/lineage
GET    /api/review/queue
POST   /api/jobs/{job_id}/review
```

## v4.2 Security, Evaluation & UI-Pro Additions

This build adds stronger optional static tooling and safer dynamic-analysis defaults.

### Static tooling

Install these tools when you want stronger real-APK coverage:

- `apktool` for decoded AndroidManifest/resources/smali evidence.
- `jadx` for Java/Kotlin decompilation evidence.
- `aapt` / `aapt2` and `apksigner` for metadata and signing checks.

The backend still runs without them, but reports will show warnings and fall back to ZIP/aapt-level evidence.

### Dynamic-analysis safety

Default safety settings:

```env
DYNAMIC_REQUIRE_EMULATOR=true
DYNAMIC_UNINSTALL_AFTER_ANALYSIS=true
DYNAMIC_FORCE_STOP_AFTER_ANALYSIS=true
```

Unknown APKs should only be executed in a disposable emulator snapshot, not on a personal phone.

### Evaluation dataset

Place labelled samples in:

```text
evaluation_dataset/benign/*.apk
evaluation_dataset/malware/*.apk
```

Then run:

```bash
python scripts/run_evaluation_dataset.py --dataset evaluation_dataset --storage storage/evaluation_runs --out evaluation_dataset/results/evaluation_summary.json
```

### README compliance screen

The frontend includes a **README Check** tab. It calls:

```text
GET /api/readiness
```

This verifies that README features are implemented and shows runtime warnings for optional tools that are not installed in PATH. Missing optional tools such as `apktool` or `jadx` do not break the platform; the UI marks them as fallback mode.


## v4.3.1 Readiness Status Fix

Fixed the README Check labels for optional external tools. If `apktool` and `jadx` are detected by `/api/tools`, the README Check screen now shows `available` instead of displaying the fallback word `missing`.


## v4.4 Production Hardening Additions

This release adds production-style controls on top of the dark cyber UI and Agent Replay work:

### Authentication
- Optional API key authentication using `X-API-Key` or `Authorization: Bearer`.
- Local demos can keep `API_AUTH_ENABLED=false`.
- Production should set `API_AUTH_ENABLED=true` and a long random `API_KEY`.
- Frontend Settings includes a **Production Auth** card to save the key in localStorage.

### Queues
- Static analysis, AI recompute, and dynamic analysis can now run through an in-process worker queue.
- New endpoint: `GET /api/queue/status`.
- Environment controls:
  - `QUEUE_ENABLED`
  - `QUEUE_MAX_WORKERS`
  - `QUEUE_MAX_PENDING`

### Sandbox isolation
- New endpoint: `GET /api/sandbox/policy`.
- Dynamic analysis blocks physical devices by default.
- Optional account rejection: `DYNAMIC_REJECT_EMULATOR_WITH_ACCOUNTS=true`.
- Runtime cap: `DYNAMIC_MAX_RUNTIME_SECONDS`.
- Dynamic reports include stronger sandbox policy evidence.

### Deployment hardening
- Security headers middleware.
- Per-client in-memory rate limiting.
- Trusted host controls for production.
- `.env.production.example`
- `docker-compose.prod.yml`
- `deploy/nginx.prod.conf`
- `deploy/README_DEPLOYMENT_HARDENING.md`

### Production note
This is now a stronger production-like local security workbench. For a public multi-user SaaS deployment, replace the in-process queue with Celery/RQ + Redis, use persistent database-backed users, HTTPS, centralized logs, and disposable VM/emulator infrastructure.

## v4.7 Cyber Product UI

This upgrade focuses on making the interface look clearly like a polished cyber security product rather than just a dark theme demo.

Highlights:
- clearer, more coherent enterprise cyber-security color system
- stronger title visibility and improved contrast
- premium product hero styling
- polished cards, sidebar, buttons, and status chips
- visibility fixes for hidden/low-contrast section headers and lists
- retains Dynamic Replay and production-hardening capabilities


## v4.7.1 Cyber Product UI Final Polish

This release fixes the remaining low-contrast UI issues and makes the interface clearer as a professional cyber security product.

Highlights:
- stronger visibility for card titles and section headers
- fixed low-opacity headings such as APK Intake and Selected Case
- improved text contrast inside cards
- cleaner spacing and premium product layout polish
- refined hover, glow, and glass-card clarity
- keeps Dynamic Replay and production-hardening features


## v4.7.2 Risk Calibration Fix

This release fixes the issue where large or permission-heavy APKs could be classified as Critical 100% too easily.

Key changes:
- Permissions, domains, exported components, WebView, native code, and dynamic-code indicators are treated as review context unless hard malicious evidence exists.
- Soft strong signals such as suspicious-domain + network or dynamic-code + network no longer force Critical.
- Critical requires hard malicious evidence such as overlay/accessibility abuse, SMS persistence/network combo, embedded secrets, C2-like dynamic evidence, or known-bad indicators.
- No-hard-evidence APKs are capped in a review band instead of becoming Critical 100%.


## v4.8 Magnificent Cyber Product UI

This release introduces a full visual redesign focused on making AEGIS feel like a premium dark cyber security product.

Highlights:
- magnificent dark command-center gradients
- stronger glassmorphism and premium panels
- improved contrast and clearer information hierarchy
- more polished sidebar, hero section, buttons, chips, and cards
- stronger cyber-security product identity across dashboard, analysis, review, and evaluation views


## v4.8.1 Local Demo Rate Limit Fix

This release fixes local demo interruptions caused by UI polling during analysis.

Changes:
- Local `.env.example` defaults to `RATE_LIMIT_ENABLED=false`.
- Local default request limit increased to `1000/min`.
- High-frequency read/polling endpoints are exempt from the in-memory limiter when enabled.
- Production profile can still enable rate limiting in `.env.production.example`.


## v4.8.2 Evaluation Dashboard Metrics

This release upgrades the Evaluation page with dataset-level metrics:

- Total samples
- Benign samples
- Malware / suspicious samples
- Correct predictions
- False positives
- False negatives
- Accuracy
- Precision
- Recall
- F1-score
- Confusion Matrix
- Evaluation rows table

Evaluation rule:
- Medium/High/Critical are treated as risky predictions.
- Informational/Low are treated as benign predictions.


## v4.8.3 Evaluation Threshold Calibration

This release improves Evaluation metrics by separating "Review Needed" from "Predicted Risky".

New evaluation rule:
- Informational / Low / Medium below score 75 = predicted benign for dataset metrics.
- High / Critical or score >= 75 = predicted risky.
- Medium still appears as analyst review, but it is not automatically counted as malware.

This reduces false positives for permission-heavy benign apps such as browsers, file managers, and media players.


## v4.9 Threat Intelligence & Sandbox Upgrade

This release adds four major product-level improvements:

- MITRE ATT&CK Mobile mapping based on collected evidence.
- Product recommended actions for analysts and decision makers.
- Best-effort dynamic sandbox snapshot save/load reset.
- Network analysis from static indicators and emulator runtime artifacts.

These features make the project more like a professional cyber security triage product rather than only an APK analyzer.


## v4.9.1 Missing Report / Lineage Safe Fix

This patch prevents UI blank screens during analysis by making missing report and lineage artifacts safe while the pipeline is still running.

Fixes:
- `/api/jobs/{job_id}/report` returns a pending report object instead of HTTP 500.
- `/api/jobs/{job_id}/lineage` returns a pending lineage object instead of HTTP 500.
- HTML/PDF report buttons are disabled until the report is ready.


## v4.9.2 Frontend Blank Screen Guard

This patch protects the React UI from blank screens during upload and pending analysis states.

Fixes:
- Adds a React ErrorBoundary.
- Normalizes dynamic arrays/objects before rendering.
- Prevents MITRE, network, recommended-actions, and evaluation sections from crashing if data is missing or still pending.


## v4.9.3 Global Boot Guard

This patch adds a global frontend boot guard in `main.jsx`.

Fixes:
- Catches React boot errors before the app mounts.
- Converts blank screens into visible error panels.
- Makes `loadJob` resilient by falling back when optional endpoints fail.


## v4.9.4 Analysis Render Variable Fix

This patch fixes the blank screen that occurred every time an APK was uploaded.

Root cause:
- New Analysis UI sections referenced `mitreMapping`, `recommendedActions`, and `networkAnalysis` before defining them.

Fix:
- Defines the missing variables safely.
- Makes MITRE and Recommended Actions rendering resilient to pending or partial data.


## v4.9.5 Recommended Actions Scope Fix

Fixes the React runtime error:

`ReferenceError: recommendedActions is not defined`

The Analysis page now defines `recommendedActions`, `mitreMapping`, and `networkAnalysis` before any JSX render path.


## v4.9.6 Cyber Report Polish

This release upgrades the report exporter to match the dark cyber security product UI.

Report sections:
- Executive Summary
- APK Information
- Risk Score
- Static Evidence
- Dynamic Evidence
- MITRE ATT&CK Mapping
- Network Indicators
- Recommended Actions
- Evaluation Notes
- Limitations
- Analyst Notes
- Artifacts

The HTML report now uses dark gradients, glass cards, badges, risk ring, and structured tables similar to the main AEGIS dashboard.


## v4.9.7 Report Export Syntax Fix

Fixes a backend startup crash caused by a Python f-string syntax error in `backend/app/services/report_export.py`.

The cyber-styled HTML/PDF report polish from v4.9.6 remains unchanged.


## v4.10 Agentic Response Engine

AEGIS now includes an agentic response layer that can react to risky APK analysis results.

Supported responses:
- Local incident record generation.
- Local quarantine copy.
- SMTP email alert.
- Webhook alert for SIEM/SOAR style integrations.
- UI section and API endpoints for agentic response status and manual re-run.

Safety defaults:
- `AGENTIC_DRY_RUN=true` by default.
- Email and webhook are disabled until explicitly configured.
- No destructive action is performed automatically.


## v4.11 Evaluation + Dynamic Upgrade

This release adds product-level evaluation workflow features:

- Dataset Manager UI for benign and suspicious APK samples.
- Run Evaluation directly from the UI.
- Wrong Predictions table for false positives and false negatives.
- Calibration Dashboard for threshold simulation.
- Dynamic Replay polish with runtime timeline and network runtime panels.


## v4.11.2 Artifact Media Fix

Fixes dynamic artifact media rendering:
- Correct media types for screenshots and videos.
- HTTP Range support for MP4 playback.
- Safer nested artifact URL encoding.
- UI display polish for replay video and screenshot thumbnails.


## v4.11.3 Async Dynamic Start

Start Dynamic now returns immediately in the UI while the dynamic sandbox pipeline continues in the background.

- `sync=true` remains available for API debugging.
- `sync=false` runs through `job_queue` when enabled.
- If queue is disabled, FastAPI `BackgroundTasks` is used instead of blocking the request.
- Dynamic functionality is not reduced.


## v4.11.4 Visual Lineage

The Lineage page now renders evidence lineage as product-style visual cards instead of only raw JSON.

Sections:
- Raw Evidence
- Derived Evidence
- Finding Edges
- Evidence Quality
- Collapsible Raw Lineage JSON


## v4.11.5 Local AI Dark Cards

Local AI evidence findings now use dark glass product cards with:
- Clear severity badges.
- Dark evidence reference chips.
- MITRE Mobile tags.
- Better contrast and dark cyber security styling.


## v4.11.6 README Dark Cards

README Check score cards now use dark cyber security gradient styling with:
- Green/cyan progress bars.
- Higher contrast text.
- Dark glass cards matching the product theme.


## v4.11.7 Specialist Classifiers

Adds deterministic, evidence-backed specialist classifiers:

- Permission Risk Classifier
- Network Risk Classifier
- Secrets Classifier
- WebView Classifier
- Dynamic Behavior Classifier
- MITRE Classifier

Each classifier outputs a score, severity, evidence list, and recommendation. Results appear in the Analysis UI, report JSON, and HTML/PDF reports.


## v4.11.8 PostgreSQL Operational DB

Adds an optional PostgreSQL operational database mirror while keeping JSON artifacts as the safe local fallback.

Tables:
- jobs
- artifacts
- events
- static_findings
- dynamic_findings
- risk_scores
- ai_findings
- reviews
- evaluation_runs
- agentic_actions

Endpoints:
- `GET /api/db/status`
- `POST /api/db/schema`
- `POST /api/db/sync/{job_id}`
- `POST /api/db/sync-all`

Quick local Postgres:
```bash
docker compose -f docker-compose.postgres.yml up -d
```

`.env`:
```env
OPERATIONAL_DB_ENABLED=true
DATABASE_URL=postgresql://aegis:aegis_password@127.0.0.1:5432/aegis
OPERATIONAL_DB_AUTOINIT=true
```
