# TRACE — Trusted Research and Analysis for Cyber Evidence

**Every Digital Trace Tells a Story.**

TRACE is an open-source, self-hosted digital forensics investigation workstation built for cybersecurity investigators, SOC analysts, incident response teams, students, and defensive researchers. It combines cryptographic evidence preservation, a tamper-evident chain of custody, modular open-source forensic analyzers, IOC intelligence, optional local AI assistance (via Ollama), and technical PDF/CSV report generation.

> **Free & Local-First:** TRACE requires **no paid APIs**, **no OpenAI/Gemini key**, **no commercial threat feeds**, and **no subscriptions**.

---

## Architecture

```mermaid
flowchart LR
  User["Investigator Browser (React 18 + TS + Tailwind)"] --> Nginx["Nginx Reverse Proxy"]
  Nginx --> API["FastAPI Backend (Python 3.12)"]
  API --> Auth["Auth / JWT / bcrypt / RBAC"]
  API --> Engine["Forensic Analysis Engine"]
  Engine --> File["File (Magic / Entropy / Strings)"]
  Engine --> Img["Image (Pillow / EXIF / ExifTool*)"]
  Engine --> Doc["Document (PyMuPDF / python-docx / EML)"]
  Engine --> Log["Log Parser (Auth / JSON / Timeline)"]
  Engine --> Net["Network (Scapy PCAP / PCAPNG)"]
  Engine --> Mem["Memory & Disk (Volatility 3* / TSK*)"]
  API --> AI["Assistant (Local Ollama* or Deterministic Fallback)"]
  API --> Reports["ReportLab PDF / CSV Export"]
  API --> DB[("PostgreSQL or SQLite WAL")]
  API --> Vault[("Read-Only Evidence Vault")]
```

*\*Optional external tools; TRACE gracefully detects availability and never fabricates results when missing.*

## Investigation Workflow

```mermaid
flowchart TD
  A["1. Initialize Case (TRC-YYYY-NNNN)"] --> B["2. Acquire Evidence (Streaming SHA-256 & MD5)"]
  B --> C["3. Tamper-Evident Chain of Custody Entry"]
  C --> D["4. Read-Only Forensic Analysis & IOC Extraction"]
  D --> E["5. Re-Verify Disk Hashes & Correlate Across Cases"]
  E --> F["6. AI / Rule-Based Grounded Summary & PDF/CSV Report"]
```

---

## Visual Design

TRACE uses a black hacker-style cyber forensics workstation theme designed for long daily investigation sessions:

- Background `#080A08` · Sidebar `#0D120E` · Cards `#111611` · Elevated `#171E17`
- Primary accent `#39FF14` · Secondary green `#168B36` · Soft green `#A5F3A0`
- Borders `#263326` · Critical `#FF493D` · Warning `#E6A23C`
- Typography: `Inter` for UI copy and `JetBrains Mono` for hashes, IPs, UIDs, timestamps, and terminal output.
- Also includes a high-contrast Lab Light mode toggle in the sidebar and Settings.

---

## Key Features

- **Authentication & RBAC:** Registration, login/logout, bcrypt password hashing (cost 12), JWT bearer tokens with server-side session revocation, and 4 roles (`admin`, `lead_investigator`, `forensic_analyst`, `viewer`).
- **Case Management:** Unique `TRC-YYYY-NNNN` IDs, 10 forensic categories, priorities, severities, statuses, investigator assignments, collaborative notes, search/filters, and archiving.
- **Evidence Vault:** Supports `.pdf`, `.docx`, `.txt`, `.csv`, `.jpg`, `.jpeg`, `.png`, `.zip`, `.pcap`, `.pcapng`, `.evtx`, `.log`, `.json`, `.eml`. Streaming chunked SHA-256/MD5 hashing, duplicate detection, safe previews, authorized downloads, and live hash re-verification.
- **Tamper-Evident Chain of Custody:** Append-only ledger linking every acquisition, access, transfer, analysis, download, and verification via chained SHA-256 event hashes (`verify-all` endpoint detects broken links or mutated records).
- **Forensic Analysis Engine:** Real open-source Python modules for file signatures/entropy/strings, safe ZIP inspection (no extraction), EXIF metadata, PDF/DOCX/EML active-content & spoofing checks, log brute-force/timeline extraction, Scapy PCAP analysis, and honest integration stubs for Volatility 3 and The Sleuth Kit.
- **IOC Intelligence:** Auto-extracts IPv4, IPv6, domains, URLs, SHA-256, MD5, emails, and suspicious filenames. Supports manual entry, cross-case correlation, and CSV/JSON import/export. External threat-intel lookups are disabled by default.
- **AI Investigation Assistant:** Connects to local **Ollama** when running, otherwise uses TRACE's deterministic evidence-grounded rule-based engine. Every finding cites its source evidence UID and marks inferences as `[UNVERIFIED HYPOTHESIS]`.
- **Reports:** Generates downloadable PDF (ReportLab) and CSV reports with SHA-256 checksums, evidence inventories, findings, IOCs, chain-of-custody logs, clearly labelled automated summaries, analyst notes, and limitations.
- **Audit Trail & Diagnostics:** Searchable system activity log with CSV export, active session management, and tool availability matrix.

---

## Quick Start (Local Development)

### Prerequisites
- Python 3.12+
- Node.js 20+ / npm

### 1. Environment Setup
```bash
cp .env.example .env
# Edit SECRET_KEY in .env for any non-local deployment
```

### 2. Backend Setup
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
On first launch with `DEMO_MODE=true`, TRACE initializes the SQLite WAL database, generates safe synthetic evidence files on disk, runs its real forensic analyzers on them, and seeds sample cases, custody chains, IOCs, and a PDF report.

Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`

### 3. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

---

## Docker Compose Deployment

```bash
cp .env.example .env
docker compose up --build
```
Services started:
- **PostgreSQL 16** (`db`)
- **FastAPI Backend** (`backend`)
- **Nginx + React Frontend** (`frontend` on port 80)

To include Redis (for optional async worker extensions):
```bash
docker compose --profile async up --build
```

---

## Demo Accounts (Local Evaluation Only)

When `DEMO_MODE=true`, four sample accounts are seeded with password `TraceDemo!2026`:

| Role | Name | Username | Email |
| --- | --- | --- | --- |
| Administrator | Marcus Hale | `admin` | `admin@trace.local` |
| Lead Investigator | Dr. Priya Nair | `priya.nair` | `lead@trace.local` |
| Forensic Analyst | Kenji Sato | `kenji.sato` | `analyst@trace.local` |
| Viewer (Read-Only) | Elena Rostova | `elena.rostova` | `viewer@trace.local` |

---

## Running Tests

### Backend (Pytest)
```bash
cd backend
.venv/bin/pytest -v
```

### Frontend (Vitest + TypeScript + Build)
```bash
cd frontend
npx tsc --noEmit
npm test
npm run build
```

---

## Security Considerations & Limitations

- Uploaded files are **never executed** and **never extracted** to disk during ZIP inspection.
- Filenames are sanitized against path traversal; vault paths are validated relative to `EVIDENCE_DIR`.
- Rate limiting, strict HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), bcrypt hashing, and JWT session revocation are enabled by default.
- External threat intelligence sharing is **disabled by default** so case artifacts never leave the host without explicit consent.
- **Limitations:** Deep RAM analysis (`vol` / Volatility 3), partition/inode disk parsing (`mmls` / `fls` from The Sleuth Kit), extended `exiftool` tags, and `tshark` dissectors require installing the corresponding OS binaries.
- TRACE is intended for **authorized digital investigations and defensive cybersecurity research**. It does not claim legal certification or guaranteed court admissibility.

## License

MIT License — see [LICENSE](LICENSE).
