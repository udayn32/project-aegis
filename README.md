# Project Aegis — Portable Log Analysis Tool for Air-Gapped Networks

> **SIH 2024** — Problem Statement 25235 (NTRO)

A standalone forensic log analysis platform designed for **isolated/air-gapped networks** where cloud-based SIEM tools are unavailable. Combines multi-format log ingestion, OCSF normalization, hybrid threat detection, and cryptographic forensic integrity into a single portable deployment.

---

## Architecture

```
┌────────────────────────────────┐
│   Next.js 14 Frontend (:3000)  │
│   Dashboard │ Alerts │ Search  │
└──────────────┬─────────────────┘
               │ REST API (proxy)
┌──────────────▼─────────────────┐
│   FastAPI Backend (:8000)      │
│   Parsers → OCSF → Detection  │
│   Merkle Tree │ Chain of Cust. │
└──────────────┬─────────────────┘
               │
┌──────────────▼─────────────────┐
│   DuckDB (Embedded OLAP)       │
│   Columnar │ In-process │ Fast │
└────────────────────────────────┘
```

## Key Features

| Module | Description |
|--------|-------------|
| **Multi-Format Parsers** | Windows EVTX, Syslog (RFC 3164/5424), JSON/JSONL |
| **OCSF Normalization** | Open Cybersecurity Schema Framework mapping with GeoIP & MITRE enrichment |
| **Sigma Rule Engine** | YAML → DuckDB SQL transpilation for signature detection |
| **Anomaly Detection** | Z-Score volume, Shannon Entropy, Benford's Law, time-based |
| **Sequence Analysis** | N-Gram behavioral mining & known attack chain detection |
| **Merkle Tree Integrity** | SHA-256 tamper-evident log sealing with proof generation |
| **Chain of Custody** | Hash-chained forensic audit trail with evidence bags |
| **Secure Update Protocol** | Ed25519-signed `.sup` packages for offline rule updates |
| **PII Redaction** | Reversible pseudonymization engine for privacy compliance |

## Quick Start

### Prerequisites
- Python 3.10+
- Node.js 18+

### Backend

```bash
cd backend
pip install -r requirements.txt
python run.py
# → API running at http://127.0.0.1:8000
```

### Frontend

```bash
cd frontend
npm install
npm run dev
# → UI running at http://localhost:3000
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/ingest/upload` | Upload and parse log file |
| GET | `/api/ingest/history` | Ingestion history |
| POST | `/api/search/` | Filtered event search |
| GET | `/api/search/quick?q=...` | Free-text search |
| POST | `/api/alerts/run-detection` | Run full detection pipeline |
| GET | `/api/alerts/` | List alerts |
| GET | `/api/alerts/summary` | Alert statistics |
| GET | `/api/dashboard/stats` | Dashboard data |
| GET | `/api/integrity/merkle` | Merkle tree info |
| GET | `/api/integrity/chain-of-custody` | Audit trail |
| POST | `/api/integrity/verify` | Verify chain integrity |

## Detection Methodologies

1. **Sigma Rules** — 7 built-in rules covering PowerShell abuse, brute force, lateral movement, persistence
2. **Z-Score Anomaly** — Detects abnormal event volume spikes per hourly window
3. **Shannon Entropy** — Flags obfuscated/encoded command lines (threshold > 5.2)
4. **Benford's Law** — Chi-square analysis on byte counts to detect data manipulation
5. **Sequence Mining** — Detects known attack chains (e.g., login → task creation → service install)

## Tech Stack

- **Backend**: Python, FastAPI, DuckDB, Pydantic
- **Frontend**: Next.js 14, React 18, TypeScript, Tailwind CSS, Recharts
- **Crypto**: Ed25519 (PyNaCl/cryptography), SHA-256 Merkle Trees
- **Standards**: OCSF, Sigma, MITRE ATT&CK
