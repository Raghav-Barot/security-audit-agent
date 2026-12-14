# Modular Multi-Agent Code Security Audit Tool

A lightweight, deterministic-first multi-agent static security audit pipeline inspired by `cloudflare/security-audit-skill`. It maps target repositories into SHA-256-tracked audit units, dispatches narrow read-only specialist agents, synthesizes cross-unit primitive chains, runs an independent skeptic disproof pass, renders strict JSON + Markdown reports, and supports hash-targeted re-testing.

## Architecture

1. **Deterministic Harness (`scanner/`, `schemas/`)**
   - `schemas/findings_schema.py`: Strict Pydantic v2 models (`Finding`, `CoverageLedger`, `BaselineRecord`, `RetestDiff`, `AuditReport`).
   - `scanner/mapper.py`: Walks target repositories while skipping `.git`, `node_modules`, `.venv`, `build`, `dist`, and binary files; computes per-file SHA-256 hashes; batches files into bounded audit units (10–15 files); writes `artifacts/coverage-ledger.json`.
   - `scanner/dedup_merge.py`: Deduplicates findings by `(file_path, line_start, category)` and writes `artifacts/findings.json` and `artifacts/FINAL-REPORT.md`.
   - `scanner/retest.py`: Saves `artifacts/baseline.json` and computes targeted re-audit scopes and `resolved` / `persisting` / `new_regressions` diffs (`artifacts/retest-diff.json`).

2. **Multi-Agent Audit Pipeline (`agents/`)**
   - `auth_access_agent`: Authentication, session/JWT validation, RBAC, and IDOR gaps.
   - `input_flow_agent`: Intra-procedural taint tracing into SQL, shell, template, path, and SSRF sinks.
   - `secrets_config_agent`: Hardcoded credentials, debug flags, wildcard CORS, insecure TLS/cookies.
   - `dependency_supply_agent`: Audits `requirements*.txt`, `package.json`, `Dockerfile`, and GitHub Actions workflows.
   - `chainer_agent`: Combines low-severity primitives across units into higher-impact chains.
   - `skeptic_disproof_agent`: Independently verifies file/line existence and mitigating controls (e.g., parameterized SQL queries), assigning `confirmed`, `needs_validation`, or `rejected`.

## Setup

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Offline vs. LLM Provider Mode

By default, when no LLM API key environment variable is set (or `--offline` / `AUDIT_OFFLINE=1` is used), all agents run using the built-in deterministic AST/data-flow/heuristic backend.

To enable optional LLM augmentation alongside deterministic analysis, set environment variables:

```bash
# OpenAI / OpenAI-compatible
set AUDIT_LLM_PROVIDER=openai
set OPENAI_API_KEY=...
set AUDIT_LLM_MODEL=gpt-4o-mini

# Or Anthropic / Gemini
set ANTHROPIC_API_KEY=...
set GEMINI_API_KEY=...
```

Optional LangGraph orchestration can be enabled with `--langgraph` once `langgraph` is installed.

## CLI Usage

Run a full security audit:

```bash
python main.py audit fixtures/sample_vuln_app
```

Run a targeted re-test against `artifacts/baseline.json`:

```bash
python main.py retest fixtures/sample_vuln_app
# or:
python main.py audit fixtures/sample_vuln_app --retest
```

Pass `--update-baseline` on `retest` if you want to promote the new state into `artifacts/baseline.json`.

## Web UI (FastAPI)

Launch the single-page web UI and API server:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app:app --reload
```

Then open <http://127.0.0.1:8000> in your browser to:
- Upload a `.zip` repository archive (up to 10 MB, with Zip Slip traversal protection and isolated temp-directory execution)
- Paste a source/config snippet with a target filename
- Run a one-click audit on `fixtures/sample_vuln_app`
- Sign in or register (`POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`) to save scans to your per-user audit history (persisted via SQLAlchemy to `DATABASE_URL`, defaulting to `sqlite:///./sentinel_audit.db`, and compatible with PostgreSQL)
- Inspect Confirmed, Needs Validation, and Rejected findings and download `findings.json` or `FINAL-REPORT.md`

## Deployment (Docker & Render)

- **Container (`Dockerfile`)**: Builds a non-root `python:3.12-slim` image running `uvicorn app:app --host 0.0.0.0 --port ${PORT:-8000}` with `psycopg2-binary` installed for PostgreSQL.
- **Render Blueprint (`render.yaml`)**: Provisions the Docker web service (`healthCheckPath: /health`) and a managed PostgreSQL database (`DATABASE_URL`).
- **Environment Variables**:
  - `SECRET_KEY`: Session signing key (auto-generated random fallback locally; set in production).
  - `DATABASE_URL`: Defaults to `sqlite:///./sentinel_audit.db` locally; set to PostgreSQL URI in cloud hosting.
  - `WEBHOOK_SECRET`: Optional HMAC billing verification secret for `POST /api/billing/upgrade` (dev/demo upgrade mode when unset).
  - `AUDIT_COOKIE_SECURE`: Set to `true` behind HTTPS in production.

## Running Tests

```bash
pytest -v
```
