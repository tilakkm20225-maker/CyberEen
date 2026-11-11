# CyberEen — Automated Security Monitoring System

A learning-oriented SOC dashboard starter with a FastAPI API, event ingestion, configurable rule-based detections, incident records, WebSocket updates, and a responsive frontend.

> Use only with systems, accounts, and logs you own or are explicitly authorized to monitor. The included sample events use documentation-only IP ranges and are simulations.

## Included in this starter

- FastAPI backend and interactive API docs at `/docs`
- Security event ingestion: `POST /api/events`
- Event and incident listing APIs
- Dashboard metrics API
- Rule-based detection for repeated failed logins, reported port scans, and malware alerts
- WebSocket alert stream at `/ws/alerts`
- HTML/CSS/JavaScript dashboard
- SQLite local default; PostgreSQL support through `DATABASE_URL`
- Dockerfile and Render deployment blueprint

## 1. Open in VS Code

Extract the ZIP, then open the `CyberEen` folder in VS Code.

## 2. Run locally on Windows

Open the VS Code terminal in the project folder:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn backend.main:app --reload
```

If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that terminal, then activate again.

Open:
- Dashboard: http://127.0.0.1:8000
- API health: http://127.0.0.1:8000/api/health
- API documentation: http://127.0.0.1:8000/docs

The first run creates a local SQLite database file (`cybereen.db`).

## 3. Test the detection engine

Click **Send sample security event** in the dashboard five times. The repeated failed-login rule should create a high-severity incident on the fifth event.

Or send the sample JSONL file with the collector:

```powershell
pip install requests
$env:CYBEREEN_API_URL="http://127.0.0.1:8000"
python -m backend.collectors.log_collector sample-events.jsonl
```

The collector currently demonstrates event forwarding. It does not yet read Windows Event Viewer, Linux auth logs, or endpoint telemetry automatically.

## 4. PostgreSQL / Supabase

For hosted PostgreSQL, set `DATABASE_URL` to your provider's SQLAlchemy-compatible connection string. Keep credentials in the hosting provider's environment variables, never in GitHub. For Supabase, use the connection string and connection mode recommended in its dashboard. Database tables are currently created by SQLAlchemy at startup; use migrations (Alembic) before a serious production rollout.

## 5. Deploy publicly on Render

1. Push this folder to a new GitHub repository.
2. In Render, create a new Blueprint or Docker web service from that repository.
3. Set `DATABASE_URL` to your hosted PostgreSQL connection string.
4. Set `CYBEREEN_API_KEY` to a long random secret.
5. Deploy and test `/api/health`, `/docs`, and the dashboard.

Render may require a paid always-on instance for continuous monitoring. A public dashboard alone does not monitor your laptop: a collector on an authorized endpoint must send events to the deployed API.

## Important hardening work before production

This is a starter project, not a production-secure SIEM. Before internet-facing use, implement and test:
- Authentication and role-based authorization for dashboard, event ingestion, and incident updates
- Enforced API-key verification (the sample collector shows a header but server-side enforcement is not yet wired)
- Rate limiting, request size limits, TLS, secrets rotation, and audit logging
- Durable detection state (Redis or database) instead of in-memory counters
- Database migrations, retention policy, backups, monitoring, and alert delivery
- Input validation and abuse protection for public endpoints

Do not expose this starter ingestion endpoint publicly with sensitive or real security logs until the hardening items are implemented.
