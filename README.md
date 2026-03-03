# AI-Powered Secure File Encryption and Intrusion Detection System

Full-stack cybersecurity project with AES-256 encrypted file storage, RSA key wrapping, intrusion detection telemetry, honeypot traps, Isolation Forest anomaly scoring, Geo-IP checks, blockchain-style log integrity, and an admin analytics dashboard.

## Tech Stack
- Backend: FastAPI + SQLAlchemy
- Frontend: React (Vite) + React Router + Chart.js
- Database: SQLite
- Crypto: AES-256-CBC + RSA-OAEP + PBKDF2
- ML: Isolation Forest (`scikit-learn`)

## Folder Structure
```text
backend/
  app/
    api/routes/
    core/
    db/
    models/
    schemas/
    services/
  storage/
database/
models/
encryption/
intrusion_detection/
frontend/
```

## Core Features
- JWT authentication with `admin` and `user` roles.
- File upload + AES-256 encryption to `.enc` files.
- Original plaintext file removed after encryption.
- Password-based decrypt authorization.
- RSA-secured AES key wrapping.
- Intrusion logging for failed login/decrypt attempts.
- Collected attacker metadata: public IP, local IP, timestamp, device info.
- Honeypot file creation and threat escalation on access.
- Isolation Forest risk scoring from access behavior.
- Geo-IP country detection with unusual-country alerting.
- Blockchain-based log integrity (`previous_hash` + `current_hash`).
- Admin dashboard with threat graph, attack stats, IP list, and integrity status.
- SMTP email alerting for high-risk events.
- Login rate limiting and account lockout policies.
- Refresh token rotation/revocation with active session listing.
- Security policy management from admin panel.
- Incident workflow management (`open` to `closed`).
- Signed audit exports (JSON/CSV + SHA-256 manifest).
- Backup snapshot and restore-to-test-path workflow.
- Nightly scheduled Isolation Forest retraining + manual retrain trigger.
  - Scheduler runs daily at 02:00 server local time.

## API Endpoints
- Auth:
  - `POST /api/auth/register`
  - `POST /api/auth/login`
  - `POST /api/auth/refresh`
  - `POST /api/auth/logout`
  - `POST /api/auth/change-password`
  - `GET /api/auth/sessions`
  - `POST /api/auth/sessions/revoke-all`
  - `GET /api/auth/me`
- Files:
  - `POST /api/files/upload`
  - `POST /api/files/{file_id}/decrypt`
  - `GET /api/files`
  - `DELETE /api/files/{file_id}`
- Intrusion/Honeypot:
  - `GET /api/intrusion/logs`
  - `GET /api/intrusion/ip-list`
  - `GET /api/honeypot/create`
  - `GET /api/honeypot/{file_id}/access`
- Admin:
  - `GET /api/admin/overview`
  - `GET /api/admin/threat-trend?days=30`
  - `GET /api/admin/attack-stats`
  - `GET /api/admin/encrypted-files`
  - `GET /api/admin/security-config`
  - `PUT /api/admin/security-config`
  - `POST /api/admin/incidents`
  - `GET /api/admin/incidents`
  - `PATCH /api/admin/incidents/{incident_id}`
  - `GET /api/admin/audit/export`
  - `GET /api/admin/audit/export/{export_id}/manifest`
  - `GET /api/admin/audit/export/{export_id}/download`
  - `POST /api/admin/backup/create`
  - `GET /api/admin/backup/list`
  - `POST /api/admin/backup/restore`
  - `POST /api/admin/ml/retrain`
  - `GET /api/admin/ml/status`
  - `GET /api/admin/log-integrity-check`

## Setup Guide

## 1) Prerequisites
- Python 3.11+ (recommended for `scikit-learn` wheels)
- Node.js 20+
- npm 10+

## 2) Clone and enter project
```powershell
cd c:\Users\ELCOT\OneDrive\Desktop\cyber
```

## 3) Backend setup
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
Copy-Item backend/.env.example backend/.env
```

Update `backend/.env` values, especially:
- `SECRET_KEY`
- SMTP fields if email alerts are required.
- `ALLOWED_COUNTRIES` and `RISK_ALERT_THRESHOLD`
- `LOGIN_RATE_LIMIT_PER_5M`, `LOCKOUT_THRESHOLD`, `LOCKOUT_MINUTES`
- storage paths for export/backup/model artifacts when needed.

Start backend:
```powershell
uvicorn backend.app.main:app --reload
```

FastAPI docs:
- `http://localhost:8000/docs`

## 4) Frontend setup
```powershell
cd frontend
Copy-Item .env.example .env
npm install
npm run dev
```

Frontend:
- `http://localhost:5173`

## 5) Default admin login
The app bootstraps admin from `.env` on startup:
- Username: `admin`
- Password: `Admin@12345`

Change this immediately in production.

## 6) Smoke test flow
1. Register a normal user from `/register`.
2. Login as user and upload a file with a decrypt password.
3. Confirm file appears in encrypted file list.
4. Attempt wrong login/decrypt password to verify rate limits and lockout behavior.
5. Login as admin and open `/admin`.
6. Update security policy, create an incident, and change incident status.
7. Run an audit export and verify SHA-256 manifest.
8. Create backup snapshot and execute restore to test path.
9. Trigger manual ML retrain and verify status.
10. Create a honeypot file and hit its access endpoint once to simulate attack activity.

## Security Notes
- This project is local-development focused by default.
- Use HTTPS, stricter CORS, secret rotation, secure key vaulting, and hardened SMTP in production.
- Move file storage and logs to managed services for scale.
