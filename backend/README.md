# SecureScan Python Flask + SQLite + OWASP ZAP Backend

This directory provides the production-ready Python Flask backend structure designed to pair with the SecureScan React frontend for real-world authorized web application security assessments using SQLite and the OWASP ZAP API.

## Architecture

- `app.py`: Flask application factory, CORS setup, SQLite bootstrap, and `/api/health` endpoint.
- `config.py`: Environment-driven configuration for secret keys, SQLite path, and OWASP ZAP daemon credentials.
- `database.py`: Relational SQLite schema (`users`, `authorized_targets`, `scans`, `findings`) with foreign-key enforcement.
- `repositories.py`: Parameterized SQLite data access layer.
- `services/target_guard.py`: Strict URL and SSRF protection blocking localhost, loopback, and private RFC1918 IP ranges.
- `services/zap_service.py`: `ZapScannerService` wrapping `python-owasp-zap-v2.4` for spidering, passive checks, active scanning, and alert normalization.
- `services/auth_service.py`: PBKDF2 password hashing and signed bearer token authentication.
- `routes/auth_routes.py` & `routes/scan_routes.py`: REST endpoints consumed by `src/services/flaskRestAdapter.ts`.

## Local Setup

1. Start an OWASP ZAP daemon in headless mode with an API key:
   ```bash
   zap.sh -daemon -host 127.0.0.1 -port 8080 -config api.key=YOUR_ZAP_API_KEY
   ```
2. Create a virtual environment and install dependencies:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r backend/requirements.txt
   ```
3. Copy `backend/.env.example` to `backend/.env`, fill in `SECRET_KEY` and `ZAP_API_KEY`, and run:
   ```bash
   PYTHONPATH=. python backend/app.py
   ```
4. Point the React frontend to Flask by setting `VITE_API_MODE=flask` and `VITE_FLASK_API_URL=http://localhost:5000`.
