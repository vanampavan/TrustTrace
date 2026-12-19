# TrustTrace: Endpoint Security Verification

Student proof-of-concept for evidence-led endpoint trust decisions.

## Included
- Static website at repository root.
- FastAPI backend with bearer-token authentication, freshness checks, server-side SHA-256 calculation, unique nonce/replay protection, policy decision and recent-record dashboard endpoint.
- Windows endpoint collector that reads selected Windows signals through PowerShell and sends evidence over HTTPS.

## Run API locally
1. Open backend folder and install: pip install -r requirements.txt
2. Set TRUSTTRACE_API_TOKEN to a long random secret.
3. Run: uvicorn main:app --reload
4. Health endpoint: http://127.0.0.1:8000/health

## Run Windows agent
Use Windows 10/11. Run as Administrator for best coverage.
1. Install agent requirements: pip install -r requirements.txt
2. Set TRUSTTRACE_API_URL to your HTTPS API base URL.
3. Set TRUSTTRACE_API_TOKEN to the same secret configured on the server.
4. Run: python windows_agent.py

Signals: latest installed hotfix (45-day heuristic), Windows Firewall profiles, Microsoft Defender status, OS-volume BitLocker protection, listening TCP-port count (demo threshold), and machine certificate presence/expiry. Some checks may be unavailable on some Windows editions or without elevation.

## Deploy backend on Render
Create a separate Render Web Service from this repository. Root Directory: backend. Runtime: Python. Build command: pip install -r requirements.txt. Start command: uvicorn main:app --host 0.0.0.0 --port $PORT. Health path: /health. Add TRUSTTRACE_API_TOKEN as a secret environment variable. Never put this token in browser JavaScript or commit it to GitHub.

## Limitations
This is an academic proof-of-concept, not an enterprise endpoint security product. A shared bearer token is suitable only for a controlled demo; production should use per-device asymmetric identities, key rotation/revocation, rate limits, audit retention and managed persistent storage. SQLite on Render free service uses ephemeral local storage, so records can disappear after restart/redeploy. Configure persistent managed storage or PostgreSQL before relying on retention.

The collector is Windows-only. It does not install itself, change security settings or remediate devices. Patch recency and open-port thresholds are illustrative policy heuristics, not a complete security audit.
