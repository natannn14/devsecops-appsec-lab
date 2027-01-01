# OWASP Mapping — Vulnerable vs Fixed

| Flaw in `examples/vulnerable_app.py` | OWASP category | Fix in `app/app.py` | Proof |
| :--- | :--- | :--- | :--- |
| SQL injection via f-string | A03 Injection | Parameterized query + username validation | `TestParameterizedQuery.test_find_user_treats_the_payload_as_data` (calls `find_user` without validation in front; `test_sql_injection_does_not_return_rows` goes through validation first) |
| Hardcoded API key | A07 Identification & Authentication Failures / secrets management | No secret in code; the app reads only `PORT` and `APP_ENV` (no Key Vault integration) | Teaching scanner flags example, app is clean |
| MD5 password hash | A02 Cryptographic Failures | PBKDF2-HMAC-SHA256, 600k iterations, per-user salt | `test_password_hash_roundtrip` |
| `shell=True` with input | A03 Injection (command) | No shell execution in the secure app | Scanner `shell_true` rule |
| Missing security headers | A05 Security Misconfiguration | CSP, nosniff, frame deny, HSTS, referrer policy, sent by the HTTP server | `test_security_headers` (checks X-Frame-Options and CSP only) |
| Root container, writable FS | A05 Security Misconfiguration | Non-root `USER app` in the Dockerfile; read-only FS, cap_drop ALL, no-new-privileges in Compose | Trivy config gate checks the Dockerfile `USER` line; Compose settings are not checked by CI |

The vulnerable file is a teaching target only. It is excluded from
the Docker image via `.dockerignore` and must never be deployed.
