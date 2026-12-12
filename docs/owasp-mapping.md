# OWASP Mapping — Vulnerable vs Fixed

| Flaw in `examples/vulnerable_app.py` | OWASP category | Fix in `app/app.py` | Proof |
| :--- | :--- | :--- | :--- |
| SQL injection via f-string | A03 Injection | Parameterized query + username validation | `test_sql_injection_does_not_return_rows` |
| Hardcoded API key | A07 Identification & Authentication Failures / secrets management | Config from environment, Key Vault in cloud | Scanner flags example, app is clean |
| MD5 password hash | A02 Cryptographic Failures | PBKDF2-HMAC-SHA256, 600k iterations, per-user salt | `test_password_hash_roundtrip` |
| `shell=True` with input | A03 Injection (command) | No shell execution in the secure app | Scanner `shell_true` rule |
| Missing security headers | A05 Security Misconfiguration | CSP, nosniff, frame deny, HSTS, referrer policy | `test_security_headers` |
| Root container, writable FS | A05 Security Misconfiguration | Non-root user, read-only FS, cap_drop ALL, no-new-privileges | `Dockerfile`, `docker-compose.yml` |

The vulnerable file is a teaching target only. It is excluded from
the Docker image via `.dockerignore` and must never be deployed.
