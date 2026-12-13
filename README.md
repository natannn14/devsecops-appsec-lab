# DevSecOps & AppSec Lab

**DevSecOps · AppSec · Secure SDLC · SAST · Secret Scanning · Container Hardening**

![Security CI](https://github.com/natannn14/devsecops-appsec-lab/actions/workflows/security.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.12-blue)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010-red)
![Docker](https://img.shields.io/badge/Docker-Hardened-blue)
![Semgrep](https://img.shields.io/badge/Semgrep-SAST-green)

A secure-SDLC lab with a vulnerable example, a fixed application,
and automated gates that prove the difference: SAST, secret
scanning, unit tests including a SQL-injection test, and a hardened
container.

> **In 30 seconds:** `examples/vulnerable_app.py` has 4 classic flaws
> (hardcoded secret, SQL injection, MD5 passwords, shell injection).
> `app/app.py` fixes all of them. `scripts/security_scan.py` flags
> the vulnerable file and passes the secure app, and 7 unit tests
> prove the fixes, including that `' OR '1'='1` returns no rows.

**Author:** [Natã Borges](https://github.com/natannn14) · Goiânia, Brazil ·
Computer Engineering, IF Goiano · SOC / Blue Team, DevSecOps and cloud security

## Skills Demonstrated

| Skill | Evidence |
| :--- | :--- |
| AppSec / OWASP | `docs/owasp-mapping.md`, vulnerable vs fixed code |
| SAST | `scripts/security_scan.py`, `.semgrep.yml` |
| Secret scanning | `.gitleaks.toml`, scanner hardcoded-secret rule |
| Secure coding | Parameterized SQL, PBKDF2, input validation, security headers |
| Container hardening | Non-root `Dockerfile`, read-only Compose, cap_drop ALL; Trivy scan: 9 fixable HIGH in base image, 0 fixable HIGH/CRITICAL after upgrade; 47 HIGH without a fix remain (`evidence/`) |
| CI/CD security gates | `docs/pipeline.md` GitHub Actions template with Trivy |
| Testing | `tests/` — 7 unit tests, SQL injection regression test |

## Case Study: Vulnerable to Fixed

| Flaw | Fix | Proof |
| :--- | :--- | :--- |
| SQL injection via f-string | Parameterized query | Injection test returns no rows |
| Hardcoded API key | Environment / Key Vault, no secret in code | Scanner: app clean, example flagged |
| MD5 password hash | PBKDF2-HMAC-SHA256, 600k iterations, salt | Hash roundtrip test |
| `shell=True` | No shell execution in secure app | Scanner `shell_true` rule |
| Root, writable container | Non-root, read-only, no-new-privileges | Dockerfile and Compose |

## How to Run

No dependencies beyond Python 3.10+.

```bash
make test    # 7 unit tests
make scan    # secure app clean, vulnerable example flagged
docker build -t devsecops-appsec-lab .
docker compose up
```

## Repository Structure

```text
devsecops-appsec-lab/
├── README.md
├── Dockerfile
├── docker-compose.yml
├── .gitleaks.toml
├── .semgrep.yml
├── app/app.py                  # fixed, secure version
├── examples/vulnerable_app.py  # teaching target, DO NOT DEPLOY
├── scripts/security_scan.py    # SAST-lite scanner
├── tests/test_security_lab.py
└── docs/
    ├── pipeline.md             # secure SDLC + Actions template
    └── owasp-mapping.md
```

## Ethics & Scope

The vulnerable example uses a fake secret and exists only as a
scanner target. It is excluded from the Docker image and must never
be deployed. All testing is against my own lab code.

## Limitations

Scanner is regex-based SAST-lite, not a replacement for Semgrep/CodeQL; demo app is a minimal HTTP server with a /health endpoint, not a production web app.
