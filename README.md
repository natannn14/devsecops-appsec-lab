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
> the vulnerable file and passes the secure app. 62 unit tests prove the fixes,
> including that the query layer treats `' OR '1'='1` as data (tested without the
> input validator in front of it, with a vulnerable control).

**Author:** [Natã Borges](https://github.com/natannn14) · Goiânia, Brazil ·
Computer Engineering, IF Goiano · SOC / Blue Team, DevSecOps and cloud security

## The problem this solves

Most junior portfolios show an app that works. Few show an app that was attacked on purpose and held. This lab puts the vulnerable version and the fixed version side by side, with automated gates proving the difference, so secure coding is demonstrated instead of declared.

## What I deliberately did NOT build

- No scanner that only passes on clean code. Every rule is proven against a known-bad fixture; a gate that cannot fail is decoration.
- No secrets in code, not even "temporary" ones. The vulnerable example carries the hardcoded key so the scanner has something real to catch.
- No base image upgrade just because it is newer: python:3.13-slim was rejected when the Trivy gate caught HIGH CVEs in it. Staying on 3.12-slim is a documented decision, not neglect.

## Decisions that matter

- The SQL injection test calls the query layer directly with the payload, without the input validator in front, and includes a vulnerable control proving the payload works. The fix is in the query, not in hoping validation saves it.
- Container runs non-root, read-only, with all capabilities dropped; the Trivy evidence shows fixable HIGH findings going to zero after the base upgrade, with what remains declared.
- Known scanner gaps are recorded as expected failures instead of being hidden.

## Security from the base

- Parameterized SQL, PBKDF2-HMAC-SHA256 with salt, security headers, secret scanning and SAST in CI.
- Errors are handled without leaking internal detail to the user.

## Iterations from use

| Feedback / finding | What changed | Why |
|---|---|---|
| Dependabot proposed python:3.13-slim | Closed it after Trivy flagged HIGH CVEs in the new base | Newer is not safer until the gate says so |
| Semgrep test mode crashed inside Semgrep itself | CI asserts the expected rule IDs appear on the vulnerable file while the app stays clean | Equivalent proof instead of dropping the check |
| The Gitleaks config had an allowlist but no rules, so the step was green without looking for anything | Extended the built-in rules, allowlisted two exact fake values instead of a file, and added a CI step that plants fake secrets | A green gate proves nothing until it has been seen failing |

## Current state

Vulnerable-to-fixed case complete, gates green on main, container evidence documented. Next step is a one-command compose demo of only the secure app.

## Skills Demonstrated

| Skill | Evidence |
| :--- | :--- |
| AppSec / OWASP | `docs/owasp-mapping.md`, vulnerable vs fixed code |
| SAST | `scripts/security_scan.py` (8 regex rules), `.semgrep.yml` (7 rules, each tested by annotation in `semgrep-tests/test_rules.py`; known blind spots of the SQL rules in `semgrep-tests/known_gaps.py`) |
| Secret scanning | `.gitleaks.toml` (built-in rules), `scripts/prove_secret_gate.py` plants fake secrets in CI and requires every one to be caught |
| Secure coding | Parameterized SQL, PBKDF2, input validation, security headers |
| Container hardening | Non-root `Dockerfile`, read-only Compose, cap_drop ALL; Trivy scan: 9 fixable HIGH in base image, 0 fixable HIGH/CRITICAL after upgrade; 47 HIGH without a fix remain (`evidence/`) |
| CI/CD security gates | `.github/workflows/security.yml`: Trivy config gate on the Dockerfile (HIGH/CRITICAL fail), proven by `scripts/prove_trivy_gate.py`; container image scan with Trivy; `docs/pipeline.md` template |
| Testing | `tests/` — 62 unit tests, SQL injection test with a vulnerable control, known scanner gaps as `expectedFailure` and, for Semgrep, `semgrep-tests/known_gaps.py` |

## Case Study: Vulnerable to Fixed

| Flaw | Fix | Proof |
| :--- | :--- | :--- |
| SQL injection via f-string | Parameterized query | `find_user` tested directly with the payload; an f-string control proves the payload works |
| Hardcoded API key | Environment / Key Vault, no secret in code | Scanner: app clean, example flagged |
| MD5 password hash | PBKDF2-HMAC-SHA256, 600k iterations, salt | Hash roundtrip test |
| `shell=True` | No shell execution in secure app | Scanner `shell_true` rule |
| Root, writable container | Non-root, read-only, no-new-privileges | Dockerfile and Compose |

## How to Run

No dependencies beyond Python 3.10+.

```bash
make test    # 62 unit tests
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
├── scripts/prove_secret_gate.py    # plants fake secrets, Gitleaks must catch them
├── scripts/check_semgrep_rules.py  # checks Semgrep output against test annotations
├── semgrep-tests/              # rule tests and known gaps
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

- The scanner is regex-based SAST-lite, one line at a time. It cannot see SQL
  built across lines, a secret inside a dict literal, or `shell=True` passed
  through a variable. These are written as `expectedFailure` tests in
  `tests/test_security_lab.py` so the gaps stay visible.
- Semgrep in CI covers part of that with two SQL rules. Neither one follows data
  from one function into another.
  - `sql-string-formatting` follows SQL built with an f-string, `+`, `+=`, `%` or
    `.format()` to `execute()`, `executemany()` or `executescript()` inside one
    function, directly or through a variable, and CI requires it to find the
    injection in the vulnerable example.
  - `sql-formatted-text-leaves-function` flags the place where such text leaves the
    function that built it: returned, yielded, passed to a call or stored on an
    attribute. It only recognises a literal that starts with an UPPERCASE
    `SELECT ... FROM`, `SELECT *`, `INSERT INTO`, `REPLACE INTO`, `UPDATE x SET` or
    `DELETE FROM`. It does not know whether the text is ever executed. `print`,
    `raise`, calls to methods named like logging methods and arguments of
    `.execute*()` calls (the first rule's job) are ignored. If the
    result of such a call is returned, that `return` can be reported too.
- So SQL built in one function and executed in another is still missed when it is
  lowercase, starts with anything else (`WITH`, a comment), is only a fragment
  (`"WHERE ..."`), has neither `FROM` nor `*` in the first literal of a
  concatenation, splits the statement and the placeholder across adjacent
  literals, or is handed to a `.execute*()` method as something other than its
  first argument. `semgrep-tests/known_gaps.py` holds one case of each, and CI fails if
  any of them starts being caught.
- Semgrep also misses SQL built with `join()`, passed to `execute()` as a keyword
  argument, or concatenated from two variables with no string literal. It misses
  `shell=True` passed through `**kwargs`, and has no secret rule: secrets are
  Gitleaks' job, which catches a random-looking API key in a dict literal but not
  necessarily a low-entropy password. CodeQL would be the next step.
- The SQL rules cannot tell where a value comes from, so they also flag safe
  dynamic SQL, such as an f-string with a constant table name or a generated
  list of `?` placeholders.
- `get_user_by_name` validates input before querying. That validation is a second
  layer, so the injection tests call `find_user` directly to prove the
  parameterization itself.
- The demo app is a minimal HTTP server with a `/health` endpoint, not a
  production web app.
- The base image is pinned by digest. The Trivy numbers in `evidence/README.md`
  belong to that digest; a digest bump needs a new scan.
- The Trivy config gate covers the `Dockerfile` only. Trivy 0.77.0 does not scan
  `docker-compose.yml` (no Compose checks; verified by experiment, see
  `docs/pipeline.md`), so Compose hardening such as `privileged` or `read_only` is
  not enforced by CI. No test covers it either.
