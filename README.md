# DevSecOps & AppSec Lab

**Secure SDLC · SAST (Semgrep) · Secret scanning (Gitleaks) · Container scanning (Trivy)**

![Security CI](https://github.com/natannn14/devsecops-appsec-lab/actions/workflows/security.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.12-blue)
![OWASP](https://img.shields.io/badge/OWASP-mapped-red)
![Trivy](https://img.shields.io/badge/Trivy-gated-blue)
![Semgrep](https://img.shields.io/badge/Semgrep-SAST-green)

A secure-SDLC lab: a deliberately vulnerable example, a fixed version of it,
and CI gates for SAST, secret scanning, container scanning and unit tests.
The Semgrep, Gitleaks and Dockerfile gates are tested to fail on bad input;
the image scan is not. The fixed code is checked by unit
tests only; no running application was attacked.

> **In 30 seconds:** CI runs Semgrep, with each rule tested against an
> annotated fixture; Gitleaks, proven to catch planted fake secrets; a Trivy
> gate on the Dockerfile, proven to fail on bad Dockerfiles; and a Trivy image
> scan. `examples/vulnerable_app.py` has 4 classic flaws (hardcoded secret, SQL
> injection, MD5 passwords, shell injection); `app/app.py` is the fixed version.
> 62 unit tests check the fixes, including that `find_user` treats
> `' OR '1'='1` as data, tested against a vulnerable control query.

**Author:** [Natã Borges](https://github.com/natannn14) · Goiânia, Brazil ·
Computer Engineering, IF Goiano · SOC / Blue Team, DevSecOps and cloud security

## The problem this solves

This lab puts a vulnerable example and a fixed version side by side, with
automated gates. The point is to show what each check proves, not only that
it runs.

What is proven: in unit tests, the SQL injection payload `' OR '1'='1` returns
a row from a vulnerable control query, and the fixed `find_user` treats the same
payload as plain data.

What is not proven: no running application was attacked. The tests call the
functions directly. `examples/vulnerable_app.py` is never run as an app.

## What I deliberately did NOT build

- No gate that only passes on clean input. Each Semgrep rule is checked against an annotated fixture, Gitleaks against planted fake secrets, and the Trivy Dockerfile gate against bad Dockerfiles.
- No real secrets in code. The only secret-like values are fake and allowlisted by exact value in `.gitleaks.toml`. The vulnerable example carries one so the scanners have something to catch.
- No base image upgrade just because it is newer: python:3.13-slim was rejected when the Trivy gate caught HIGH CVEs in it. Staying on 3.12-slim is a documented decision, not neglect.

## Decisions that matter

- The SQL injection test calls the query layer directly with the payload, without the input validator in front, and includes a vulnerable control proving the payload works. The fix is in the query, not in hoping validation saves it.
- The image runs as a non-root user, and CI's Trivy config gate checks the `USER` line. `docker-compose.yml` sets read-only and drops all capabilities; CI does not check Compose. The Trivy evidence shows fixable HIGH findings going to zero after the Dockerfile's `apt-get upgrade` step (the base image digest did not change), with what remains declared.
- Known scanner gaps are recorded as expected failures instead of being hidden.

## Security from the base

- In the fixed module, unit-tested: parameterized SQL and PBKDF2-HMAC-SHA256 with salt. The HTTP server does not call them.
- The HTTP server sends security headers. Secret scanning (Gitleaks) and Semgrep run in CI.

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
| SAST (Semgrep) | `.semgrep.yml` (7 rules, each tested by annotation in `semgrep-tests/test_rules.py`; known blind spots of the SQL rules in `semgrep-tests/known_gaps.py`; CI requires the SQL injection in `examples/` to be found) |
| Secret scanning | `.gitleaks.toml` (built-in rules), `scripts/prove_secret_gate.py` plants fake secrets in CI and requires every one to be caught |
| CI/CD security gates | `.github/workflows/security.yml`: Trivy config gate on the Dockerfile (HIGH/CRITICAL fail), proven by `scripts/prove_trivy_gate.py`; container image scan with Trivy (HIGH/CRITICAL with a fix) |
| Container hardening | Non-root `Dockerfile`; `docker-compose.yml` read-only with cap_drop ALL (not checked by CI). Trivy evidence: 9 fixable HIGH in the base image, 0 fixable HIGH/CRITICAL after the apt upgrade; 47 HIGH without a fix remain (`evidence/`) |
| Secure coding (fixed module) | Parameterized SQL, PBKDF2, input validation, security headers: unit-tested in `app/app.py`; the HTTP server sends only the headers |
| Testing | `tests/` — 62 unit tests, SQL injection test with a vulnerable control, known scanner gaps as `expectedFailure` and, for Semgrep, `semgrep-tests/known_gaps.py` |
| AppSec / OWASP | `docs/owasp-mapping.md`, vulnerable vs fixed code |
| Teaching exercise | `scripts/security_scan.py`: 8 regex rules, one line at a time. Weaker than Semgrep; kept to show what line matching misses. CI also runs it on `app/` and requires it to be clean |

## Case Study: Vulnerable to Fixed

| Flaw | Fix | Proof |
| :--- | :--- | :--- |
| SQL injection via f-string | Parameterized query | `find_user` tested directly with the payload; an f-string control proves the payload works |
| Hardcoded API key | No secret in code; the app reads only `PORT` and `APP_ENV` from the environment | Teaching scanner: app clean, example flagged (Gitleaks allowlists this fake value) |
| MD5 password hash | PBKDF2-HMAC-SHA256, 600k iterations, salt | Hash roundtrip test |
| `shell=True` | No shell execution in secure app | Semgrep `shell-true` rule (annotated in `semgrep-tests/test_rules.py`) |
| Root, writable container | Non-root `USER`; read-only, no-new-privileges in Compose | Trivy config gate checks the `USER` line; Compose settings are not checked by CI |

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
├── scripts/security_scan.py    # teaching exercise: regex scanner, weaker than Semgrep
├── scripts/prove_secret_gate.py    # plants fake secrets, Gitleaks must catch them
├── scripts/prove_trivy_gate.py     # bad Dockerfiles, Trivy must fail on them
├── scripts/check_trivy_report.py   # checks the Trivy JSON report
├── scripts/check_semgrep_rules.py  # checks Semgrep output against test annotations
├── semgrep-tests/              # rule tests and known gaps
├── tests/test_security_lab.py
├── tests/test_docs.py          # README test count and links must match the repo
├── tests/test_trivy_gate.py
└── docs/
    ├── pipeline.md             # secure SDLC + Actions template
    └── owasp-mapping.md
```

## Ethics & Scope

The vulnerable example uses a fake secret and exists only as a
scanner target. It is excluded from the Docker image and must never
be deployed. All testing is against my own lab code.

## Limitations

- The teaching scanner is regex-based, one line at a time. It cannot see SQL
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
- The HTTP server in `app/app.py` does not use the secured functions. It serves
  `/health` and one fixed text. `find_user`, `get_user_by_name`, `hash_password`
  and `verify_password` are reached only by unit tests.
- The demo app is a minimal HTTP server with a `/health` endpoint, not a
  production web app.
- The base image is pinned by digest. The Trivy numbers in `evidence/README.md`
  belong to that digest; a digest bump needs a new scan.
- The Trivy config gate covers the `Dockerfile` only. Trivy 0.77.0 does not scan
  `docker-compose.yml` (no Compose checks; verified by experiment, see
  `docs/pipeline.md`), so Compose hardening such as `privileged` or `read_only` is
  not enforced by CI. No test covers it either.

## How AI was used

From 2026-12-13 on, AI assistants (Claude and GitHub Copilot) wrote code, tests, CI gates and documentation in this repo, under my direction. I decided the scope and merged every pull request. Where a commit names an AI co-author, it is in the commit trailer. Not every AI-assisted commit has one. Commits before 2026-12-13 are not covered by this section.
