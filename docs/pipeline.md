# Secure SDLC Pipeline

Goal: every push proves the secure app is clean, the vulnerable
example is caught, tests pass, and the container has no known
critical vulnerabilities before it ships.

| Stage | Tool | Gate |
| :--- | :--- | :--- |
| Secret scanning | Gitleaks | Fail on any secret in the full history except two exact fake values; `scripts/prove_secret_gate.py` proves it can fail |
| SAST | Semgrep (`.semgrep.yml`) + `scripts/security_scan.py` | Fail on SQL formatting (executed in the same function, or uppercase SQL text leaving it), shell=True, weak hash; documented blind spots in `semgrep-tests/known_gaps.py` must stay open |
| Unit tests | `python -m unittest` | All tests pass, including SQL injection test |
| Container scan | Trivy image scan | Fail on HIGH/CRITICAL with a fix available |
| IaC / config scan | Trivy config / Checkov | Dockerfile and Compose hardening |

## GitHub Actions template

The workflow file lives here as a template because it must be added
through the GitHub UI or an account with workflow permission.
Copy it to `.github/workflows/security.yml` in the repo:

```yaml
name: Security
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Unit tests
        run: python -m unittest discover -s tests -v
      - name: SAST-lite (secure app must be clean)
        run: python scripts/security_scan.py app/
      - name: Secret scan
        uses: gitleaks/gitleaks-action@v2
      - name: Build image
        run: docker build -t devsecops-appsec-lab:ci .
      - name: Container scan
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: devsecops-appsec-lab:ci
          severity: HIGH,CRITICAL
          exit-code: "1"
          ignore-unfixed: true
```

## Local run (no CI needed)
```bash
make test
make scan
docker build -t devsecops-appsec-lab .
docker compose up
```
