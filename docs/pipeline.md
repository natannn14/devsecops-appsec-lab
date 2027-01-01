# Secure SDLC Pipeline

Goal: every push runs the Semgrep and Gitleaks gates, checks that the
secure app is clean, runs the unit tests, and scans the image for fixable
HIGH or CRITICAL vulnerabilities before it ships.

| Stage | Tool | Gate |
| :--- | :--- | :--- |
| Secret scanning | Gitleaks | Fail on any secret in the full history except two exact fake values; `scripts/prove_secret_gate.py` proves it can fail |
| SAST | Semgrep (`.semgrep.yml`), the main gate. `scripts/security_scan.py` is a regex teaching exercise, weaker than Semgrep, and CI runs it on `app/` only | Semgrep fails on SQL formatting (executed in the same function, or uppercase SQL text leaving it), shell=True, weak hash; documented blind spots in `semgrep-tests/known_gaps.py` must stay open |
| Unit tests | `python -m unittest` | All tests pass, including SQL injection test |
| Container scan | Trivy image scan | Fail on HIGH/CRITICAL with a fix available (`ignore-unfixed: true` filters out the rest) |
| IaC / config scan | Trivy 0.77.0 `config` (binary pinned, SHA-256 verified) | Fail on HIGH/CRITICAL misconfiguration in `Dockerfile`; the report must list `Dockerfile` with checks run, so zero files scanned fails. `scripts/prove_trivy_gate.py` proves it fails on `USER root` and on a missing `USER` (both DS-0002). **`docker-compose.yml` is not scanned**: this Trivy version has no Compose checks (verified by experiment), and no other tool checks Compose. No Checkov. |

## GitHub Actions template

The workflow that runs is `.github/workflows/security.yml`. The YAML below is an
older, shorter copy kept for reference. It is not kept in sync with the live file,
and it does not run Semgrep or the Gitleaks proof step:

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
      - name: Install Trivy (pinned, checksum verified)
        env:
          VERSION: 0.77.0
          SHA256: c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
        run: |
          curl -fsSL -o /tmp/trivy.tar.gz "https://github.com/aquasecurity/trivy/releases/download/v${VERSION}/trivy_${VERSION}_Linux-64bit.tar.gz"
          echo "${SHA256}  /tmp/trivy.tar.gz" | sha256sum --check
          tar -xzf /tmp/trivy.tar.gz -C /tmp trivy
      - name: Trivy config gate fails on a bad Dockerfile
        run: python scripts/prove_trivy_gate.py /tmp/trivy
      - name: Trivy config scan (Dockerfile only)
        run: |
          /tmp/trivy config --format json --output trivy-config.json --include-non-failures \
            --severity HIGH,CRITICAL --exit-code 1 .
          python scripts/check_trivy_report.py trivy-config.json --require-target Dockerfile
      - name: Build image
        run: docker build -t devsecops-appsec-lab:ci .
      - name: Container scan
        uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0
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
# config gate (needs the Trivy 0.77.0 binary on PATH or as an argument)
python3 scripts/prove_trivy_gate.py trivy
docker compose up
```
