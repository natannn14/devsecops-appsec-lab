# Trivy evidence

Run on 2026-12-13 with Trivy 0.77.0 and podman, severity HIGH and CRITICAL.
These outputs reproduce the 2026-12-12 finding; the original output was not saved.

Base image: `docker.io/library/python@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217`

| File | Image | Filter | Result |
| :--- | :--- | :--- | :--- |
| `trivy-base-all.txt` | `python:3.12-slim` | none | 56 HIGH, 0 CRITICAL |
| `trivy-base-fixable.txt` | `python:3.12-slim` | `--ignore-unfixed` | 9 HIGH, 0 CRITICAL |
| `trivy-hardened-fixable.txt` | this repo's image | `--ignore-unfixed` | 0 HIGH, 0 CRITICAL |
| `trivy-hardened-all.txt` | this repo's image | none | 47 HIGH, 0 CRITICAL (no fix available) |

## Reproduce

```bash
podman build --pull=always -t devsecops-appsec-lab:scan .
podman save -o image.tar localhost/devsecops-appsec-lab:scan
podman run --rm --security-opt label=disable -v "$PWD":/w docker.io/aquasec/trivy:0.77.0 \
  image --input /w/image.tar --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed
```

Results change as the base image and the vulnerability database are updated.
