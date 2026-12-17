# Hardened container: slim base, non-root user, no cache, healthcheck.
# Pinned by digest (the one scanned in evidence/README.md); Dependabot's docker
# ecosystem proposes digest bumps as PRs.
FROM python:3.12-slim@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=lab

WORKDIR /app

# Apply Debian security updates available at build time
# (Trivy found HIGH glibc/OpenSSL/zstd CVEs in the base image).
RUN apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system app && useradd --system --gid app --no-create-home app

COPY app/app.py /app/app.py

USER app

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)" || exit 1

CMD ["python3", "app.py"]
