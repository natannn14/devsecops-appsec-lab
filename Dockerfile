# Hardened container: slim base, non-root user, no cache, healthcheck.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=lab

WORKDIR /app

RUN groupadd --system app && useradd --system --gid app --no-create-home app

COPY app/app.py /app/app.py

USER app

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python3 -c "import app; assert app.security_headers()" || exit 1

CMD ["python3", "app.py"]
