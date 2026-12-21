# Web console image. It runs as a non-root user and needs no AWS credentials.
# Build: docker build -t aegis-console .
# Run:   docker run --rm -p 8000:8000 -e AEGIS_BOOTSTRAP_ADMIN_PASSWORD=... aegis-console
FROM python:3.13-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --system aegis \
    && useradd --system --gid aegis --home-dir /app --shell /usr/sbin/nologin aegis

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml ./
COPY aegis ./aegis
COPY controls ./controls
COPY policy ./policy

RUN mkdir -p /app/data \
    && chown aegis:aegis /app/data

ENV PYTHONPATH=/app \
    AEGIS_DB_PATH=/app/data/aegis.sqlite3 \
    AEGIS_CONTROLS_PATH=/app/controls/controls.yaml \
    AEGIS_EXCEPTIONS_PATH=/app/policy/exceptions.yaml \
    AEGIS_COOKIE_SECURE=1

USER aegis

EXPOSE 8000
VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/login', timeout=2)"]

CMD ["python", "-m", "aegis", "serve", "--host", "0.0.0.0", "--port", "8000"]
