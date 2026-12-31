# syntax=docker/dockerfile:1
# One image for the web server, the worker and the command line.
#
# Behind a proxy that inspects TLS:  docker build --secret id=ca,src=/path/to/ca.pem --build-arg HTTPS_PROXY=... .
# The certificate is used during the build only and does not end up in the image.

FROM node:22-alpine AS interface
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN --mount=type=secret,id=ca,mode=0444,required=false sh -c 'if [ -f /run/secrets/ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/ca; fi; npm ci --ignore-scripts --no-audit --no-fund'
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim-trixie AS packages
WORKDIR /src
COPY backend/requirements.lock ./
RUN --mount=type=secret,id=ca,mode=0444,required=false sh -c 'if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; python -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements.lock'

FROM python:3.13-slim-trixie
LABEL org.opencontainers.image.title="Soor" org.opencontainers.image.description="Firewall configuration audit platform"
# Pango and the HarfBuzz subsetter: Arabic shaping and small PDF files
RUN --mount=type=secret,id=ca,mode=0444,required=false sh -c 'set -e; if [ -f /run/secrets/ca ]; then ca="-o Acquire::https::CAInfo=/run/secrets/ca"; fi; \
    sed -i "s|http://deb.debian.org|https://deb.debian.org|" /etc/apt/sources.list.d/debian.sources; \
    apt-get $ca update -q; apt-get $ca install -qy --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0; \
    rm -rf /var/lib/apt/lists/*; \
    useradd --uid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin soor; install -d -o soor -g soor -m 0700 /data'
COPY --from=packages /opt/venv /opt/venv
COPY backend/alembic.ini /app/
COPY backend/migrations /app/migrations
COPY backend/fwaudit /app/fwaudit
COPY backend/app /app/app
COPY --from=interface /src/dist /app/static
ENV PATH=/opt/venv/bin:$PATH PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp XDG_CACHE_HOME=/tmp/cache \
    FWA_ENV=production FWA_STATIC_DIR=/app/static FWA_DATA_DIR=/data
WORKDIR /app
RUN python -m compileall -q /app/fwaudit /app/app
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=4 CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://localhost:8000/api/health', timeout=4)"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2", "--no-server-header", "--no-access-log"]
