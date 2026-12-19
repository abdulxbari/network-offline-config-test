# syntax=docker/dockerfile:1
# ABH2 Offline Network Test Tool: production image (API + built front end on one HTTPS port).

# ---- front end ---------------------------------------------------------------
FROM node:20.20.2-bookworm-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
# npm ci skips platform-specific native packages (TypeScript 7, rolldown) when the lockfile was made on macOS;
# npm install keeps the locked versions and adds the right native build for this platform.
RUN npm install --no-audit --no-fund --no-save
COPY frontend/ ./
RUN npm run build

# ---- API ---------------------------------------------------------------------
FROM python:3.12-slim-bookworm AS app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
# Pango and fonts for PDF reports; openssl to create a self-signed certificate on first start; tini as PID 1.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b fontconfig openssl tini \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN pip install --no-cache-dir uv==0.13.15
COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY backend/ ./
RUN uv sync --frozen --no-dev && pip uninstall -y uv
COPY --from=web /web/dist /app/frontend-dist
COPY deploy/docker-entrypoint.sh /app/docker-entrypoint.sh

ENV PATH="/app/.venv/bin:$PATH" \
    ABH2_ENV=production \
    ABH2_COOKIE_SECURE=true \
    ABH2_DATA_DIR=/data \
    ABH2_FRONTEND_DIST=/app/frontend-dist \
    ABH2_SYNC_CATALOG_ON_START=false \
    XDG_CACHE_HOME=/tmp/cache

RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin abh2 \
 && mkdir -p /data /certs && chown abh2:abh2 /data && chmod 0755 /app/docker-entrypoint.sh
USER abh2
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD python -c "import ssl,urllib.request; urllib.request.urlopen('https://127.0.0.1:8443/api/health', context=ssl._create_unverified_context(), timeout=4)" || exit 1
ENTRYPOINT ["tini", "--", "/app/docker-entrypoint.sh"]
