# syntax=docker/dockerfile:1.7

# Two runnable targets share one build context but no writable app files.
# Build both with compose.yaml; a bare `docker build .` selects the last stage
# (gateway), so use `--target python` or `--target node` if building manually.

FROM python:3.13-slim-bookworm AS python

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid appuser --create-home appuser \
    && install -d -o appuser -g appuser /data

COPY requirements-agent.txt constraints-py313.txt ./
RUN python -m pip install --no-cache-dir --disable-pip-version-check \
        -r requirements-agent.txt -c constraints-py313.txt

COPY --chown=appuser:appuser python ./python

USER appuser
ENV TRACEPILOT_PROVIDER=offline \
    TRACEPILOT_DB_PATH=/data/tracepilot.db \
    LANGSMITH_TRACING=false \
    LANGCHAIN_TRACING_V2=false
EXPOSE 8001

HEALTHCHECK --interval=10s --timeout=5s --start-period=15s --retries=6 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/health', timeout=3).read()"]

CMD ["python", "-m", "uvicorn", "tracepilot_agent.service:app", "--app-dir", "/app/python", "--host", "0.0.0.0", "--port", "8001"]


FROM node:24-bookworm-slim AS node

ENV NODE_ENV=production
WORKDIR /app

RUN groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid appuser --create-home appuser \
    && install -d -o appuser -g appuser /data

COPY --chown=appuser:appuser src ./src
COPY --chown=appuser:appuser public ./public
COPY --chown=appuser:appuser package.json ./

USER appuser
ENV HOST=0.0.0.0 \
    PORT=3000 \
    TRACEPILOT_PYTHON_URL=http://backend:8001 \
    CASE_STORE_PATH=/data/node-cases.json
EXPOSE 3000

HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=6 \
    CMD ["node", "-e", "fetch('http://127.0.0.1:3000/api/python/health').then(r=>r.json()).then(j=>process.exit(j.available?0:1)).catch(()=>process.exit(1))"]

CMD ["node", "src/server.mjs"]
