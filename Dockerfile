# License-safe pure Python application & sandboxed worker image (zero AGPL dependencies)
FROM python:3.11-slim

ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Create unprivileged runtime user (UID 10001) for sandboxed PDF parsing
RUN groupadd -g 10001 appgroup && \
    useradd -u 10001 -g appgroup -m -s /usr/sbin/nologin appuser

WORKDIR /opt/elec-manual-rag

# Install Python dependencies BEFORE copying app code so code edits rebuild in < 1s!
COPY pyproject.toml README.md ./
RUN pip install --upgrade pip -i "${PIP_INDEX_URL}" && \
    pip install -i "${PIP_INDEX_URL}" \
      "fastapi>=0.115.0,<1.0.0" \
      "uvicorn[standard]>=0.32.0,<1.0.0" \
      "python-multipart>=0.0.12" \
      "pydantic>=2.9.0,<3.0.0" \
      "pydantic-settings>=2.6.0,<3.0.0" \
      "httpx>=0.27.0,<1.0.0" \
      "PyJWT>=2.9.0,<3.0.0" \
      "argon2-cffi>=23.1.0" \
      "cryptography>=43.0.0" \
      "psycopg[binary,pool]>=3.2.0,<4.0.0" \
      "qdrant-client>=1.12.0,<2.0.0" \
      "pdfplumber>=0.11.4" \
      "pypdfium2>=4.30.0" \
      "prometheus-client>=0.21.0"

COPY app ./app
COPY eval ./eval
COPY scripts ./scripts

RUN pip install --no-deps --no-build-isolation . && \
    mkdir -p /data/uploads /tmp/app && \
    chown -R appuser:appgroup /opt/elec-manual-rag /data /tmp/app

USER 10001:10001

EXPOSE 8000 9090

# Default entrypoint runs FastAPI on 8000 + isolated internal Prometheus metrics server on 9090
CMD ["sh", "-c", "uvicorn app.metrics_server:metrics_app --host 0.0.0.0 --port ${METRICS_PORT:-9090} --workers 1 & exec uvicorn app.main:app --host 0.0.0.0 --port ${APP_PORT:-8000} --workers ${UVICORN_WORKERS:-2}"]
