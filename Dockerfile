# License-safe pure Python application & sandboxed worker image (zero AGPL dependencies)
FROM python:3.11-slim

ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple

# 禁止.pyc缓存 日志实时输出 pip不留安装包缓存
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 

# 为沙箱 PDF 解析创建无特权运行用户（UID 10001）防止攻击
RUN groupadd -g 10001 appgroup && \
    useradd -u 10001 -g appgroup -m -s /usr/sbin/nologin appuser
# 后面的命令都默认在这文件夹中
WORKDIR /opt/elec-manual-rag

# 先拷贝声明文件 不先拷app/代码 下面命中缓存跳过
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
COPY preview_renderer ./preview_renderer
COPY cloud_gateway ./cloud_gateway
# 把本项目注册成可import的包 建好上传目录和缓存目录 交给普通用户
RUN pip install --no-deps --no-build-isolation . && \
    mkdir -p /data/uploads /tmp/app && \
    chown -R appuser:appgroup /opt/elec-manual-rag /data /tmp/app
# 切换普通用户
USER 10001:10001
# 8000 和9090端口 8999主业务 9090监控指标
EXPOSE 8000 9090

# 默认入口点在8000端口运行FastAPI，同时在9090端口上运行独立的内部Prometheus指标服务器
CMD ["sh", "-c", "uvicorn app.metrics_server:metrics_app --host 0.0.0.0 --port ${METRICS_PORT:-9090} --workers 1 & exec uvicorn app.main:app --host 0.0.0.0 --port ${APP_PORT:-8000} --workers ${UVICORN_WORKERS:-2}"]
