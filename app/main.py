"""FastAPI 主应用入口：单端口 API v1 + 静态 Web 界面 + 生命周期连接。"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api import routes_admin, routes_auth, routes_chat, routes_docs, routes_eval, routes_preview, routes_users
from app.core.auth import AuthError, JWTManager, LoginRateLimiter
from app.core.config import get_settings
from app.core.metrics import SECURITY_BLOCKS_TOTAL, configure_logging
from app.core.security import FieldCipher, OutboundGuard, OutboundSecurityError
from app.generation.llm_client import LocalLLMClient
from app.generation.orchestrator import RagOrchestrator
from app.generation.react_orchestrator import CloudGatewayClient
from app.preview.service import PreviewBaseImageLRU, PreviewRendererClient, PreviewTokenManager
from app.retrieval.hybrid_retriever import HybridRetriever
from app.retrieval.model_client import ModelServiceClient
from app.storage.postgres import PostgresRepository
from app.storage.qdrant_store import QdrantHybridStore

logger = logging.getLogger(__name__)
WEB_DIR = Path(__file__).parent / "web"


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    configure_logging()

    guard = OutboundGuard.from_settings(settings)
    cipher = FieldCipher.from_settings(settings)
    pg = PostgresRepository(settings, cipher)
    qdrant = QdrantHybridStore(settings, guard)
    model_client = ModelServiceClient(settings, guard)
    llm = LocalLLMClient(settings, guard)

    await pg.open()
    try:
        await pg.bootstrap_schema_and_partitions()
    except Exception as exc:
        logger.warning("Schema owner bootstrap skipped or deferred (expected if app_rw only): %s", exc)

    if settings.app_env.lower() == "production" and await pg.has_active_super_admin():
        await pg.close()
        raise RuntimeError(
            "FATAL: Active super_admin account detected while APP_ENV=production. "
            "Three-officer separation prohibits super_admin in production."
        )

    await qdrant.open()
    await qdrant.ensure_collection_and_alias(settings.qdrant_prod_alias)
    await qdrant.ensure_collection_and_alias(settings.qdrant_baseline_alias)

    llm = LocalLLMClient(settings, guard)
    backup_llm = None
    if (settings.llm_backup_base_url or "").strip() and (settings.llm_backup_model_name or "").strip():
        try:
            backup_llm = LocalLLMClient(
                settings,
                guard,
                provider=settings.llm_backup_provider,
                base_url=settings.llm_backup_base_url,
                api_key=settings.llm_backup_api_key,
                model_name=settings.llm_backup_model_name,
            )
            logger.info("Backup local LLM configured: %s (%s)", settings.llm_backup_model_name, settings.llm_backup_base_url)
        except Exception as exc:
            logger.warning("Skipping invalid LLM_BACKUP_* config: %s", exc)

    retriever = HybridRetriever(settings, pg, qdrant, model_client)
    gateway_client = (
        CloudGatewayClient(settings, guard) if (settings.cloud_gateway_url or "").strip() else None
    )
    orchestrator = RagOrchestrator(
        settings,
        pg,
        retriever,
        llm,
        cipher,
        gateway_client=gateway_client,
        backup_llm=backup_llm,
    )

    app.state.settings = settings
    app.state.guard = guard
    app.state.cipher = cipher
    app.state.jwt_manager = JWTManager.from_settings(settings)
    app.state.login_limiter = LoginRateLimiter()
    app.state.pg = pg
    app.state.qdrant = qdrant
    app.state.model_client = model_client
    app.state.llm = llm
    app.state.gateway_client = gateway_client
    app.state.retriever = retriever
    app.state.orchestrator = orchestrator
    app.state.preview_token_mgr = PreviewTokenManager.from_settings(settings)
    app.state.preview_lru = PreviewBaseImageLRU(
        max_pages=settings.preview_lru_max_pages,
        max_bytes=settings.preview_lru_max_bytes,
        ttl_sec=settings.preview_lru_ttl_sec,
    )
    preview_client = PreviewRendererClient(settings, guard)
    app.state.preview_client = preview_client

    logger.info("Elec-Manual RAG API started (profile=%s)", settings.hardware_profile)
    yield

    await preview_client.close()
    if gateway_client is not None:
        await gateway_client.close()
    if backup_llm is not None:
        await backup_llm.close()
    await llm.close()
    await model_client.close()
    await qdrant.close()
    await pg.close()


app = FastAPI(
    title="企业内网电气设备说明书 RAG 系统",
    version="1.0.0",
    lifespan=lifespan,
)


@app.exception_handler(AuthError)
async def auth_error_handler(_: Request, exc: AuthError):
    if exc.status_code == 403:
        SECURITY_BLOCKS_TOTAL.labels(reason=exc.code).inc()
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message}},
    )


@app.exception_handler(OutboundSecurityError)
async def outbound_error_handler(_: Request, exc: OutboundSecurityError):
    SECURITY_BLOCKS_TOTAL.labels(reason="OUTBOUND_BLOCKED").inc()
    return JSONResponse(
        status_code=403,
        content={"error": {"code": "OUTBOUND_BLOCKED", "message": str(exc)}},
    )


# Mount unified /api/v1 routers
API_PREFIX = "/api/v1"
app.include_router(routes_auth.router, prefix=API_PREFIX)
app.include_router(routes_users.router, prefix=API_PREFIX)
app.include_router(routes_docs.router, prefix=API_PREFIX)
app.include_router(routes_preview.router, prefix=API_PREFIX)
app.include_router(routes_eval.router, prefix=API_PREFIX)
app.include_router(routes_chat.router, prefix=API_PREFIX)
app.include_router(routes_admin.router, prefix=API_PREFIX)

# Serve unified Web UI on the same port 8000
if WEB_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def serve_index():
        return FileResponse(str(WEB_DIR / "index.html"))
