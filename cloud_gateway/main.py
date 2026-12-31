"""Standalone FastAPI microservice: `cloud-llm-gateway` (port 8400).

Connects to PostgreSQL strictly via least-privilege `gateway_ro` role:
- SELECT ONLY on `v_doc_cloud_policy`, `v_parent_cloud_hashes`, `cloud_blocked_terms`
- SELECT + INSERT ONLY on `cloud_egress_audit` (plaintext-free, Append-Only)
- ZERO access to `documents`, `parent_chunks`, `child_chunks`, `messages`, or `users`.
"""

from __future__ import annotations

import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Tuple

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from cloud_gateway.policy import (
    AuditRecord,
    BlockedTermRule,
    CloudGatewayPolicyEngine,
    GatewayPolicyError,
    build_gateway_messages,
    compute_prompt_hash,
)
from cloud_gateway.upstream import UpstreamLLMClient

try:
    from psycopg.rows import dict_row
    from psycopg_pool import AsyncConnectionPool

    HAS_PSYCOPG = True
except ImportError:  # pragma: no cover
    HAS_PSYCOPG = False
    AsyncConnectionPool = Any  # type: ignore[misc,assignment]

    def dict_row(*args: Any, **kwargs: Any) -> Any:  # type: ignore[misc]
        return None


logger = logging.getLogger("cloud_llm_gateway")


class GatewaySettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # PG least-privilege connection (`gateway_ro`)
    postgres_host: str = "postgres"
    postgres_port: int = 5432
    postgres_db: str = "elec_rag"
    gateway_pg_user: str = "gateway_ro"
    gateway_pg_password: str = "CHANGE_ME_STRONG_GATEWAY_RO_PASSWORD"

    # Internal shared secret between rag-app and cloud-llm-gateway
    cloud_gateway_shared_secret: str = "DEV_ONLY_REPLACE_GATEWAY_SHARED_SECRET"

    # Unified OpenAI-compatible upstream (external_api | self_hosted_sglang)
    cloud_provider_mode: str = "external_api"
    cloud_api_base_url: str = "https://api.deepseek.com/v1"
    cloud_api_key: str = ""
    cloud_model_name: str = "deepseek-chat"
    cloud_extra_body_json: str = "{}"
    cloud_allowed_upstream_hosts: str = "api.deepseek.com,dashscope.aliyuncs.com,sglang,100.*,host.docker.internal,localhost,127.0.0.1"
    cloud_upstream_timeout_sec: float = 20.0

    # Policy & daily quotas
    cloud_allowed_roles: str = "field_engineer,rd_engineer,doc_admin,super_admin"
    cloud_user_daily_quota: int = 30
    cloud_global_daily_quota: int = 300

    # Optional dedicated external API upstream for automatic L1 failover (e.g. DeepSeek API)
    # when primary GPU / SGLang is offline. Leaves rag-app zero-public-egress intact!
    fallback_max_sensitivity: str = "L1_PUBLIC"
    fallback_cloud_api_base_url: str = ""
    fallback_cloud_api_key: str = ""
    fallback_cloud_model_name: str = "deepseek-chat"
    fallback_cloud_extra_body_json: str = "{}"

    @property
    def pg_dsn(self) -> str:
        return (
            f"postgresql://{self.gateway_pg_user}:{self.gateway_pg_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def extra_body_dict(self) -> Dict[str, Any]:
        try:
            parsed = json.loads(self.cloud_extra_body_json or "{}")
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    @property
    def allowed_upstream_host_list(self) -> List[str]:
        return [h.strip() for h in self.cloud_allowed_upstream_hosts.split(",") if h.strip()]

    @property
    def allowed_role_set(self) -> set[str]:
        return {r.strip().lower() for r in self.cloud_allowed_roles.split(",") if r.strip()}


class PostgresGatewayStore:
    """Least-privilege PG repository bound to `gateway_ro`."""

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self.pool: Optional[AsyncConnectionPool] = None

    async def open(self) -> None:
        if not HAS_PSYCOPG:
            raise RuntimeError("psycopg[pool] is required for cloud-llm-gateway.")
        self.pool = AsyncConnectionPool(
            conninfo=self.dsn,
            min_size=1,
            max_size=8,
            kwargs={"row_factory": dict_row, "autocommit": False},
            open=False,
        )
        await self.pool.open(wait=True)

    async def close(self) -> None:
        if self.pool is not None:
            await self.pool.close()
            self.pool = None

    async def ping(self) -> bool:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
                return (await cur.fetchone()) is not None

    async def get_doc_policies(self, doc_ids: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        if not doc_ids:
            return {}
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT doc_id, doc_family_id, sensitivity, allow_cloud_egress, is_active, status
                    FROM v_doc_cloud_policy
                    WHERE doc_id = ANY(%s::TEXT[])
                    """,
                    (list(doc_ids),),
                )
                return {r["doc_id"]: dict(r) for r in await cur.fetchall()}

    async def get_parent_hashes(self, parent_ids: Sequence[str]) -> Dict[str, Dict[str, str]]:
        if not parent_ids:
            return {}
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT parent_id, doc_id, content_hash
                    FROM v_parent_cloud_hashes
                    WHERE parent_id = ANY(%s::TEXT[])
                    """,
                    (list(parent_ids),),
                )
                return {
                    r["parent_id"]: {"doc_id": r["doc_id"], "content_hash": r["content_hash"]}
                    for r in await cur.fetchall()
                }

    async def list_active_blocked_terms(self) -> List[BlockedTermRule]:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT term_id, pattern, is_regex, category
                    FROM cloud_blocked_terms
                    WHERE is_active = TRUE
                    """
                )
                return [
                    BlockedTermRule(
                        term_id=r["term_id"],
                        pattern=r["pattern"],
                        is_regex=bool(r["is_regex"]),
                        category=r["category"],
                    )
                    for r in await cur.fetchall()
                ]

    async def count_daily_allows(self, user_id: str, since_utc: datetime) -> Tuple[int, int]:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT
                        COUNT(*) FILTER (WHERE user_id = %s) AS user_cnt,
                        COUNT(*) AS global_cnt
                    FROM cloud_egress_audit
                    WHERE gateway_decision = 'ALLOW'
                      AND created_at >= %s
                    """,
                    (user_id, since_utc),
                )
                row = await cur.fetchone()
                if not row:
                    return 0, 0
                return int(row["user_cnt"] or 0), int(row["global_cnt"] or 0)

    async def insert_audit_record(self, rec: AuditRecord) -> None:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO cloud_egress_audit (
                        audit_id, trace_id, user_id, provider_mode, model,
                        prompt_hash, prompt_len, doc_ids, parent_ids,
                        cloud_consent, gateway_decision, deny_detail,
                        upstream_status, latency_ms
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        rec.audit_id,
                        rec.trace_id,
                        rec.user_id,
                        rec.provider_mode,
                        rec.model,
                        rec.prompt_hash,
                        rec.prompt_len,
                        rec.doc_ids,
                        rec.parent_ids,
                        rec.cloud_consent,
                        rec.gateway_decision,
                        rec.deny_detail,
                        rec.upstream_status,
                        rec.latency_ms,
                    ),
                )
            await conn.commit()


def create_gateway_app(
    *,
    settings: Optional[GatewaySettings] = None,
    store: Optional[Any] = None,
    upstream: Optional[Any] = None,
) -> FastAPI:
    cfg = settings or GatewaySettings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        active_store = store or PostgresGatewayStore(cfg.pg_dsn)
        active_upstream = upstream or UpstreamLLMClient(
            provider_mode=cfg.cloud_provider_mode,
            base_url=cfg.cloud_api_base_url,
            api_key=cfg.cloud_api_key,
            model_name=cfg.cloud_model_name,
            allowed_hosts=cfg.allowed_upstream_host_list,
            extra_body=cfg.extra_body_dict,
            timeout_sec=cfg.cloud_upstream_timeout_sec,
        )
        if store is None:
            await active_store.open()

        app.state.settings = cfg
        app.state.store = active_store
        app.state.upstream = active_upstream

        fallback_upstream = None
        if (cfg.fallback_cloud_api_base_url or "").strip():
            try:
                fb_extra = json.loads(cfg.fallback_cloud_extra_body_json or "{}")
                if not isinstance(fb_extra, dict):
                    fb_extra = {}
            except Exception:
                fb_extra = {}
            fallback_upstream = UpstreamLLMClient(
                provider_mode="external_api_fallback",
                base_url=cfg.fallback_cloud_api_base_url,
                api_key=cfg.fallback_cloud_api_key,
                model_name=cfg.fallback_cloud_model_name,
                allowed_hosts=cfg.allowed_upstream_host_list,
                extra_body=fb_extra,
                timeout_sec=cfg.cloud_upstream_timeout_sec,
            )
        app.state.fallback_upstream = fallback_upstream

        app.state.policy = CloudGatewayPolicyEngine(
            store=active_store,
            allowed_roles=cfg.allowed_role_set,
            user_daily_quota=cfg.cloud_user_daily_quota,
            global_daily_quota=cfg.cloud_global_daily_quota,
            provider_mode=cfg.cloud_provider_mode,
            model_name=cfg.cloud_model_name,
        )
        logger.info(
            "cloud-llm-gateway started (mode=%s, model=%s, fallback_api=%s)",
            cfg.cloud_provider_mode,
            cfg.cloud_model_name,
            bool(fallback_upstream),
        )
        yield
        if fallback_upstream is not None:
            await fallback_upstream.close()
        if upstream is None:
            await active_upstream.close()
        if store is None:
            await active_store.close()

    gw_app = FastAPI(
        title="Elec-Manual RAG Isolated Cloud/SGLang LLM Gateway",
        version="2.4.0",
        lifespan=lifespan,
    )

    @gw_app.get("/health")
    async def health():
        pg_ok = False
        try:
            pg_ok = await gw_app.state.store.ping()
        except Exception:
            pg_ok = False
        upstream_info = await gw_app.state.upstream.probe_health()
        return {
            "status": "ok" if pg_ok else "degraded",
            "pg_connected": pg_ok,
            "provider_mode": cfg.cloud_provider_mode,
            "model": cfg.cloud_model_name,
            "upstream": upstream_info,
        }

    @gw_app.post("/v1/react/step")
    async def react_step(
        request: Request,
        authorization: Optional[str] = Header(default=None),
    ):
        expected_secret = (cfg.cloud_gateway_shared_secret or "").strip()
        if expected_secret:
            expected_hdr = f"Bearer {expected_secret}"
            if (authorization or "").strip() != expected_hdr:
                return JSONResponse(
                    status_code=401,
                    content={"status": "unauthorized", "decision": "DENY_AUTH", "message": "Invalid gateway token."},
                )

        try:
            raw_body = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"status": "invalid_json", "decision": "DENY_SCHEMA", "message": "Invalid JSON body."},
            )

        policy: CloudGatewayPolicyEngine = gw_app.state.policy
        try:
            req = await policy.check_raw_payload_and_parse(raw_body)
            doc_ids, parent_ids = await policy.enforce_gates(req)
        except GatewayPolicyError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "status": "denied",
                    "decision": exc.decision,
                    "detail": exc.detail,
                    "message": exc.message,
                },
            )
        except ValidationError as exc:
            return JSONResponse(
                status_code=422,
                content={
                    "status": "invalid_schema",
                    "decision": "DENY_SCHEMA",
                    "detail": str(exc.errors()[:3]),
                },
            )

        messages, tools = build_gateway_messages(req)
        up_res = await gw_app.state.upstream.complete_step(
            messages=messages,
            tools=tools,
            max_tokens=1024,
            temperature=0.0,
        )

        # 100% plaintext-free audit record for every allowed/upstream attempt
        await gw_app.state.store.insert_audit_record(
            AuditRecord(
                trace_id=req.trace_id,
                user_id=req.user_id,
                provider_mode=cfg.cloud_provider_mode,
                model=cfg.cloud_model_name,
                prompt_hash=compute_prompt_hash(req.user_query),
                prompt_len=len(req.user_query),
                doc_ids=doc_ids,
                parent_ids=parent_ids,
                cloud_consent=req.cloud_consent,
                gateway_decision=up_res.decision,
                deny_detail=up_res.error_detail,
                upstream_status=up_res.upstream_status,
                latency_ms=up_res.latency_ms,
            )
        )

        if up_res.status != "ok":
            return JSONResponse(
                status_code=502 if up_res.status == "upstream_error" else 200,
                content={
                    "status": up_res.status,
                    "decision": up_res.decision,
                    "detail": up_res.error_detail,
                    "provider_mode": cfg.cloud_provider_mode,
                    "model": cfg.cloud_model_name,
                    "content": "",
                    "tool_calls": [],
                    "usage": {
                        "prompt_tokens": up_res.prompt_tokens,
                        "completion_tokens": up_res.completion_tokens,
                    },
                },
            )

        return {
            "status": "ok",
            "decision": "ALLOW",
            "provider_mode": cfg.cloud_provider_mode,
            "model": cfg.cloud_model_name,
            "content": up_res.content,
            "tool_calls": [
                {
                    "call_id": tc.call_id,
                    "tool_name": tc.tool_name,
                    "tool_args": tc.tool_args,
                }
                for tc in up_res.tool_calls
            ],
            "usage": {
                "prompt_tokens": up_res.prompt_tokens,
                "completion_tokens": up_res.completion_tokens,
            },
        }

    @gw_app.post("/v1/fallback/chat")
    async def fallback_chat(
        request: Request,
        authorization: Optional[str] = Header(default=None),
    ):
        """Automatic sensitivity-gated failover endpoint (e.g. DeepSeek API) when primary GPU is down.

        Enforces the exact same least-privilege policy view, SHA-256 `content_hash` anti-tamper check,
        internal sensitive dictionary blocking, and plaintext-free audit log (tagged `ALLOW_AUTO_FALLBACK`).
        """
        expected_secret = (cfg.cloud_gateway_shared_secret or "").strip()
        if expected_secret and (authorization or "").strip() != f"Bearer {expected_secret}":
            return JSONResponse(
                status_code=401,
                content={"status": "unauthorized", "decision": "DENY_AUTH", "message": "Invalid gateway token."},
            )

        fb_upstream = getattr(gw_app.state, "fallback_upstream", None)
        if fb_upstream is None:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "unconfigured",
                    "decision": "FALLBACK_UNCONFIGURED",
                    "message": "No FALLBACK_CLOUD_API_BASE_URL configured on gateway.",
                },
            )

        try:
            raw_body = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"status": "invalid_json", "decision": "DENY_SCHEMA", "message": "Invalid JSON body."},
            )

        # Force synthesize phase and mark auto-fallback sensitivity cap check
        policy: CloudGatewayPolicyEngine = gw_app.state.policy
        try:
            req = await policy.check_raw_payload_and_parse(raw_body)
            doc_ids, parent_ids = await policy.enforce_gates(req)
        except GatewayPolicyError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "status": "denied",
                    "decision": exc.decision,
                    "detail": exc.detail,
                    "message": exc.message,
                },
            )
        except ValidationError as exc:
            return JSONResponse(
                status_code=422,
                content={"status": "invalid_schema", "decision": "DENY_SCHEMA", "detail": str(exc.errors()[:3])},
            )

        # Enforce configurable fallback sensitivity ceiling (default L1_PUBLIC; L3/L4 NEVER allowed)
        fb_rank_map = {"L1_PUBLIC": 1, "L2_INTERNAL": 2}
        allowed_max_rank = fb_rank_map.get((cfg.fallback_max_sensitivity or "L1_PUBLIC").upper(), 1)
        if doc_ids:
            pol_map = await gw_app.state.store.get_doc_policies(doc_ids)
            for did in doc_ids:
                sens = str((pol_map.get(did) or {}).get("sensitivity") or "L4_RESTRICTED").upper()
                if fb_rank_map.get(sens, 99) > allowed_max_rank:
                    await gw_app.state.store.insert_audit_record(
                        AuditRecord(
                            trace_id=req.trace_id,
                            user_id=req.user_id,
                            provider_mode="external_api_fallback",
                            model=fb_upstream.model_name,
                            prompt_hash=compute_prompt_hash(req.user_query),
                            prompt_len=len(req.user_query),
                            doc_ids=doc_ids,
                            parent_ids=parent_ids,
                            cloud_consent=req.cloud_consent,
                            gateway_decision="DENY_FALLBACK_SENSITIVITY",
                            deny_detail=f"doc_sens={sens}>max={cfg.fallback_max_sensitivity}",
                        )
                    )
                    return JSONResponse(
                        status_code=403,
                        content={
                            "status": "denied",
                            "decision": "DENY_FALLBACK_SENSITIVITY",
                            "message": f"安全网关拒绝兜底外发：文档密级 {sens} 超出容灾上限。",
                        },
                    )

        messages, _ = build_gateway_messages(req.model_copy(update={"phase": "synthesize"}))
        up_res = await fb_upstream.complete_step(messages=messages, tools=[], max_tokens=1024, temperature=0.0)

        audit_decision = "ALLOW_AUTO_FALLBACK" if up_res.status == "ok" else up_res.decision
        await gw_app.state.store.insert_audit_record(
            AuditRecord(
                trace_id=req.trace_id,
                user_id=req.user_id,
                provider_mode="external_api_fallback",
                model=fb_upstream.model_name,
                prompt_hash=compute_prompt_hash(req.user_query),
                prompt_len=len(req.user_query),
                doc_ids=doc_ids,
                parent_ids=parent_ids,
                cloud_consent=req.cloud_consent,
                gateway_decision=audit_decision,
                deny_detail=up_res.error_detail,
                upstream_status=up_res.upstream_status,
                latency_ms=up_res.latency_ms,
            )
        )

        if up_res.status != "ok" or not up_res.content:
            return JSONResponse(
                status_code=502,
                content={
                    "status": "upstream_error",
                    "decision": up_res.decision,
                    "detail": up_res.error_detail,
                    "content": "",
                },
            )

        return {
            "status": "ok",
            "decision": "ALLOW_AUTO_FALLBACK",
            "provider_mode": "external_api_fallback",
            "model": fb_upstream.model_name,
            "content": up_res.content,
            "usage": {
                "prompt_tokens": up_res.prompt_tokens,
                "completion_tokens": up_res.completion_tokens,
            },
        }

    return gw_app


# Default ASGI app for `uvicorn cloud_gateway.main:app --host 0.0.0.0 --port 8400`
app = create_gateway_app()
