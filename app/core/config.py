"""Strongly typed application settings, hardware profiles, and security constants."""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from typing import Dict, List, Optional, Set, Tuple
from uuid import UUID

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Dedicated namespace UUID for deterministic Qdrant point IDs (never NAMESPACE_DNS).
ELEC_RAG_NAMESPACE = UUID("6f4a8c2e-9b3d-4e7a-a1c5-8d2f0e9b4a71")

# Tokenizer version stored alongside documents/collections to detect reindex requirements.
TOKENIZER_VERSION = "elec_v1"


class SensitivityLevel(StrEnum):
    L1_PUBLIC = "L1_PUBLIC"
    L2_INTERNAL = "L2_INTERNAL"
    L3_CONFIDENTIAL = "L3_CONFIDENTIAL"
    L4_RESTRICTED = "L4_RESTRICTED"


SENSITIVITY_RANK: Dict[SensitivityLevel, int] = {
    SensitivityLevel.L1_PUBLIC: 1,
    SensitivityLevel.L2_INTERNAL: 2,
    SensitivityLevel.L3_CONFIDENTIAL: 3,
    SensitivityLevel.L4_RESTRICTED: 4,
}

ENCRYPTED_SENSITIVITIES: Set[SensitivityLevel] = {
    SensitivityLevel.L3_CONFIDENTIAL,
    SensitivityLevel.L4_RESTRICTED,
}


class UserRole(StrEnum):
    GUEST_VIEWER = "guest_viewer"
    FIELD_ENGINEER = "field_engineer"
    RD_ENGINEER = "rd_engineer"
    DOC_ADMIN = "doc_admin"
    SYS_ADMIN = "sys_admin"
    SEC_ADMIN = "sec_admin"
    AUDITOR = "auditor"
    SUPER_ADMIN = "super_admin"


# Single Source of Truth for role -> default visible sensitivity levels.
# L4_RESTRICTED is NEVER granted by default to any role; it always requires explicit dual-approved grants.
ROLE_DEFAULT_SENSITIVITIES: Dict[UserRole, Tuple[SensitivityLevel, ...]] = {
    UserRole.GUEST_VIEWER: (SensitivityLevel.L1_PUBLIC,),
    UserRole.FIELD_ENGINEER: (SensitivityLevel.L1_PUBLIC, SensitivityLevel.L2_INTERNAL),
    UserRole.RD_ENGINEER: (
        SensitivityLevel.L1_PUBLIC,
        SensitivityLevel.L2_INTERNAL,
        SensitivityLevel.L3_CONFIDENTIAL,
    ),
    UserRole.DOC_ADMIN: (
        SensitivityLevel.L1_PUBLIC,
        SensitivityLevel.L2_INTERNAL,
        SensitivityLevel.L3_CONFIDENTIAL,
    ),
    UserRole.SYS_ADMIN: (SensitivityLevel.L1_PUBLIC,),
    UserRole.SEC_ADMIN: (SensitivityLevel.L1_PUBLIC,),
    UserRole.AUDITOR: (),  # Read-only audit role; strictly barred from business content retrieval.
    UserRole.SUPER_ADMIN: (
        SensitivityLevel.L1_PUBLIC,
        SensitivityLevel.L2_INTERNAL,
        SensitivityLevel.L3_CONFIDENTIAL,
    ),
}

HIGH_SENSITIVITY_ROLES: Set[UserRole] = {
    UserRole.RD_ENGINEER,
    UserRole.DOC_ADMIN,
    UserRole.SYS_ADMIN,
    UserRole.SEC_ADMIN,
    UserRole.AUDITOR,
    UserRole.SUPER_ADMIN,
}


def parse_versioned_secrets(raw: str) -> Dict[str, str]:
    """Parse 'k1:secret1,k2:secret2' into an ordered dict (first entry is active)."""
    result: Dict[str, str] = {}
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" not in item:
            raise ValueError("Versioned secret entry must use '<key_id>:<secret>' format.")
        kid, secret = item.split(":", 1)
        kid = kid.strip()
        secret = secret.strip()
        if not kid or len(secret) < 16:
            raise ValueError(f"Secret for key '{kid}' must be at least 16 characters.")
        result[kid] = secret
    if not result:
        raise ValueError("At least one versioned secret key must be configured.")
    return result


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Profile & Runtime
    hardware_profile: str = Field(default="demo_3060")  # demo_3060 | prod_a10
    app_env: str = Field(default="development")
    app_host: str = Field(default="0.0.0.0")
    app_port: int = Field(default=8000)
    metrics_port: int = Field(default=9090)
    uvicorn_workers: int = Field(default=2)

    # Auth & Cryptography
    jwt_secret_keys: str = Field(
        default="k1:DEV_ONLY_REPLACE_WITH_AT_LEAST_32_CHARS_RANDOM_KEY_2026"
    )
    jwt_algorithm: str = Field(default="HS256")
    jwt_expire_minutes: int = Field(default=120)
    cookie_secure: bool = Field(default=False)
    enable_csrf_check: bool = Field(default=True)
    max_login_failures: int = Field(default=5)
    login_lockout_minutes: int = Field(default=15)
    trace_enc_keys: str = Field(
        default="v1:DEV_ONLY_REPLACE_WITH_STRONG_FIELD_ENCRYPTION_SECRET_2026"
    )
    preview_token_secret_keys: str = Field(
        default="pk1:DEV_ONLY_REPLACE_WITH_SEPARATE_PREVIEW_TOKEN_SECRET_2026"
    )
    trusted_proxy_ips: str = Field(default="127.0.0.1,::1")
    allow_seed_demo_users: bool = Field(default=True)

    # Offline & Outbound Guard
    hf_hub_offline: int = Field(default=1)
    transformers_offline: int = Field(default=1)
    outbound_allowed_hosts: str = Field(
        default="qdrant,postgres,model-service,preview-renderer,cloud-llm-gateway,sglang,localhost,127.0.0.1,host.docker.internal"
    )
    allow_host_docker_internal: bool = Field(default=True)

    # PostgreSQL (application uses non-owner app_rw role so REVOKE on audit logs holds)
    postgres_host: str = Field(default="postgres")
    postgres_port: int = Field(default=5432)
    postgres_db: str = Field(default="elec_rag")
    postgres_user: str = Field(default="app_rw")
    postgres_password: str = Field(default="CHANGE_ME_STRONG_APP_RW_PASSWORD")
    postgres_owner_user: str = Field(default="schema_owner")
    postgres_owner_password: str = Field(default="CHANGE_ME_STRONG_OWNER_PASSWORD")

    # Qdrant
    qdrant_url: str = Field(default="http://qdrant:6333")
    qdrant_api_key: str = Field(default="CHANGE_ME_STRONG_QDRANT_API_KEY")
    qdrant_prod_alias: str = Field(default="manual_chunks_prod")
    qdrant_baseline_alias: str = Field(default="manual_chunks_baseline")

    # Standalone Model Service (Embedding + Reranker)
    model_service_url: str = Field(default="http://model-service:8100")
    embedding_model_name: str = Field(default="intfloat/multilingual-e5-small")
    embedding_dim: int = Field(default=384)
    embedding_device: str = Field(default="cpu")
    reranker_model_name: str = Field(default="BAAI/bge-reranker-base")
    reranker_device: str = Field(default="cpu")
    enable_rerank: bool = Field(default=True)
    min_rerank_score: float = Field(default=0.35)
    min_dense_score: Optional[float] = Field(default=None)

    # Local LLM Inference (Primary GPU / AutoDL / Ollama / SGLang)
    llm_provider: str = Field(default="ollama")  # ollama | sglang | openai_compat
    llm_base_url: str = Field(default="http://host.docker.internal:11434")
    llm_api_key: str = Field(default="local-no-key-required")
    llm_model_name: str = Field(default="qwen3:4b")
    llm_enable_thinking: bool = Field(default=False)

    # Optional Local Backup LLM (for L2/L3/L4 or non-egress manuals when primary GPU is down)
    llm_backup_provider: str = Field(default="openai_compat")
    llm_backup_base_url: str = Field(default="")
    llm_backup_api_key: str = Field(default="local-no-key-required")
    llm_backup_model_name: str = Field(default="")

    # Sensitivity-based automatic failover cap for DeepSeek/external API fallback via cloud-llm-gateway
    # Default locked to L1_PUBLIC; changing to L2_INTERNAL in .env enables company-internal manuals
    # that ALSO carry allow_cloud_egress=TRUE. L3/L4 are NEVER allowed to leave the private network.
    fallback_max_sensitivity: SensitivityLevel = Field(default=SensitivityLevel.L1_PUBLIC)

    # Strict Per-Profile Context Window Hard Budgets
    llm_context_length: int = Field(default=4096)
    max_system_tokens: int = Field(default=450)
    max_history_tokens: int = Field(default=500)
    max_context_tokens: int = Field(default=1800)
    max_safety_tokens: int = Field(default=250)
    max_output_tokens: int = Field(default=768)
    max_parent_tokens: int = Field(default=900)
    top_k_parents: int = Field(default=2)
    rerank_top_k: int = Field(default=12)

    # Cross-process Global Concurrency Gate (backed by PostgreSQL)
    max_concurrent_llm_requests: int = Field(default=1)
    llm_queue_max_size: int = Field(default=8)
    llm_queue_timeout_sec: float = Field(default=5.0)
    llm_request_timeout_sec: float = Field(default=45.0)

    # Ingestion & Chunking
    default_chunking_strategy: str = Field(default="structural")  # structural | semantic_dynamic | fixed_baseline
    pdf_parser_engine: str = Field(default="auto")  # auto | docling | pdfplumber
    pdf_page_batch_size: int = Field(default=50)
    pdf_batch_timeout_sec: int = Field(default=300)
    max_upload_size_mb: int = Field(default=100)
    upload_storage_dir: str = Field(default="/data/uploads")
    staging_mount_dir: str = Field(default="/mnt/manuals_staging")

    # Verification & Compliance
    verification_mode: str = Field(default="standard")  # standard | strict
    metrics_bearer_token: str = Field(default="CHANGE_ME_PROMETHEUS_SCRAPE_TOKEN")
    audit_log_retention_days: int = Field(default=180)
    trace_hot_retention_days: int = Field(default=90)
    tombstone_purge_days: int = Field(default=180)

    # V2.0 Original PDF Page Preview, Watermark & Rate Limits
    preview_renderer_url: str = Field(default="http://preview-renderer:8200")
    preview_token_ttl_sec: int = Field(default=30)
    preview_token_renew_grace_sec: int = Field(default=10)
    preview_max_pending: int = Field(default=12)
    preview_render_timeout_sec: float = Field(default=10.0)
    preview_max_megapixels: float = Field(default=25.0)
    enable_blind_watermark: bool = Field(default=True)
    preview_hourly_page_limit: int = Field(default=30)
    preview_l2_daily_page_limit: int = Field(default=100)
    preview_high_sens_daily_page_limit: int = Field(default=20)
    preview_l4_degraded_daily_page_limit: int = Field(default=10)
    preview_hourly_tile_limit: int = Field(default=16)
    preview_high_sens_daily_tile_ratio: float = Field(default=0.40)
    preview_high_sens_daily_tile_cap: int = Field(default=20)
    preview_anomaly_2min_pages: int = Field(default=15)
    preview_lru_max_pages: int = Field(default=64)
    preview_lru_max_bytes: int = Field(default=268_435_456)  # 256 MB
    preview_lru_ttl_sec: int = Field(default=300)

    # V2.2 Optional Offline OCR Fallback & Cold-Load VLM Diagram Captioning (default OFF = 0 VRAM)
    enable_ocr_fallback: bool = Field(default=False)
    ocr_min_native_chars: int = Field(default=30)
    ocr_confidence_threshold: float = Field(default=0.80)
    ocr_service_url: str = Field(default="")

    enable_offline_vlm_caption: bool = Field(default=False)
    vlm_provider: str = Field(default="ollama")  # ollama | lmstudio | openai_compat
    vlm_base_url: str = Field(default="http://host.docker.internal:11434")
    vlm_api_key: str = Field(default="local-no-key-required")
    vlm_model_name: str = Field(default="qwen2.5vl:7b")
    vlm_unload_after_batch: bool = Field(default=True)
    vlm_request_timeout_sec: float = Field(default=90.0)

    # Optional Local Backup VLM (intranet/Tailscale multimodal fallback when primary GPU VLM is offline)
    vlm_backup_provider: str = Field(default="openai_compat")
    vlm_backup_base_url: str = Field(default="")
    vlm_backup_api_key: str = Field(default="local-no-key-required")
    vlm_backup_model_name: str = Field(default="")

    # V2.3/V2.6 智能分级路由与轨道 B/C 灰度开关（默认全关，保证 v1 零回归）
    enable_intent_router: bool = Field(default=False)
    enable_vlm_fallback_explain: bool = Field(default=False)
    enable_controlled_react: bool = Field(default=False)
    router_min_confidence: float = Field(default=0.85, ge=0.5, le=1.0)
    track_b_min_ocr_chars: int = Field(default=15, ge=1)
    track_b_min_ocr_confidence: float = Field(default=0.60, ge=0.0, le=1.0)
    cloud_gateway_url: str = Field(default="")
    cloud_gateway_shared_secret: str = Field(default="DEV_ONLY_REPLACE_GATEWAY_SHARED_SECRET")
    cloud_allowed_roles: str = Field(
        default="field_engineer,rd_engineer,doc_admin,super_admin"
    )
    react_max_steps: int = Field(default=3, ge=1, le=5)
    react_max_parallel_calls: int = Field(default=2, ge=1, le=3)
    react_max_tool_calls: int = Field(default=5, ge=1, le=10)
    react_tool_timeout_sec: float = Field(default=8.0, ge=2.0, le=30.0)
    react_evidence_timeout_sec: float = Field(default=18.0, ge=5.0, le=60.0)
    react_gateway_timeout_sec: float = Field(default=22.0, ge=5.0, le=60.0)

    @model_validator(mode="after")
    def validate_security_and_budgets(self) -> "Settings":
        # 1. Single fixed JWT algorithm HS256
        if self.jwt_algorithm != "HS256":
            raise ValueError("JWT_ALGORITHM must be locked to 'HS256'.")

        # 2. Validate key maps eagerly & enforce key separation between login JWT and preview tokens
        jwt_map = parse_versioned_secrets(self.jwt_secret_keys)
        parse_versioned_secrets(self.trace_enc_keys)
        preview_map = parse_versioned_secrets(self.preview_token_secret_keys)
        if set(jwt_map.values()) & set(preview_map.values()):
            raise ValueError(
                "PREVIEW_TOKEN_SECRET_KEYS must be strictly independent from JWT_SECRET_KEYS."
            )

        # 2b. Production hardening: forbid demo seeding in production
        if self.app_env.lower() == "production" and self.allow_seed_demo_users:
            raise ValueError("ALLOW_SEED_DEMO_USERS must be False when APP_ENV=production.")

        # 3. Hard context budget validation: prompt + safety + output <= context_length
        total_budget = (
            self.max_system_tokens
            + self.max_history_tokens
            + self.max_context_tokens
            + self.max_safety_tokens
            + self.max_output_tokens
        )
        if total_budget > self.llm_context_length:
            raise ValueError(
                f"Context token budget ({total_budget}) exceeds LLM_CONTEXT_LENGTH ({self.llm_context_length}). "
                "Adjust MAX_*_TOKENS or LLM_CONTEXT_LENGTH."
            )

        # 4. Compliance minimum log retention (PRC Cybersecurity Law Art. 21 >= 180 days)
        if self.audit_log_retention_days < 180:
            raise ValueError("AUDIT_LOG_RETENTION_DAYS must be >= 180 days for legal compliance.")
        if self.tombstone_purge_days < 180:
            raise ValueError("TOMBSTONE_PURGE_DAYS must be >= 180 days to preserve audit references.")

        # 5. Parent token upper bound matches PG CHECK <= 1200
        if self.max_parent_tokens > 1200:
            raise ValueError("MAX_PARENT_TOKENS must be <= 1200.")

        # 6. License compliance guard: block Qwen2.5-VL-3B (non-commercial Qwen Research License)
        vlm_lower = (self.vlm_model_name or "").lower().replace("_", "-")
        if "qwen2.5-vl-3b" in vlm_lower or "qwen2.5vl:3b" in vlm_lower or "qwen2.5-vl:3b" in vlm_lower:
            raise ValueError(
                "VLM_MODEL_NAME prohibits Qwen2.5-VL-3B (Qwen Research License, non-commercial). "
                "Use Apache-2.0 Qwen2.5-VL-7B (e.g. qwen2.5vl:7b) instead."
            )

        # 7. V2.6 Route & Track B/C feature flag dependency guards
        if (self.enable_vlm_fallback_explain or self.enable_controlled_react) and not self.enable_intent_router:
            raise ValueError(
                "ENABLE_VLM_FALLBACK_EXPLAIN or ENABLE_CONTROLLED_REACT requires ENABLE_INTENT_ROUTER=true."
            )
        if self.enable_controlled_react and not (self.cloud_gateway_url or "").strip():
            raise ValueError("ENABLE_CONTROLLED_REACT=true requires a non-empty CLOUD_GATEWAY_URL.")

        return self

    @property
    def postgres_dsn(self) -> str:
        return (
            f"postgresql://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def postgres_owner_dsn(self) -> str:
        return (
            f"postgresql://{self.postgres_owner_user}:{self.postgres_owner_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def effective_min_dense_score(self) -> float:
        """Calibrated dense cosine floor used when Cross-Encoder reranking is disabled."""
        if self.min_dense_score is not None:
            return float(self.min_dense_score)
        # multilingual-e5 family produces narrow high cosine scores (~0.84-0.95);
        # empirically calibrated boundary between relevant manuals (>=0.884) and off-topic (<=0.879).
        if "e5" in self.embedding_model_name.lower():
            return 0.880
        return 0.58

    @property
    def allowed_outbound_host_set(self) -> Set[str]:
        hosts = {h.strip().lower() for h in self.outbound_allowed_hosts.split(",") if h.strip()}
        if not self.allow_host_docker_internal:
            hosts.discard("host.docker.internal")
        return hosts

    @property
    def jwt_keys_map(self) -> Dict[str, str]:
        return parse_versioned_secrets(self.jwt_secret_keys)

    @property
    def enc_keys_map(self) -> Dict[str, str]:
        return parse_versioned_secrets(self.trace_enc_keys)

    @property
    def preview_keys_map(self) -> Dict[str, str]:
        return parse_versioned_secrets(self.preview_token_secret_keys)

    @property
    def trusted_proxy_ip_set(self) -> Set[str]:
        return {ip.strip() for ip in self.trusted_proxy_ips.split(",") if ip.strip()}

    @property
    def cloud_allowed_role_set(self) -> Set[str]:
        return {r.strip().lower() for r in self.cloud_allowed_roles.split(",") if r.strip()}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
