"""异步 PostgreSQL 存储库：作为身份验证、权限、数据块、队列、审计及并发控制的“单一事实来源”。"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence, Set, Tuple

from app.core.auth import UserContext, hash_password
from app.core.config import ENCRYPTED_SENSITIVITIES, SensitivityLevel, Settings, UserRole
from app.core.security import FieldCipher, compute_audit_row_hash, redact_summary

try:
    from psycopg.rows import dict_row
    from psycopg.types.json import Jsonb
    from psycopg_pool import AsyncConnectionPool

    HAS_PSYCOPG = True
except ImportError:  # pragma: no cover
    HAS_PSYCOPG = False
    AsyncConnectionPool = Any  # type: ignore[misc,assignment]

    def dict_row(*args: Any, **kwargs: Any) -> Any:  # type: ignore[misc]
        return None

    def Jsonb(val: Any) -> Any:  # type: ignore[misc]
        return val


logger = logging.getLogger(__name__)

# Advisory lock keys (64-bit signed ints) for cross-worker serialization
_LOCK_AUDIT_CHAIN = 4815162342
_LOCK_LLM_CONCURRENCY = 9876543210


class ConcurrencyQueueTimeoutError(RuntimeError):
    """Raised when global LLM queue is full or wait time exceeds timeout (triggers Retrieval-Only degrade)."""


class PostgresRepository:
    """Production async PostgreSQL repository using psycopg3 connection pool."""

    def __init__(self, settings: Settings, cipher: FieldCipher) -> None:
        self.settings = settings
        self.cipher = cipher
        self.pool: Optional[AsyncConnectionPool] = None

    async def open(self) -> None:
        if not HAS_PSYCOPG:
            raise RuntimeError("psycopg[pool] is required to connect to PostgreSQL.")
        self.pool = AsyncConnectionPool(
            conninfo=self.settings.postgres_dsn,
            min_size=2,
            max_size=16,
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

    async def bootstrap_schema_and_partitions(self) -> None:
        """Run schema DDL & create monthly partitions using schema_owner connection."""
        import pathlib
        import psycopg

        schema_path = pathlib.Path(__file__).with_name("schema.sql")
        schema_sql = schema_path.read_text(encoding="utf-8")
        mig_dir = pathlib.Path(__file__).parent / "migrations"
        migration_files = sorted(mig_dir.glob("*.sql")) if mig_dir.is_dir() else []

        async with await psycopg.AsyncConnection.connect(
            self.settings.postgres_owner_dsn, autocommit=True
        ) as conn:
            async with conn.cursor() as cur:
                await cur.execute(schema_sql)
                for mig_file in migration_files:
                    mig_sql = mig_file.read_text(encoding="utf-8").strip()
                    if mig_sql:
                        await cur.execute(mig_sql)
                if self.settings.app_env.lower() == "production":
                    await cur.execute("ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check")
                    await cur.execute(
                        """
                        ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN (
                            'guest_viewer', 'field_engineer', 'rd_engineer',
                            'doc_admin', 'sys_admin', 'sec_admin', 'auditor'
                        ))
                        """
                    )
                # Ensure monthly partitions exist for previous, current, and next 3 months
                now = datetime.now(timezone.utc)
                for offset in range(-1, 4):
                    year = now.year + ((now.month - 1 + offset) // 12)
                    month = ((now.month - 1 + offset) % 12) + 1
                    next_year = year + (month // 12)
                    next_month = (month % 12) + 1
                    start_dt = f"{year:04d}-{month:02d}-01 00:00:00+00"
                    end_dt = f"{next_year:04d}-{next_month:02d}-01 00:00:00+00"
                    suffix = f"{year:04d}_{month:02d}"
                    for parent_tbl in ("query_traces", "admin_audit_logs"):
                        part_name = f"{parent_tbl}_{suffix}"
                        # PostgreSQL DDL FOR VALUES FROM/TO requires SQL literals (no $1/$2 bind params)
                        await cur.execute(
                            f"CREATE TABLE IF NOT EXISTS {part_name} "
                            f"PARTITION OF {parent_tbl} FOR VALUES FROM ('{start_dt}') TO ('{end_dt}')"
                        )
                # Re-apply strict non-owner grants for app_rw
                await cur.execute(
                    """
                    DO $$
                    BEGIN
                        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
                            GRANT USAGE ON SCHEMA public TO app_rw;
                            GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_rw;
                            GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_rw;
                            REVOKE UPDATE, DELETE, TRUNCATE ON TABLE admin_audit_logs FROM app_rw;
                            GRANT SELECT, INSERT ON TABLE admin_audit_logs TO app_rw;
                            IF to_regclass('public.preview_watermarks') IS NOT NULL THEN
                                REVOKE UPDATE, DELETE, TRUNCATE ON TABLE preview_watermarks FROM app_rw;
                                GRANT SELECT, INSERT ON TABLE preview_watermarks TO app_rw;
                            END IF;
                            IF to_regclass('public.cloud_egress_audit') IS NOT NULL THEN
                                REVOKE UPDATE, DELETE, TRUNCATE ON TABLE cloud_egress_audit FROM app_rw;
                                GRANT SELECT, INSERT ON TABLE cloud_egress_audit TO app_rw;
                            END IF;
                        END IF;
                        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_ro') THEN
                            GRANT USAGE ON SCHEMA public TO gateway_ro;
                            IF to_regclass('public.v_doc_cloud_policy') IS NOT NULL THEN
                                GRANT SELECT ON v_doc_cloud_policy, v_parent_cloud_hashes, cloud_blocked_terms TO gateway_ro;
                            END IF;
                            IF to_regclass('public.cloud_egress_audit') IS NOT NULL THEN
                                GRANT SELECT, INSERT ON TABLE cloud_egress_audit TO gateway_ro;
                                REVOKE UPDATE, DELETE, TRUNCATE ON TABLE cloud_egress_audit FROM gateway_ro;
                            END IF;
                        END IF;
                    END
                    $$;
                    """
                )
        if self.settings.allow_seed_demo_users:
            await self.seed_demo_accounts_and_models()
        await self.ensure_default_departments()

    async def has_active_super_admin(self) -> bool:
        """Return True if any active super_admin account exists (forbidden in production)."""
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT 1 FROM users WHERE role = 'super_admin' AND is_active = TRUE LIMIT 1"
                )
                return (await cur.fetchone()) is not None

    async def ensure_default_departments(self) -> None:
        """Seed standard electrical-enterprise departments & backfill any existing user/doc dept codes."""
        defaults = [
            ("drive_rd", "驱动研发部", "变频器/伺服驱动核心研发团队"),
            ("plc_rd", "PLC研发部", "工业PLC与控制器研发团队"),
            ("field_service", "现场运维服务部", "现场调试、安装接线与售后排查"),
            ("docs", "技术文档管理部", "电气说明书建档、版本治理与入库"),
            ("it_ops", "IT系统运维部", "基础设施、账号生命周期与系统运维"),
            ("security", "信息安全保密部", "密级定级、高密授权与安全保密治理"),
            ("audit", "内审合规部", "独立安全审计与合规留痕检查"),
            ("general", "通用综合部", "跨部门通用业务人员"),
            ("external", "外部访客组", "仅可访问 L1 公开标准手册"),
        ]
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                for code, name, desc in defaults:
                    await cur.execute(
                        """
                        INSERT INTO departments (dept_code, dept_name, description)
                        VALUES (%s, %s, %s)
                        ON CONFLICT (dept_code) DO NOTHING
                        """,
                        (code, name, desc),
                    )
                # Backfill any custom dept codes already present in users / document_families
                await cur.execute(
                    """
                    INSERT INTO departments (dept_code, dept_name, description)
                    SELECT DISTINCT code, code, '历史存量自动归集部门'
                    FROM (
                        SELECT department AS code FROM users
                        UNION
                        SELECT unnest(managed_departments) AS code FROM users
                        UNION
                        SELECT unnest(allowed_departments) AS code FROM document_families
                    ) t
                    WHERE code ~ '^[a-z][a-z0-9_]{1,31}$'
                    ON CONFLICT (dept_code) DO NOTHING
                    """
                )
            await conn.commit()

    async def list_departments(self) -> List[Dict[str, Any]]:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT
                        d.dept_code,
                        d.dept_name,
                        d.description,
                        d.created_at,
                        (
                            SELECT COUNT(*) FROM users u
                            WHERE u.department = d.dept_code OR d.dept_code = ANY(u.managed_departments)
                        ) AS user_count,
                        (
                            SELECT COUNT(*) FROM document_families f
                            WHERE d.dept_code = ANY(f.allowed_departments)
                        ) AS family_count
                    FROM departments d
                    ORDER BY d.dept_code ASC
                    """
                )
                return [dict(r) for r in await cur.fetchall()]

    async def find_invalid_departments(self, dept_codes: Sequence[str]) -> List[str]:
        cleaned = [c.strip() for c in dept_codes if c and c.strip()]
        if not cleaned:
            return []
        unique = list(dict.fromkeys(cleaned))
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT dept_code FROM departments WHERE dept_code = ANY(%s::TEXT[])",
                    (unique,),
                )
                existing = {r["dept_code"] for r in await cur.fetchall()}
        return [c for c in unique if c not in existing]

    async def seed_demo_accounts_and_models(self) -> None:
        """Seed development/demo accounts covering all Three-Officer & business roles."""
        demo_users = [
            ("u_root", "root", "root", UserRole.SUPER_ADMIN, "drive_rd", ["drive_rd", "plc_rd", "general"]),
            ("u_sysadmin", "sysadmin", "SysAdmin@2026!", UserRole.SYS_ADMIN, "it_ops", []),
            ("u_secadmin", "secadmin", "SecAdmin@2026!", UserRole.SEC_ADMIN, "security", []),
            ("u_secadmin2", "secadmin2", "SecAdmin2@2026!", UserRole.SEC_ADMIN, "security", []),
            ("u_auditor", "auditor", "Auditor@2026!", UserRole.AUDITOR, "audit", []),
            ("u_docadmin", "docadmin", "DocAdmin@2026!", UserRole.DOC_ADMIN, "docs", ["drive_rd", "plc_rd", "general"]),
            ("u_rd_eng", "rd_eng", "RdEng@2026!", UserRole.RD_ENGINEER, "drive_rd", []),
            ("u_field_eng", "field_eng", "FieldEng@2026!", UserRole.FIELD_ENGINEER, "field_service", []),
            ("u_guest", "guest", "Guest@2026!", UserRole.GUEST_VIEWER, "external", []),
        ]
        demo_models = [
            ("m_md500", "汇川", "MD500", ["MD500-PLUS", "MD500系列"], "MD500", [r"Err\d{2}", r"E\.\w+"]),
            ("m_md500e", "汇川", "MD500E", ["MD500E系列"], "MD500", [r"Err\d{2}", r"E\.\w+"]),
            ("m_acs510", "ABB", "ACS510", ["ACS510-01", "ACS510-04"], "ACS510", [r"F\d{4}", r"A\d{4}"]),
            ("m_s71200", "西门子", "S7-1200", ["CPU 1214C", "CPU 1215C"], "S7", [r"SF", r"BF", r"16#[0-9A-F]{4}"]),
            ("m_atv320", "施耐德", "ATV320", ["Altivar 320"], "ATV", [r"OCF", r"OBF", r"SCF\d"]),
        ]
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                for uid, uname, pwd, role, dept, mdepts in demo_users:
                    await cur.execute(
                        """
                        INSERT INTO users (user_id, username, password_hash, role, department, managed_departments)
                        VALUES (%s, %s, %s, %s, %s, %s)
                        ON CONFLICT (username) DO NOTHING
                        """,
                        (uid, uname, hash_password(pwd, enforce_min_length=False), role.value, dept, mdepts),
                    )
                for mid, brand, model, aliases, series, patterns in demo_models:
                    await cur.execute(
                        """
                        INSERT INTO device_model_dict (id, brand, canonical_model, aliases, series, fault_code_patterns)
                        VALUES (%s, %s, %s, %s, %s, %s)
                        ON CONFLICT (brand, canonical_model) DO NOTHING
                        """,
                        (mid, brand, model, aliases, series, patterns),
                    )
            await conn.commit()

    # ==========================================================================
    # Direct Uncached Auth & Single-Source-of-Truth Permission Whitelist
    # ==========================================================================

    async def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT * FROM users WHERE user_id = %s", (user_id,))
                return await cur.fetchone()

    async def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT * FROM users WHERE username = %s", (username,))
                return await cur.fetchone()

    async def record_login_result(self, user_id: str, success: bool) -> None:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                if success:
                    await cur.execute(
                        "UPDATE users SET failed_login_attempts = 0, locked_until = NULL, updated_at = NOW() WHERE user_id = %s",
                        (user_id,),
                    )
                else:
                    await cur.execute(
                        """
                        UPDATE users
                        SET failed_login_attempts = failed_login_attempts + 1,
                            locked_until = CASE
                                WHEN failed_login_attempts + 1 >= %s
                                THEN NOW() + (%s || ' minutes')::INTERVAL
                                ELSE locked_until
                            END,
                            updated_at = NOW()
                        WHERE user_id = %s
                        """,
                        (self.settings.max_login_failures, self.settings.login_lockout_minutes, user_id),
                    )
            await conn.commit()

    async def increment_token_version(self, user_id: str) -> None:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "UPDATE users SET token_version = token_version + 1, updated_at = NOW() WHERE user_id = %s",
                    (user_id,),
                )
            await conn.commit()

    async def update_user_password(
        self, user_id: str, new_password_hash: str, must_change: bool = False
    ) -> None:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE users
                    SET password_hash = %s,
                        must_change_password = %s,
                        token_version = token_version + 1,
                        failed_login_attempts = 0,
                        locked_until = NULL,
                        updated_at = NOW()
                    WHERE user_id = %s
                    """,
                    (new_password_hash, must_change, user_id),
                )
            await conn.commit()

    async def has_active_high_grants(self, user_id: str) -> bool:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT 1
                    FROM user_document_grants g
                    JOIN document_families f ON f.doc_family_id = g.doc_family_id
                    WHERE g.user_id = %s
                      AND (g.expires_at IS NULL OR g.expires_at > NOW())
                      AND f.sensitivity IN ('L3_CONFIDENTIAL', 'L4_RESTRICTED')
                    LIMIT 1
                    """,
                    (user_id,),
                )
                return (await cur.fetchone()) is not None

    async def get_allowed_doc_ids_and_families(
        self,
        user: UserContext,
        narrow_doc_ids: Optional[Sequence[str]] = None,
        narrow_brands: Optional[Sequence[str]] = None,
        cloud_egress_only: bool = False,
    ) -> Tuple[List[str], Set[str], Dict[str, Dict[str, Any]]]:
        """直接从 PG 计算用户可见的 READY+ACTIVE doc_ids（未缓存！）。

        PostgreSQL 是敏感性、部门、授权和版本激活的唯一可信来源。Qdrant 从不存储可变的安全状态。
        当 `cloud_egress_only=True` 时，在 SQL 层前置叠加 `f.sensitivity = 'L1_PUBLIC' AND d.allow_cloud_egress = TRUE`，
        确保轨道 C 的检索范围严格收敛于允许外发的公开文档。
        """
        if user.role == UserRole.AUDITOR:
            return [], set(), {}

        default_levels = [lvl.value for lvl in user.default_sensitivities]
        dept_scope = (
            list(user.managed_departments)
            if user.role in (UserRole.DOC_ADMIN, UserRole.SUPER_ADMIN) and user.managed_departments
            else [user.department]
        )

        cloud_filter_sql = (
            " AND f.sensitivity = 'L1_PUBLIC' AND d.allow_cloud_egress = TRUE"
            if cloud_egress_only
            else ""
        )

        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    f"""
                    SELECT d.doc_id, d.doc_family_id, d.file_name, d.brand, d.doc_version,
                           d.device_models, d.global_safety_warnings, d.allow_cloud_egress, f.sensitivity
                    FROM documents d
                    JOIN document_families f ON f.doc_family_id = d.doc_family_id
                    LEFT JOIN user_document_grants g
                      ON g.doc_family_id = f.doc_family_id
                     AND g.user_id = %s
                     AND (g.expires_at IS NULL OR g.expires_at > NOW())
                    WHERE d.is_active = TRUE
                      AND d.status = 'ready'
                      {cloud_filter_sql}
                      AND (
                          g.grant_id IS NOT NULL
                          OR (
                              f.sensitivity <> 'L4_RESTRICTED'
                              AND f.sensitivity = ANY(%s::TEXT[])
                              AND (
                                  f.sensitivity <> 'L3_CONFIDENTIAL'
                                  OR f.allowed_departments && %s::TEXT[]
                              )
                          )
                      ) 
                    """,
                    (user.user_id, default_levels, dept_scope),# 查出当前用户权限中有权看到的所有“生效且已就绪”的手册
                )
                rows = await cur.fetchall()

        narrow_doc_set = set(narrow_doc_ids) if narrow_doc_ids else None
        narrow_brand_set = {b.lower() for b in narrow_brands} if narrow_brands else None

        allowed_doc_ids: List[str] = []
        allowed_family_ids: Set[str] = set()
        doc_meta_map: Dict[str, Dict[str, Any]] = {}

        for row in rows:
            allowed_family_ids.add(row["doc_family_id"])
            if narrow_doc_set is not None and row["doc_id"] not in narrow_doc_set:
                continue
            if narrow_brand_set is not None and row["brand"].lower() not in narrow_brand_set:
                continue
            allowed_doc_ids.append(row["doc_id"])
            doc_meta_map[row["doc_id"]] = dict(row)

        return allowed_doc_ids, allowed_family_ids, doc_meta_map

    async def check_permission_blocked_models(
        self,
        requested_models: Sequence[str],
        allowed_doc_ids: Sequence[str],
        disclose_l4: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Check whether requested models exist in active manuals that the user lacks clearance to view.

        Returns non-sensitive metadata (blocked models + owner/admin contact) without leaking content.
        By default L4_RESTRICTED existence is not disclosed unless `disclose_l4=True`.
        """
        if not requested_models:
            return None
        allowed_set = set(allowed_doc_ids)
        sens_scope = (
            ["L2_INTERNAL", "L3_CONFIDENTIAL", "L4_RESTRICTED"]
            if disclose_l4
            else ["L2_INTERNAL", "L3_CONFIDENTIAL"]
        )
        assert self.pool is not None
        req_upper = [m.upper() for m in requested_models]
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT d.doc_id, d.device_models, f.sensitivity, u.username AS owner_name
                    FROM documents d
                    JOIN document_families f ON f.doc_family_id = d.doc_family_id
                    LEFT JOIN users u ON u.user_id = f.owner_user_id
                    WHERE d.is_active = TRUE
                      AND d.status = 'ready'
                      AND EXISTS (
                          SELECT 1 FROM unnest(d.device_models) AS dm
                          WHERE UPPER(dm) = ANY(%s::TEXT[])
                      )
                      AND f.sensitivity = ANY(%s::TEXT[])
                    """,
                    (req_upper, sens_scope),
                )
                rows = await cur.fetchall()

        blocked_models: List[str] = []
        owners: List[str] = []
        req_upper_set = set(req_upper)
        for row in rows:
            if row["doc_id"] in allowed_set:
                continue
            for m in row.get("device_models") or []:
                if m.upper() in req_upper_set and m not in blocked_models:
                    blocked_models.append(m)
            if row.get("owner_name") and row["owner_name"] not in owners:
                owners.append(row["owner_name"])

        if not blocked_models:
            return None
        contact = f"文档负责人（{', '.join(owners)}）或安全保密管理员" if owners else "安全保密管理员或文档负责人"
        return {"blocked_models": blocked_models, "contact": contact}

    async def check_permission_blocked_brands(
        self,
        requested_brands: Sequence[str],
        allowed_doc_ids: Sequence[str],
        disclose_l4: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Check whether requested brands exist in active manuals exceeding user's clearance."""
        if not requested_brands:
            return None
        allowed_set = set(allowed_doc_ids)
        sens_scope = (
            ["L2_INTERNAL", "L3_CONFIDENTIAL", "L4_RESTRICTED"]
            if disclose_l4
            else ["L2_INTERNAL", "L3_CONFIDENTIAL"]
        )
        brand_lower = [b.lower() for b in requested_brands]
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT d.doc_id, d.brand, u.username AS owner_name
                    FROM documents d
                    JOIN document_families f ON f.doc_family_id = d.doc_family_id
                    LEFT JOIN users u ON u.user_id = f.owner_user_id
                    WHERE d.is_active = TRUE
                      AND d.status = 'ready'
                      AND LOWER(d.brand) = ANY(%s::TEXT[])
                      AND f.sensitivity = ANY(%s::TEXT[])
                    """,
                    (brand_lower, sens_scope),
                )
                rows = await cur.fetchall()

        blocked_brands: List[str] = []
        owners: List[str] = []
        for row in rows:
            if row["doc_id"] in allowed_set:
                continue
            if row["brand"] not in blocked_brands:
                blocked_brands.append(row["brand"])
            if row.get("owner_name") and row["owner_name"] not in owners:
                owners.append(row["owner_name"])
        if not blocked_brands:
            return None
        contact = f"文档负责人（{', '.join(owners)}）或安全保密管理员" if owners else "安全保密管理员或文档负责人"
        return {"blocked_models": blocked_brands, "contact": contact}

    async def has_model_or_text_coverage(
        self,
        allowed_doc_ids: Sequence[str],
        candidate_models: Sequence[str],
    ) -> bool:
        """Fast check whether any visible manual covers candidate_models (metadata or chunk text).

        Prevents blind fallback recall of unrelated manuals (e.g., CP320) when user asks about
        an unindexed device model (e.g., XZ-9999), while still allowing sub-modules mentioned inside
        an existing manual (e.g., MD38TX1 inside CP320).
        """
        if not allowed_doc_ids or not candidate_models:
            return False
        upper_cands = [m.upper() for m in candidate_models]
        like_patterns = [f"%{m}%" for m in candidate_models]
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT 1 FROM documents
                    WHERE doc_id = ANY(%s::TEXT[])
                      AND (
                          EXISTS (
                              SELECT 1 FROM unnest(device_models) AS dm
                              WHERE UPPER(dm) = ANY(%s::TEXT[])
                          )
                          OR file_name ILIKE ANY(%s::TEXT[])
                      )
                    LIMIT 1
                    """,
                    (list(allowed_doc_ids), upper_cands, like_patterns),
                )
                if await cur.fetchone():
                    return True
                await cur.execute(
                    """
                    SELECT 1 FROM child_chunks
                    WHERE doc_id = ANY(%s::TEXT[])
                      AND content ILIKE ANY(%s::TEXT[])
                    LIMIT 1
                    """,
                    (list(allowed_doc_ids), like_patterns),
                )
                return (await cur.fetchone()) is not None

    # ==========================================================================
    # Tamper-Evident Hash-Chained Audit Logging (Serialized via Advisory Lock)
    # ==========================================================================

    async def append_audit_log(
        self,
        actor_user_id: str,
        actor_role: str,
        action: str,
        target_type: str,
        target_id: str,
        before_state: Optional[Dict[str, Any]] = None,
        after_state: Optional[Dict[str, Any]] = None,
        client_ip: str = "",
    ) -> str:
        """Append one audit log row with transaction-scoped advisory lock preventing hash forks."""
        audit_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                # Serialize across all Uvicorn workers so prev_hash never forks!
                await cur.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK_AUDIT_CHAIN,))
                await cur.execute(
                    "SELECT row_hash FROM admin_audit_logs ORDER BY created_at DESC, audit_id DESC LIMIT 1"
                )
                prev_row = await cur.fetchone()
                prev_hash = prev_row["row_hash"] if prev_row else "GENESIS_0000000000000000"

                canonical = {
                    "audit_id": audit_id,
                    "created_at": now.isoformat(),
                    "actor_user_id": actor_user_id,
                    "actor_role": actor_role,
                    "action": action,
                    "target_type": target_type,
                    "target_id": target_id,
                    "before_state": before_state,
                    "after_state": after_state,
                    "client_ip": client_ip,
                }
                row_hash = compute_audit_row_hash(prev_hash, canonical)
                await cur.execute(
                    """
                    INSERT INTO admin_audit_logs (
                        audit_id, created_at, actor_user_id, actor_role, action,
                        target_type, target_id, before_state, after_state,
                        client_ip, prev_hash, row_hash
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        audit_id,
                        now,
                        actor_user_id,
                        actor_role,
                        action,
                        target_type,
                        target_id,
                        Jsonb(before_state) if before_state is not None else None,
                        Jsonb(after_state) if after_state is not None else None,
                        client_ip,
                        prev_hash,
                        row_hash,
                    ),
                )
            await conn.commit()
        return audit_id

    # ==========================================================================
    # Cross-Process Global LLM Concurrency Gate (No single-process Semaphore!)
    # ==========================================================================

    @asynccontextmanager
    async def acquire_llm_slot(
        self,
        user_id: str,
        worker_pid: str,
        on_queued: Optional[Any] = None,
    ) -> AsyncIterator[int]:
        """Acquire a global LLM execution slot shared across all Uvicorn workers via PostgreSQL.

        Yields queued_ms. Raises ConcurrencyQueueTimeoutError when queue is full or wait times out.
        """
        slot_id = str(uuid.uuid4())
        start = time.monotonic()
        deadline = start + self.settings.llm_queue_timeout_sec
        max_running = self.settings.max_concurrent_llm_requests
        max_queue = self.settings.llm_queue_max_size
        slot_ttl = int(self.settings.llm_request_timeout_sec + 30)

        assert self.pool is not None
        acquired = False
        enqueued = False
        try:
            # Step 1: Try immediate run or enqueue under global PG advisory lock
            async with self.pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK_LLM_CONCURRENCY,))
                    # Reap stale/dead slots from crashed workers
                    await cur.execute("DELETE FROM llm_concurrency_slots WHERE expires_at < NOW()")
                    await cur.execute(
                        """
                        SELECT
                            COUNT(*) FILTER (WHERE status = 'running') AS running_cnt,
                            COUNT(*) FILTER (WHERE status = 'queued') AS queued_cnt
                        FROM llm_concurrency_slots
                        """
                    )
                    counts = await cur.fetchone()
                    running_cnt = counts["running_cnt"]
                    queued_cnt = counts["queued_cnt"]

                    if running_cnt < max_running and queued_cnt == 0:
                        await cur.execute(
                            """
                            INSERT INTO llm_concurrency_slots (slot_id, worker_pid, user_id, status, started_at, expires_at)
                            VALUES (%s, %s, %s, 'running', NOW(), NOW() + (%s || ' seconds')::INTERVAL)
                            """,
                            (slot_id, worker_pid, user_id, slot_ttl),
                        )
                        acquired = True
                    elif queued_cnt < max_queue:
                        await cur.execute(
                            """
                            INSERT INTO llm_concurrency_slots (slot_id, worker_pid, user_id, status, expires_at)
                            VALUES (%s, %s, %s, 'queued', NOW() + (%s || ' seconds')::INTERVAL)
                            """,
                            (slot_id, worker_pid, user_id, int(self.settings.llm_queue_timeout_sec + 15)),
                        )
                        enqueued = True
                        queue_pos = queued_cnt + 1
                    else:
                        raise ConcurrencyQueueTimeoutError("LLM 并发队列已满，自动降级为纯检索模式。")
                await conn.commit()

            if enqueued and on_queued is not None:
                await on_queued(queue_pos)

            # Step 2: Poll promotion cleanly until deadline
            while not acquired:
                if time.monotonic() >= deadline:
                    raise ConcurrencyQueueTimeoutError("LLM 排队超时，自动降级为纯检索模式。")
                await asyncio.sleep(0.15)
                async with self.pool.connection() as conn:
                    async with conn.cursor() as cur:
                        await cur.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK_LLM_CONCURRENCY,))
                        await cur.execute("DELETE FROM llm_concurrency_slots WHERE expires_at < NOW()")
                        await cur.execute(
                            "SELECT COUNT(*) AS cnt FROM llm_concurrency_slots WHERE status = 'running'"
                        )
                        running_cnt = (await cur.fetchone())["cnt"]
                        if running_cnt < max_running:
                            await cur.execute(
                                """
                                SELECT slot_id FROM llm_concurrency_slots
                                WHERE status = 'queued' ORDER BY enqueued_at ASC LIMIT 1
                                """
                            )
                            head = await cur.fetchone()
                            if head and head["slot_id"] == slot_id:
                                await cur.execute(
                                    """
                                    UPDATE llm_concurrency_slots
                                    SET status = 'running', started_at = NOW(),
                                        expires_at = NOW() + (%s || ' seconds')::INTERVAL
                                    WHERE slot_id = %s
                                    """,
                                    (slot_ttl, slot_id),
                                )
                                acquired = True
                    await conn.commit()

            queued_ms = int((time.monotonic() - start) * 1000)
            yield queued_ms
        finally:
            if acquired or enqueued:
                async with self.pool.connection() as conn:
                    async with conn.cursor() as cur:
                        await cur.execute("DELETE FROM llm_concurrency_slots WHERE slot_id = %s", (slot_id,))
                    await conn.commit()

    # ==========================================================================
    # Document Families, Versions, Ingestion Queue & Chunks
    # ==========================================================================

    async def get_document_family(self, doc_family_id: str) -> Optional[Dict[str, Any]]:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT * FROM document_families WHERE doc_family_id = %s", (doc_family_id,)
                )
                return await cur.fetchone()

    async def upsert_document_family(
        self,
        doc_family_id: str,
        brand: str,
        family_name: str,
        sensitivity: SensitivityLevel,
        allowed_departments: List[str],
        owner_user_id: Optional[str],
        created_by: str,
    ) -> None:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO document_families (
                        doc_family_id, brand, family_name, sensitivity,
                        allowed_departments, owner_user_id, created_by
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (doc_family_id) DO NOTHING
                    """,
                    (
                        doc_family_id,
                        brand,
                        family_name,
                        sensitivity.value,
                        allowed_departments,
                        owner_user_id,
                        created_by,
                    ),
                )
            await conn.commit()

    async def create_document_and_job(
        self,
        doc_id: str,
        doc_family_id: str,
        file_name: str,
        content_hash: str,
        brand: str,
        device_models: List[str],
        doc_version: str,
        parser_used: str,
        chunking_strategy: str,
        tokenizer_version: str,
        file_path: str,
        uploaded_by: str,
        target_collection: str,
    ) -> str:
        job_id = str(uuid.uuid4())
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO documents (
                        doc_id, doc_family_id, file_name, content_hash, brand,
                        device_models, doc_version, is_active, status,
                        parser_used, chunking_strategy, tokenizer_version,
                        file_path, uploaded_by
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, FALSE, 'pending', %s, %s, %s, %s, %s)
                    """,
                    (
                        doc_id,
                        doc_family_id,
                        file_name,
                        content_hash,
                        brand,
                        device_models,
                        doc_version,
                        parser_used,
                        chunking_strategy,
                        tokenizer_version,
                        file_path,
                        uploaded_by,
                    ),
                )
                await cur.execute(
                    """
                    INSERT INTO ingestion_jobs (job_id, doc_id, job_type, target_collection, status, stage)
                    VALUES (%s, %s, 'ingest', %s, 'pending', 'queued')
                    """,
                    (job_id, doc_id, target_collection),
                )
            await conn.commit()
        return job_id

    async def claim_next_ingestion_job(
        self, worker_id: str, visibility_timeout_minutes: int = 10
    ) -> Optional[Dict[str, Any]]:
        """Claim pending or timed-out running job safely via PG FOR UPDATE SKIP LOCKED."""
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                # Transition exhausted timed-out jobs into dead_letter first
                await cur.execute(
                    """
                    UPDATE ingestion_jobs
                    SET status = 'dead_letter',
                        stage = 'dead_letter',
                        error_message = COALESCE(error_message, 'Worker visibility timeout exceeded max_attempts'),
                        finished_at = NOW()
                    WHERE status = 'running'
                      AND locked_at < NOW() - (%s || ' minutes')::INTERVAL
                      AND attempts >= max_attempts
                    """,
                    (visibility_timeout_minutes,),
                )
                await cur.execute(
                    """
                    SELECT j.*
                    FROM ingestion_jobs j
                    WHERE (
                        j.status = 'pending'
                        OR (
                            j.status = 'running'
                            AND j.locked_at < NOW() - (%s || ' minutes')::INTERVAL
                        )
                    )
                    AND j.attempts < j.max_attempts
                    ORDER BY j.created_at ASC
                    FOR UPDATE SKIP LOCKED
                    LIMIT 1
                    """,
                    (visibility_timeout_minutes,),
                )
                job = await cur.fetchone()
                if not job:
                    await conn.commit()
                    return None
                await cur.execute(
                    """
                    UPDATE ingestion_jobs
                    SET status = 'running',
                        attempts = attempts + 1,
                        locked_by = %s,
                        locked_at = NOW()
                    WHERE job_id = %s
                    RETURNING *
                    """,
                    (worker_id, job["job_id"]),
                )
                claimed = await cur.fetchone()
            await conn.commit()
        return dict(claimed) if claimed else None

    async def update_job_progress( # 更新工作进度
        self,
        job_id: str,
        stage: str,
        progress_pct: int,
        last_completed_page: Optional[int] = None,
        status: Optional[str] = None,
        error_message: Optional[str] = None,
    ) -> None:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE ingestion_jobs
                    SET stage = %s,
                        progress_pct = %s,
                        last_completed_page = COALESCE(%s, last_completed_page),
                        status = COALESCE(%s, status),
                        error_message = COALESCE(%s, error_message),
                        locked_at = NOW(),
                        finished_at = CASE WHEN %s IN ('completed', 'failed', 'dead_letter') THEN NOW() ELSE finished_at END
                    WHERE job_id = %s
                    """,
                    (stage, progress_pct, last_completed_page, status, error_message, status, job_id),
                )
            await conn.commit()

    async def save_chunks_and_activate_document(
        self,
        doc_id: str,
        doc_family_id: str,
        page_count: int,
        global_safety_warnings: List[Dict[str, Any]],
        parents: List[Dict[str, Any]],
        children: List[Dict[str, Any]],
    ) -> None:
        """Persist parent + child chunks in PG and atomically activate this version in its family."""
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                # Clear prior partial chunks for idempotency on retries
                await cur.execute("DELETE FROM parent_chunks WHERE doc_id = %s", (doc_id,))
                for p in parents:
                    p_content = str(p["content"])
                    p_content_hash = p.get("content_hash") or hashlib.sha256(p_content.encode("utf-8")).hexdigest()
                    await cur.execute(
                        """
                        INSERT INTO parent_chunks (
                            parent_id, doc_id, chunk_index, section_path, applicable_models,
                            page_start, page_end, chunk_type, has_safety_warning,
                            safety_severity, safety_warning_text, token_count, content, content_hash, metadata
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            p["parent_id"],
                            doc_id,
                            p["chunk_index"],
                            p["section_path"],
                            p["applicable_models"],
                            p["page_start"],
                            p["page_end"],
                            p["chunk_type"],
                            p["has_safety_warning"],
                            p.get("safety_severity"),
                            p.get("safety_warning_text"),
                            min(int(p["token_count"]), 1200),
                            p_content,
                            p_content_hash,
                            Jsonb(p.get("metadata", {})),
                        ),
                    )
                for c in children:
                    await cur.execute(
                        """
                        INSERT INTO child_chunks (
                            chunk_id, parent_id, doc_id, chunk_index, applicable_models,
                            page_start, page_end, chunk_type, token_count, content, metadata
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            c["chunk_id"],
                            c["parent_id"],
                            doc_id,
                            c["chunk_index"],
                            c["applicable_models"],
                            c["page_start"],
                            c["page_end"],
                            c["chunk_type"],
                            min(int(c["token_count"]), 450),
                            c["content"],
                            Jsonb(c.get("metadata", {})),
                        ),
                    )
                # Find currently active version in the family to supersede
                await cur.execute(
                    """
                    SELECT doc_id FROM documents
                    WHERE doc_family_id = %s AND is_active = TRUE AND doc_id <> %s
                    LIMIT 1
                    """,
                    (doc_family_id, doc_id),
                )
                prev = await cur.fetchone()
                prev_doc_id = prev["doc_id"] if prev else None
                if prev_doc_id:
                    await cur.execute(
                        """
                        UPDATE documents
                        SET is_active = FALSE, status = 'superseded', updated_at = NOW()
                        WHERE doc_family_id = %s AND is_active = TRUE AND doc_id <> %s
                        """,
                        (doc_family_id, doc_id),
                    )
                await cur.execute(
                    """
                    UPDATE documents
                    SET status = 'ready',
                        is_active = TRUE,
                        supersedes_doc_id = COALESCE(%s, supersedes_doc_id),
                        page_count = %s,
                        chunk_count = %s,
                        global_safety_warnings = %s,
                        updated_at = NOW()
                    WHERE doc_id = %s
                    """,
                    (prev_doc_id, page_count, len(children), Jsonb(global_safety_warnings), doc_id),
                )
            await conn.commit()

    async def rollback_document_version(self, target_doc_id: str) -> Dict[str, Any]:
        """Rollback family active pointer inside PG transaction (always inherits family sensitivity!)."""
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT doc_id, doc_family_id, status FROM documents WHERE doc_id = %s FOR UPDATE",
                    (target_doc_id,),
                )
                doc = await cur.fetchone()
                if not doc:
                    raise ValueError("目标文档版本不存在。")
                if doc["status"] not in ("superseded", "ready"):
                    raise ValueError(f"当前状态 {doc['status']} 不允许回滚。")
                await cur.execute(
                    """
                    UPDATE documents
                    SET is_active = FALSE, status = 'superseded', updated_at = NOW()
                    WHERE doc_family_id = %s AND is_active = TRUE AND doc_id <> %s
                    """,
                    (doc["doc_family_id"], target_doc_id),
                )
                await cur.execute(
                    """
                    UPDATE documents
                    SET is_active = TRUE, status = 'ready', updated_at = NOW()
                    WHERE doc_id = %s
                    RETURNING *
                    """,
                    (target_doc_id,),
                )
                updated = await cur.fetchone()
            await conn.commit()
        return dict(updated)

    async def soft_delete_document(self, doc_id: str) -> Dict[str, Any]:
        """Tombstone soft-delete: hides immediately from search, retains 180 days for audit."""
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE documents
                    SET is_active = FALSE,
                        status = 'soft_deleted',
                        deleted_at = NOW(),
                        purge_after = NOW() + (%s || ' days')::INTERVAL,
                        updated_at = NOW()
                    WHERE doc_id = %s
                    RETURNING *
                    """,
                    (self.settings.tombstone_purge_days, doc_id),
                )
                row = await cur.fetchone()
                if row:
                    # Transactional Outbox: record Qdrant delete in the SAME PG transaction
                    try:
                        await cur.execute("SAVEPOINT sp_outbox_soft_del")
                        await cur.execute(
                            """
                            INSERT INTO index_outbox (job_id, doc_id, doc_version, op, content_hash, status)
                            VALUES (%s, %s, %s, 'delete', %s, 'pending')
                            """,
                            (
                                f"ob_{uuid.uuid4().hex[:16]}",
                                doc_id,
                                str(row.get("doc_version") or ""),
                                str(row.get("content_hash") or ""),
                            ),
                        )
                        await cur.execute("RELEASE SAVEPOINT sp_outbox_soft_del")
                    except Exception:
                        await cur.execute("ROLLBACK TO SAVEPOINT sp_outbox_soft_del")
            await conn.commit()
        if not row:
            raise ValueError("文档不存在。")
        return dict(row)

    async def get_parent_chunks_by_ids(self, parent_ids: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        if not parent_ids:
            return {}
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT p.*, d.file_name, d.brand, d.doc_version, d.doc_family_id,
                           d.global_safety_warnings, f.sensitivity
                    FROM parent_chunks p
                    JOIN documents d ON d.doc_id = p.doc_id
                    JOIN document_families f ON f.doc_family_id = d.doc_family_id
                    WHERE p.parent_id = ANY(%s::TEXT[])
                    """,
                    (list(parent_ids),),
                )
                rows = await cur.fetchall()
        return {r["parent_id"]: dict(r) for r in rows}

    async def list_device_models_dict(self) -> List[Dict[str, Any]]:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT * FROM device_model_dict ORDER BY brand, canonical_model") # 把设备型号字典表（device_model_dict）里的所有记录全部查出来，先按品牌（brand）排序，同一品牌内再按标准型号名（canonical_model）排序
                return [dict(r) for r in await cur.fetchall()]

    # ==========================================================================
    # Sessions, Encrypted Messages & Partitioned Encrypted Traces
    # ==========================================================================

    async def create_session(
        self, user_id: str, title: str = "新电气咨询会话", selected_models: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        sid = str(uuid.uuid4())
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO sessions (session_id, user_id, title, selected_models)
                    VALUES (%s, %s, %s, %s)
                    RETURNING *
                    """,
                    (sid, user_id, title, selected_models or []),
                )
                row = await cur.fetchone()
                if row:
                    # Transactional Outbox: record Qdrant delete in the SAME PG transaction
                    try:
                        await cur.execute("SAVEPOINT sp_outbox_soft_del")
                        await cur.execute(
                            """
                            INSERT INTO index_outbox (job_id, doc_id, doc_version, op, content_hash, status)
                            VALUES (%s, %s, %s, 'delete', %s, 'pending')
                            """,
                            (
                                f"ob_{uuid.uuid4().hex[:16]}",
                                doc_id,
                                str(row.get("doc_version") or ""),
                                str(row.get("content_hash") or ""),
                            ),
                        )
                        await cur.execute("RELEASE SAVEPOINT sp_outbox_soft_del")
                    except Exception:
                        await cur.execute("ROLLBACK TO SAVEPOINT sp_outbox_soft_del")
            await conn.commit()
        return dict(row)

    async def get_session_messages_raw(self, session_id: str, user_id: str) -> List[Dict[str, Any]]:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT m.*
                    FROM messages m
                    JOIN sessions s ON s.session_id = m.session_id
                    WHERE m.session_id = %s AND s.user_id = %s
                    ORDER BY m.created_at ASC
                    """,
                    (session_id, user_id),
                )
                return [dict(r) for r in await cur.fetchall()] # 安全地查出某个会话里的全部历史消息，并按时间从早到晚排列

    async def save_message(
        self,
        session_id: str,
        role: str,
        content: str,
        max_sensitivity: SensitivityLevel,
        referenced_doc_family_ids: List[str],
        safety_warnings: Optional[List[Dict[str, Any]]] = None,
        citations: Optional[List[Dict[str, Any]]] = None,
        verification_warnings: Optional[List[Dict[str, Any]]] = None,
        trace_id: Optional[str] = None,
        trace_created_at: Optional[datetime] = None,
    ) -> str:
        """Persist chat message; encrypt content & citations when max_sensitivity is L3/L4."""
        message_id = str(uuid.uuid4())
        is_enc = max_sensitivity in ENCRYPTED_SENSITIVITIES
        enc_ver: Optional[str] = None
        enc_blob: Optional[bytes] = None

        if is_enc:
            enc_ver, enc_blob = self.cipher.encrypt_json(
                {
                    "content": content,
                    "safety_warnings": safety_warnings or [],
                    "citations": citations or [],
                },
                aad=f"messages:{message_id}",
            )
            plain_content = None
            plain_warnings: List[Dict[str, Any]] = []
            plain_citations: List[Dict[str, Any]] = []
        else:
            plain_content = content
            plain_warnings = safety_warnings or []
            plain_citations = citations or []

        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO messages (
                        message_id, session_id, role, max_sensitivity, referenced_doc_family_ids,
                        content, safety_warnings, citations, verification_warnings,
                        enc_key_version, encrypted_payload, trace_id, trace_created_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        message_id,
                        session_id,
                        role,
                        max_sensitivity.value,
                        referenced_doc_family_ids,
                        plain_content,
                        Jsonb(plain_warnings),
                        Jsonb(plain_citations),
                        Jsonb(verification_warnings or []),
                        enc_ver,
                        enc_blob,
                        trace_id,
                        trace_created_at,
                    ),
                )
                await cur.execute(
                    "UPDATE sessions SET updated_at = NOW() WHERE session_id = %s", (session_id,)
                )
            await conn.commit()
        return message_id

    async def save_query_trace(self, trace: Dict[str, Any]) -> Tuple[str, datetime]:
        """Persist query trace; encrypt sensitive text fields for L3/L4 while keeping safe operational metadata."""
        trace_id = trace.get("trace_id") or str(uuid.uuid4()) # 生成唯一的 trace_id，如果 trace 中没有提供，则生成一个新的 UUID
        created_at = trace.get("created_at") or datetime.now(timezone.utc) # 生成创建时间，如果 trace 中没有提供，则使用当前 UTC 时间
        max_sens = SensitivityLevel(trace.get("max_sensitivity", SensitivityLevel.L1_PUBLIC.value)) # 获取最大敏感性级别，如果 trace 中没有提供，则默认为 L1_PUBLIC
        is_enc = max_sens in ENCRYPTED_SENSITIVITIES # 判断是否需要加密
 
        summary = redact_summary(trace.get("raw_query", ""), max_len=80, is_high_sensitivity=is_enc) #生成一段80字的摘要，用于快速查看查询内容，同时考虑是否为高敏感性数据
        enc_ver: Optional[str] = None
        enc_blob: Optional[bytes] = None

        if is_enc: # 高密
            enc_ver, enc_blob = self.cipher.encrypt_json(
                {
                    "raw_query": trace.get("raw_query", ""),
                    "rewritten_query": trace.get("rewritten_query"),
                    "answer": trace.get("answer", ""),
                    "citations": trace.get("citations", []),
                },
                aad=f"query_traces:{trace_id}",
            ) # 把这几个敏感字段加密成密文
            raw_q, rew_q, ans, cits = None, None, None, []
        else: # 低密
            raw_q = trace.get("raw_query", "")
            rew_q = trace.get("rewritten_query")
            ans = trace.get("answer", "")
            cits = trace.get("citations", []) # 明文存储

        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO query_traces (
                        trace_id, created_at, user_id, session_id, max_sensitivity,
                        referenced_doc_family_ids, query_path, raw_query, rewritten_query,
                        detected_models, retrieval_meta, rerank_meta, crag_retried,
                        degraded_retrieval_only, queued_ms, ambiguous_clarification,
                        refused, verification_warnings, ttft_ms, total_ms,
                        prompt_tokens, completion_tokens, answer, citations,
                        enc_key_version, encrypted_sensitive_payload, redacted_summary,
                        route_track, router_confidence, cloud_consent, gateway_decision,
                        react_steps, react_tool_calls, fallback_reason
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        trace_id,
                        created_at,
                        trace["user_id"],
                        trace.get("session_id"),
                        max_sens.value,
                        trace.get("referenced_doc_family_ids", []),
                        trace.get("query_path", "first_turn"),
                        raw_q,
                        rew_q,
                        trace.get("detected_models", []),
                        Jsonb(trace.get("retrieval_meta", [])),
                        Jsonb(trace.get("rerank_meta", [])),
                        bool(trace.get("crag_retried", False)),
                        bool(trace.get("degraded_retrieval_only", False)),
                        int(trace.get("queued_ms", 0)),
                        bool(trace.get("ambiguous_clarification", False)),
                        bool(trace.get("refused", False)),
                        Jsonb(trace.get("verification_warnings", [])),
                        trace.get("ttft_ms"),
                        int(trace.get("total_ms", 0)),
                        int(trace.get("prompt_tokens", 0)),
                        int(trace.get("completion_tokens", 0)),
                        ans,
                        Jsonb(cits),
                        enc_ver,
                        enc_blob,
                        summary,
                        str(trace.get("route_track") or "A"),
                        trace.get("router_confidence"),
                        bool(trace.get("cloud_consent", False)),
                        str(trace.get("gateway_decision") or ""),
                        int(trace.get("react_steps", 0)),
                        int(trace.get("react_tool_calls", 0)),
                        str(trace.get("fallback_reason") or ""),
                    ),
                ) # 写入PG库
            await conn.commit()
        return trace_id, created_at

    # ==========================================================================
    # V2.0 Document Preview: Auth Lookup, Atomic Rate Limiting & Watermark Trace
    # ==========================================================================

    async def get_document_for_preview(self, user: UserContext, doc_id: str) -> Optional[Dict[str, Any]]:
        """Verify real-time PG permission for previewing a ready or superseded document."""
        if user.role == UserRole.AUDITOR:
            return None
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT d.doc_id, d.doc_family_id, d.file_name, d.file_path, d.page_count,
                           d.status, d.is_active, d.page_label_map, d.diagram_pages,
                           f.sensitivity, f.allowed_departments, f.auth_version,
                           (
                               SELECT d2.doc_id FROM documents d2
                               WHERE d2.doc_family_id = d.doc_family_id AND d2.is_active = TRUE
                               LIMIT 1
                           ) AS active_doc_id
                    FROM documents d
                    JOIN document_families f ON f.doc_family_id = d.doc_family_id
                    WHERE d.doc_id = %s AND d.status IN ('ready', 'superseded')
                    """,
                    (doc_id,),
                )
                row = await cur.fetchone()
                if not row:
                    return None
                await cur.execute(
                    """
                    SELECT 1 FROM user_document_grants
                    WHERE user_id = %s AND doc_family_id = %s
                      AND (expires_at IS NULL OR expires_at > NOW())
                    LIMIT 1
                    """,
                    (user.user_id, row["doc_family_id"]),
                )
                has_grant = (await cur.fetchone()) is not None

        from app.preview.service import can_role_preview_sensitivity

        sens = SensitivityLevel(row["sensitivity"])
        allowed_depts = set(row.get("allowed_departments") or [])
        user_depts = {user.department} | set(user.managed_departments)
        same_dept = bool(allowed_depts & user_depts)
        if user.role == UserRole.SUPER_ADMIN:
            return dict(row)
        if not can_role_preview_sensitivity(
            user.role, sens, same_dept=same_dept, has_explicit_grant=has_grant
        ):
            return None
        return dict(row)

    async def precheck_preview_page_quota(
        self,
        *,
        user_id: str,
        doc_id: str,
        pdf_page_index: int,
        sensitivity: SensitivityLevel,
        settings: Settings,
    ) -> Optional[Tuple[str, str]]:
        """Read-only sliding-window precheck before issuing a new page preview token."""
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT 1 FROM preview_rate_events
                    WHERE user_id = %s AND doc_id = %s AND pdf_page_index = %s
                      AND event_type = 'page' AND created_at >= NOW() - INTERVAL '1 hour'
                    LIMIT 1
                    """,
                    (user_id, doc_id, pdf_page_index),
                )
                already_seen_1h = (await cur.fetchone()) is not None
                if not already_seen_1h:
                    await cur.execute(
                        """
                        SELECT COUNT(DISTINCT (doc_id, pdf_page_index)) AS cnt
                        FROM preview_rate_events
                        WHERE user_id = %s AND event_type = 'page'
                          AND created_at >= NOW() - INTERVAL '1 hour'
                        """,
                        (user_id,),
                    )
                    if int((await cur.fetchone())["cnt"]) >= settings.preview_hourly_page_limit:
                        return ("PREVIEW_HOURLY_LIMIT", "已达每小时预览页数上限（30 页/小时），请稍后再试。")

                daily_limit: Optional[int] = None
                if sensitivity == SensitivityLevel.L2_INTERNAL:
                    daily_limit = settings.preview_l2_daily_page_limit
                elif sensitivity == SensitivityLevel.L3_CONFIDENTIAL:
                    daily_limit = settings.preview_high_sens_daily_page_limit
                elif sensitivity == SensitivityLevel.L4_RESTRICTED:
                    daily_limit = (
                        settings.preview_high_sens_daily_page_limit
                        if settings.enable_blind_watermark
                        else settings.preview_l4_degraded_daily_page_limit
                    )
                if daily_limit is not None:
                    await cur.execute(
                        """
                        SELECT COUNT(DISTINCT pdf_page_index) AS cnt
                        FROM preview_rate_events
                        WHERE user_id = %s AND doc_id = %s AND event_type = 'page'
                          AND created_at >= NOW() - INTERVAL '24 hours'
                        """,
                        (user_id, doc_id),
                    )
                    cnt_24h = int((await cur.fetchone())["cnt"])
                    await cur.execute(
                        """
                        SELECT 1 FROM preview_rate_events
                        WHERE user_id = %s AND doc_id = %s AND pdf_page_index = %s
                          AND event_type = 'page' AND created_at >= NOW() - INTERVAL '24 hours'
                        LIMIT 1
                        """,
                        (user_id, doc_id, pdf_page_index),
                    )
                    seen_24h = (await cur.fetchone()) is not None
                    if not seen_24h and cnt_24h >= daily_limit:
                        return ("PREVIEW_DAILY_LIMIT", f"已达该密级文档单日预览页数上限（{daily_limit} 页/日）。")
        return None

    async def acquire_tile_quota_atomic(
        self,
        *,
        user_id: str,
        doc_id: str,
        pdf_page_index: int,
        tile_key: str,
        sensitivity: SensitivityLevel,
        total_300dpi_tiles: int,
        settings: Settings,
    ) -> Optional[int]:
        """Short advisory-locked transaction: already-fetched tile_key passes free; else check & insert."""
        from app.core.auth import AuthError

        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT pg_advisory_xact_lock(hashtext('preview_rate:' || %s))",
                    (user_id,),
                )
                # 1. If this exact (dpi, tile_x, tile_y) was already fetched in the window, pass free!
                await cur.execute(
                    """
                    SELECT 1 FROM preview_rate_events
                    WHERE user_id = %s AND doc_id = %s AND pdf_page_index = %s
                      AND event_type = 'tile' AND tile_key = %s
                      AND created_at >= NOW() - INTERVAL '1 hour'
                    LIMIT 1
                    """,
                    (user_id, doc_id, pdf_page_index, tile_key),
                )
                if await cur.fetchone():
                    await conn.commit()
                    return None

                # 2. Check hourly unique tile limit (all sensitivities <= 16)
                await cur.execute(
                    """
                    SELECT COUNT(DISTINCT tile_key) AS cnt
                    FROM preview_rate_events
                    WHERE user_id = %s AND doc_id = %s AND pdf_page_index = %s
                      AND event_type = 'tile' AND created_at >= NOW() - INTERVAL '1 hour'
                    """,
                    (user_id, doc_id, pdf_page_index),
                )
                if int((await cur.fetchone())["cnt"]) >= settings.preview_hourly_tile_limit:
                    await conn.rollback()
                    raise AuthError("单页高倍率放大瓦片已达每小时上限（16 块）。", 429, "PREVIEW_TILE_LIMIT")

                # 3. L3/L4 24h area-based tile cap (<= 40% of 300 DPI grid tiles & <= 20 hard cap)
                if sensitivity in (SensitivityLevel.L3_CONFIDENTIAL, SensitivityLevel.L4_RESTRICTED):
                    max_24h = min(
                        settings.preview_high_sens_daily_tile_cap,
                        max(1, int(total_300dpi_tiles * settings.preview_high_sens_daily_tile_ratio)),
                    )
                    await cur.execute(
                        """
                        SELECT COUNT(DISTINCT tile_key) AS cnt
                        FROM preview_rate_events
                        WHERE user_id = %s AND doc_id = %s AND pdf_page_index = %s
                          AND event_type = 'tile' AND created_at >= NOW() - INTERVAL '24 hours'
                        """,
                        (user_id, doc_id, pdf_page_index),
                    )
                    if int((await cur.fetchone())["cnt"]) >= max_24h:
                        await conn.rollback()
                        raise AuthError(
                            f"高密文档单页 24 小时高倍瓦片已达上限（{max_24h} 块）。",
                            429,
                            "PREVIEW_DAILY_TILE_LIMIT",
                        )

                await cur.execute(
                    """
                    INSERT INTO preview_rate_events (user_id, doc_id, pdf_page_index, event_type, tile_key)
                    VALUES (%s, %s, %s, 'tile', %s)
                    RETURNING event_id
                    """,
                    (user_id, doc_id, pdf_page_index, tile_key),
                )
                event_id = int((await cur.fetchone())["event_id"])
            await conn.commit()
        return event_id

    async def refund_preview_rate_event(self, event_id: int) -> None:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute("DELETE FROM preview_rate_events WHERE event_id = %s", (event_id,))
            await conn.commit()

    async def record_preview_success(
        self,
        *,
        user_id: str,
        username: str,
        role: str,
        client_ip: str,
        doc_id: str,
        pdf_page_index: int,
        watermark_id: str,
        sensitivity: SensitivityLevel,
        settings: Settings,
    ) -> None:
        """Record page event & L3/L4 watermark traceability strictly AFTER render succeeds."""
        assert self.pool is not None
        need_anomaly = False
        need_wm_insert = False
        if sensitivity in (SensitivityLevel.L3_CONFIDENTIAL, SensitivityLevel.L4_RESTRICTED):
            async with self.pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        "SELECT 1 FROM preview_watermarks WHERE watermark_id = %s",
                        (watermark_id,),
                    )
                    need_wm_insert = (await cur.fetchone()) is None

        wm_audit_id: Optional[str] = None
        if need_wm_insert:
            wm_audit_id = await self.append_audit_log(
                actor_user_id=user_id,
                actor_role=role,
                action="DOCUMENT_PAGE_PREVIEWED",
                target_type="document_page",
                target_id=f"{doc_id}:p{pdf_page_index}",
                after_state={"watermark_id": watermark_id, "sensitivity": sensitivity.value},
                client_ip=client_ip,
            )

        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT pg_advisory_xact_lock(hashtext('preview_rate:' || %s))",
                    (user_id,),
                )
                await cur.execute(
                    """
                    INSERT INTO preview_rate_events (user_id, doc_id, pdf_page_index, event_type, tile_key)
                    VALUES (%s, %s, %s, 'page', '')
                    """,
                    (user_id, doc_id, pdf_page_index),
                )
                await cur.execute(
                    """
                    SELECT COUNT(DISTINCT pdf_page_index) AS cnt
                    FROM preview_rate_events
                    WHERE user_id = %s AND doc_id = %s AND event_type = 'page'
                      AND created_at >= NOW() - INTERVAL '2 minutes'
                    """,
                    (user_id, doc_id),
                )
                if int((await cur.fetchone())["cnt"]) >= settings.preview_anomaly_2min_pages:
                    need_anomaly = True

                if need_wm_insert:
                    await cur.execute(
                        """
                        INSERT INTO preview_watermarks (
                            watermark_id, user_id, username, client_ip, doc_id, pdf_page_index, audit_id
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (watermark_id) DO NOTHING
                        """,
                        (watermark_id, user_id, username, client_ip, doc_id, pdf_page_index, wm_audit_id),
                    )
            await conn.commit()

        if need_anomaly:
            await self.append_audit_log(
                actor_user_id=user_id,
                actor_role=role,
                action="PREVIEW_RATE_ANOMALY",
                target_type="document",
                target_id=doc_id,
                after_state={"pdf_page_index": pdf_page_index, "window": "2m"},
                client_ip=client_ip,
            )

    async def lookup_preview_watermark(self, watermark_id: str) -> Optional[Dict[str, Any]]:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT * FROM preview_watermarks WHERE watermark_id = %s",
                    (watermark_id,),
                )
                row = await cur.fetchone()
                return dict(row) if row else None


    # ==================== V2.2 Resumable Diagram Captions (PG persistence) ====================

    async def list_existing_diagram_caption_keys(self, doc_id: str) -> Set[Tuple[int, int]]:
        """Return already-captioned `(pdf_page_index, diagram_index)` pairs for resumable VLM batching."""
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT pdf_page_index, diagram_index
                    FROM diagram_captions
                    WHERE doc_id = %s AND status IN ('ready', 'indexed')
                    """,
                    (doc_id,),
                )
                return {(int(r["pdf_page_index"]), int(r["diagram_index"])) for r in await cur.fetchall()}

    async def upsert_diagram_caption(
        self,
        doc_id: str,
        pdf_page_index: int,
        diagram_index: int,
        bbox: Sequence[float],
        caption_text: str,
        vlm_model: str,
        status: str = "ready",
    ) -> str:
        """Persist or update a single diagram caption immediately so 6 GB cold-load runs survive interrupts."""
        assert self.pool is not None
        from psycopg.types.json import Jsonb

        caption_id = f"cap_{doc_id}_{pdf_page_index}_{diagram_index}"
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO diagram_captions (
                        caption_id, doc_id, pdf_page_index, diagram_index,
                        bbox_json, caption_text, vlm_model, status
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (doc_id, pdf_page_index, diagram_index) DO UPDATE SET
                        bbox_json = EXCLUDED.bbox_json,
                        caption_text = EXCLUDED.caption_text,
                        vlm_model = EXCLUDED.vlm_model,
                        status = EXCLUDED.status,
                        updated_at = NOW()
                    """,
                    (
                        caption_id,
                        doc_id,
                        int(pdf_page_index),
                        int(diagram_index),
                        Jsonb([round(float(x), 2) for x in bbox]),
                        caption_text,
                        vlm_model,
                        status,
                    ),
                )
            await conn.commit()
        return caption_id


    async def list_ready_diagram_captions(self, doc_id: str) -> List[Dict[str, Any]]:
        """Fetch unindexed `ready` diagram captions along with document metadata for Qdrant upsert."""
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT c.caption_id, c.doc_id, c.pdf_page_index, c.diagram_index,
                           c.caption_text, c.vlm_model, d.brand, d.device_models,
                           (
                               SELECT p.parent_id FROM parent_chunks p
                               WHERE p.doc_id = c.doc_id
                                 AND p.page_start <= c.pdf_page_index
                                 AND p.page_end >= c.pdf_page_index
                               ORDER BY p.parent_id ASC LIMIT 1
                           ) AS linked_parent_id
                    FROM diagram_captions c
                    JOIN documents d ON d.doc_id = c.doc_id
                    WHERE c.doc_id = %s AND c.status = 'ready'
                    ORDER BY c.pdf_page_index ASC, c.diagram_index ASC
                    """,
                    (doc_id,),
                )
                return [dict(r) for r in await cur.fetchall()]

    async def mark_diagram_captions_indexed(self, caption_ids: Sequence[str]) -> int:
        if not caption_ids:
            return 0
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE diagram_captions
                    SET status = 'indexed', updated_at = NOW()
                    WHERE caption_id = ANY(%s::TEXT[])
                    """,
                    (list(caption_ids),),
                )
                updated = cur.rowcount or 0
            await conn.commit()
        return updated

    # -------------------------------------------------------------------------
    # V2.4 Cloud Gateway Policy, Blocked Terms & Plaintext-Free Audit Helpers
    # -------------------------------------------------------------------------
    async def set_document_cloud_egress(self, doc_id: str, allow: bool) -> Dict[str, Any]:
        """Toggle `allow_cloud_egress` for a single L1_PUBLIC document (non-L1 rejected)."""
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT d.doc_id, d.file_name, d.brand, d.allow_cloud_egress, f.sensitivity
                    FROM documents d
                    JOIN document_families f ON f.doc_family_id = d.doc_family_id
                    WHERE d.doc_id = %s
                    """,
                    (doc_id,),
                )
                row = await cur.fetchone()
                if not row:
                    raise KeyError(f"Document not found: {doc_id}")
                if allow and row["sensitivity"] != SensitivityLevel.L1_PUBLIC.value:
                    raise ValueError(
                        f"仅 L1_PUBLIC 公开文档允许开启云端外发，当前文档密级为 {row['sensitivity']}。"
                    )
                await cur.execute(
                    """
                    UPDATE documents
                       SET allow_cloud_egress = %s, updated_at = NOW()
                     WHERE doc_id = %s
                    """,
                    (allow, doc_id),
                )
            await conn.commit()
        return {
            "doc_id": row["doc_id"],
            "file_name": row["file_name"],
            "brand": row["brand"],
            "sensitivity": row["sensitivity"],
            "before_allow_cloud_egress": bool(row["allow_cloud_egress"]),
            "allow_cloud_egress": bool(allow),
        }

    async def list_cloud_blocked_terms(self, active_only: bool = False) -> List[Dict[str, Any]]:
        assert self.pool is not None
        where_sql = "WHERE is_active = TRUE" if active_only else ""
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    f"""
                    SELECT term_id, pattern, is_regex, category, description, is_active, updated_by, updated_at
                    FROM cloud_blocked_terms
                    {where_sql}
                    ORDER BY updated_at DESC, term_id ASC
                    """
                )
                return [dict(r) for r in await cur.fetchall()]

    async def upsert_cloud_blocked_term(
        self,
        *,
        term_id: str,
        pattern: str,
        is_regex: bool,
        category: str,
        description: str,
        is_active: bool,
        updated_by: str,
    ) -> Dict[str, Any]:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO cloud_blocked_terms (
                        term_id, pattern, is_regex, category, description, is_active, updated_by, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())
                    ON CONFLICT (term_id) DO UPDATE SET
                        pattern = EXCLUDED.pattern,
                        is_regex = EXCLUDED.is_regex,
                        category = EXCLUDED.category,
                        description = EXCLUDED.description,
                        is_active = EXCLUDED.is_active,
                        updated_by = EXCLUDED.updated_by,
                        updated_at = NOW()
                    RETURNING term_id, pattern, is_regex, category, description, is_active, updated_by, updated_at
                    """,
                    (term_id, pattern, is_regex, category, description, is_active, updated_by),
                )
                row = dict(await cur.fetchone())  # type: ignore[arg-type]
            await conn.commit()
        return row

    async def delete_cloud_blocked_term(self, term_id: str) -> bool:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute("DELETE FROM cloud_blocked_terms WHERE term_id = %s", (term_id,))
                deleted = (cur.rowcount or 0) > 0
            await conn.commit()
        return deleted

    async def list_cloud_egress_audit(
        self,
        *,
        page: int = 1,
        page_size: int = 30,
        decision: Optional[str] = None,
        trace_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        assert self.pool is not None
        clauses: List[str] = []
        params: List[Any] = []
        if decision:
            clauses.append("gateway_decision = %s")
            params.append(decision)
        if trace_id:
            clauses.append("trace_id = %s")
            params.append(trace_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        offset = (page - 1) * page_size
        params.extend([page_size, offset])
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    f"""
                    SELECT audit_id, trace_id, user_id, provider_mode, model,
                           prompt_hash, prompt_len, doc_ids, parent_ids,
                           cloud_consent, gateway_decision, deny_detail,
                           upstream_status, latency_ms, created_at
                    FROM cloud_egress_audit
                    {where_sql}
                    ORDER BY created_at DESC
                    LIMIT %s OFFSET %s
                    """,
                    tuple(params),
                )
                return [dict(r) for r in await cur.fetchall()]

    # -------------------------------------------------------------------------
    # V2.5 Electrical Terminal & Wiring Topology Graph (Graph-in-PG)
    # -------------------------------------------------------------------------
    async def query_wiring_graph_snapshots(
        self,
        *,
        allowed_doc_ids: Sequence[str],
        device_model: str,
        terminal: Optional[str] = None,
        limit: int = 2,
    ) -> List[Dict[str, Any]]:
        """Query verified wiring-graph snapshots strictly within RBAC `allowed_doc_ids`.

        Gracefully returns [] if the v2.5 migration has not been applied yet.
        """
        if not allowed_doc_ids or not (device_model or "").strip():
            return []
        assert self.pool is not None
        model_pat = f"%{device_model.strip()}%"
        term_str = (terminal or "").strip()
        try:
            async with self.pool.connection() as conn:
                async with conn.cursor() as cur:
                    if term_str:
                        term_pat = f"%{term_str}%"
                        await cur.execute(
                            """
                            SELECT s.snapshot_id AS parent_id,
                                   s.doc_id,
                                   s.device_model,
                                   s.content,
                                   s.content_hash,
                                   s.page_start,
                                   s.page_end,
                                   s.terminal_count,
                                   s.edge_count,
                                   d.file_name,
                                   d.brand,
                                   d.doc_version,
                                   d.allow_cloud_egress,
                                   df.sensitivity
                              FROM wiring_graph_snapshots s
                              JOIN documents d ON d.doc_id = s.doc_id
                              JOIN document_families df ON df.doc_family_id = d.doc_family_id
                             WHERE s.doc_id = ANY(%s::TEXT[])
                               AND s.device_model ILIKE %s
                               AND (
                                   s.content ILIKE %s
                                   OR EXISTS (
                                       SELECT 1 FROM wiring_terminals t
                                        WHERE t.doc_id = s.doc_id
                                          AND t.terminal_code ILIKE %s
                                   )
                               )
                             ORDER BY s.updated_at DESC
                             LIMIT %s
                            """,
                            (list(allowed_doc_ids), model_pat, term_pat, term_pat, limit),
                        )
                    else:
                        await cur.execute(
                            """
                            SELECT s.snapshot_id AS parent_id,
                                   s.doc_id,
                                   s.device_model,
                                   s.content,
                                   s.content_hash,
                                   s.page_start,
                                   s.page_end,
                                   s.terminal_count,
                                   s.edge_count,
                                   d.file_name,
                                   d.brand,
                                   d.doc_version,
                                   d.allow_cloud_egress,
                                   df.sensitivity
                              FROM wiring_graph_snapshots s
                              JOIN documents d ON d.doc_id = s.doc_id
                              JOIN document_families df ON df.doc_family_id = d.doc_family_id
                             WHERE s.doc_id = ANY(%s::TEXT[])
                               AND s.device_model ILIKE %s
                             ORDER BY s.updated_at DESC
                             LIMIT %s
                            """,
                            (list(allowed_doc_ids), model_pat, limit),
                        )
                    return [dict(r) for r in await cur.fetchall()]
        except Exception as exc:
            logger.debug("query_wiring_graph_snapshots skipped/unavailable: %s", exc)
            return []

    # -------------------------------------------------------------------------
    # V2.6 Transactional Outbox (PG <-> Qdrant Idempotent Index Relay)
    # -------------------------------------------------------------------------
    async def enqueue_index_outbox(
        self,
        *,
        doc_id: str,
        op: str,
        doc_version: str = "",
        content_hash: str = "",
    ) -> Optional[str]:
        """Insert a pending outbox relay task if no active identical (doc_id, op) task exists."""
        assert self.pool is not None
        job_id = f"ob_{uuid.uuid4().hex[:16]}"
        try:
            async with self.pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        """
                        SELECT job_id FROM index_outbox
                         WHERE doc_id = %s AND op = %s AND status IN ('pending', 'running')
                         LIMIT 1
                        """,
                        (doc_id, op),
                    )
                    if await cur.fetchone():
                        return None
                    await cur.execute(
                        """
                        INSERT INTO index_outbox (job_id, doc_id, doc_version, op, content_hash, status)
                        VALUES (%s, %s, %s, %s, %s, 'pending')
                        """,
                        (job_id, doc_id, doc_version, op, content_hash),
                    )
                await conn.commit()
            return job_id
        except Exception as exc:
            logger.debug("enqueue_index_outbox skipped/unavailable: %s", exc)
            return None

    async def claim_next_index_outbox_job(
        self,
        *,
        worker_id: str,
        visibility_timeout_minutes: int = 5,
    ) -> Optional[Dict[str, Any]]:
        assert self.pool is not None
        try:
            async with self.pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        """
                        WITH candidate AS (
                            SELECT job_id
                              FROM index_outbox
                             WHERE (
                                   status = 'pending' AND next_retry_at <= NOW()
                               ) OR (
                                   status = 'running'
                                   AND locked_at < NOW() - (%s || ' minutes')::INTERVAL
                               )
                             ORDER BY created_at ASC
                             LIMIT 1
                             FOR UPDATE SKIP LOCKED
                        )
                        UPDATE index_outbox o
                           SET status = 'running',
                               locked_by = %s,
                               locked_at = NOW(),
                               updated_at = NOW()
                          FROM candidate c
                         WHERE o.job_id = c.job_id
                     RETURNING o.*
                        """,
                        (visibility_timeout_minutes, worker_id),
                    )
                    row = await cur.fetchone()
                await conn.commit()
            return dict(row) if row else None
        except Exception as exc:
            logger.debug("claim_next_index_outbox_job skipped/unavailable: %s", exc)
            return None

    async def complete_index_outbox_job(self, job_id: str) -> None:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE index_outbox
                       SET status = 'done', locked_by = NULL, locked_at = NULL,
                           last_error = '', updated_at = NOW()
                     WHERE job_id = %s
                    """,
                    (job_id,),
                )
            await conn.commit()

    async def fail_index_outbox_job(self, job_id: str, error: str) -> None:
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE index_outbox
                       SET retry_count = retry_count + 1,
                           status = CASE WHEN retry_count + 1 >= max_retries THEN 'failed' ELSE 'pending' END,
                           next_retry_at = NOW() + (LEAST(300, 10 * POWER(2, retry_count)) || ' seconds')::INTERVAL,
                           locked_by = NULL,
                           locked_at = NULL,
                           last_error = %s,
                           updated_at = NOW()
                     WHERE job_id = %s
                    """,
                    (str(error)[:500], job_id),
                )
            await conn.commit()

    async def get_child_chunks_for_doc(self, doc_id: str) -> List[Dict[str, Any]]:
        """Fetch immutable PG child_chunks + parent metadata for idempotent Qdrant upsert/self-heal."""
        assert self.pool is not None
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT c.child_id, c.parent_id, c.doc_id, c.chunk_index, c.content,
                           c.token_count, c.qdrant_point_id,
                           p.page_start, p.page_end, p.section_path, p.applicable_models,
                           d.brand, d.file_name, d.doc_version
                      FROM child_chunks c
                      JOIN parent_chunks p ON p.parent_id = c.parent_id
                      JOIN documents d ON d.doc_id = c.doc_id
                     WHERE c.doc_id = %s
                     ORDER BY c.chunk_index ASC
                    """,
                    (doc_id,),
                )
                return [dict(r) for r in await cur.fetchall()]
