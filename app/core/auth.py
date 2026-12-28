"""Authentication (HS256 JWT + HttpOnly Cookie), Three-Officer Separation RBAC, and anti-bypass rules."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import jwt

from app.core.config import (
    ENCRYPTED_SENSITIVITIES,
    HIGH_SENSITIVITY_ROLES,
    ROLE_DEFAULT_SENSITIVITIES,
    SENSITIVITY_RANK,
    SensitivityLevel,
    Settings,
    UserRole,
)
from app.core.security import FieldCipher

try:
    from argon2 import PasswordHasher as _Argon2Hasher
    from argon2.exceptions import VerifyMismatchError as _Argon2Mismatch

    _ARGON2 = _Argon2Hasher()
except ImportError:  # pragma: no cover - fallback when running unit tests without argon2-cffi
    _ARGON2 = None
    _Argon2Mismatch = Exception


class AuthError(Exception):
    """Authentication or authorization violation with HTTP status mapping."""

    def __init__(self, message: str, status_code: int = 401, code: str = "AUTH_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


@dataclass(frozen=True) # 自动变成构造函数 只读 不可改 防止越权
class UserContext:
    user_id: str
    username: str
    role: UserRole
    department: str
    managed_departments: Tuple[str, ...] # 防止别人添加偷偷塞部门
    is_active: bool
    must_change_password: bool
    token_version: int

    @property # 可以不用写括号调用
    def default_sensitivities(self) -> Tuple[SensitivityLevel, ...]:
        return ROLE_DEFAULT_SENSITIVITIES[self.role] # 返回默认密级

# 创建密码
def hash_password(password: str, enforce_min_length: bool = True) -> str:
    if enforce_min_length and len(password) < 8:
        raise ValueError("密码长度至少为 8 位。")
    if _ARGON2 is not None: # 加密
        return _ARGON2.hash(password)
    salt = os.urandom(16) # 随机生成16个字节的盐 避免哈希一致
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)# 加密 计算31w次
    return "pbkdf2_sha256$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()
    # 返回加密后的文本

# 验证密码
def verify_password(password: str, password_hash: str) -> bool:
    if password_hash.startswith("$argon2"):
        if _ARGON2 is None:
            return False
        try:
            return bool(_ARGON2.verify(password_hash, password))
        except _Argon2Mismatch:
            return False
    if password_hash.startswith("pbkdf2_sha256$"):
        parts = password_hash.split("$")
        if len(parts) != 3:
            return False
        salt = base64.b64decode(parts[1])
        expected = base64.b64decode(parts[2])
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
        return hmac.compare_digest(actual, expected)
    return False
    #输入的密码 进行同一批的计算 最后验证加密后的文本是否一样

# 一次性密码
def generate_one_time_password() -> str:
    """Generate a high-entropy temporary password for forced password-change reset flow."""
    return "Tmp@" + secrets.token_urlsafe(12)


class JWTManager:
    """Single-algorithm HS256 JWT manager supporting key-id (kid) rotation."""

    def __init__(self, keys_map: Dict[str, str], expire_minutes: int = 120) -> None:
        self._keys = keys_map
        self._active_kid = next(iter(keys_map.keys()))
        self._expire_minutes = expire_minutes

    @classmethod
    def from_settings(cls, settings: Settings) -> "JWTManager":
        return cls(keys_map=settings.jwt_keys_map, expire_minutes=settings.jwt_expire_minutes)

    def create_token(self, user: UserContext) -> Tuple[str, str]:
        now = datetime.now(timezone.utc)
        exp = now + timedelta(minutes=self._expire_minutes)
        jti = str(uuid.uuid4())
        payload = {
            "sub": user.user_id,
            "username": user.username,
            "role": user.role.value,
            "ver": user.token_version, # 和PG库核对
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
            "jti": jti, # 唯一编号
        }
        token = jwt.encode(
            payload,
            self._keys[self._active_kid],
            algorithm="HS256",
            headers={"kid": self._active_kid}, # 哪个钥匙盖的章
        )
        csrf_token = secrets.token_urlsafe(24) # 配套的CSRF令牌
        return token, csrf_token

    def decode_token(self, token: str) -> Dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token) # 解析出来取头
        except jwt.PyJWTError as exc:
            raise AuthError("无效的认证令牌。", 401, "INVALID_TOKEN") from exc

        if header.get("alg") != "HS256":
            raise AuthError("拒绝非法签名算法。", 401, "INVALID_ALG")

        kid = header.get("kid")
        candidate_keys = (
            [self._keys[kid]] if kid in self._keys else list(self._keys.values())
        )
        last_err: Optional[Exception] = None
        for secret in candidate_keys:
            try:
                return jwt.decode(token, secret, algorithms=["HS256"])
            except jwt.ExpiredSignatureError as exc:
                raise AuthError("登录已过期，请重新登录。", 401, "TOKEN_EXPIRED") from exc
            except jwt.PyJWTError as exc:
                last_err = exc
        raise AuthError("认证令牌验签失败。", 401, "INVALID_TOKEN") from last_err

# ==============================================================================
# Login Rate Limiting (In-Memory per-IP Sliding Window)
# ==============================================================================
# 内存中每个IP的滑动窗口限制器（数据库还会强制执行账户级别的5次失败锁定）。
class LoginRateLimiter:
    """In-memory per-IP sliding window guard (DB also enforces account-level 5-fail lockout)."""

    def __init__(self, max_attempts: int = 15, window_sec: int = 60) -> None:
        self.max_attempts = max_attempts
        self.window_sec = window_sec
        self._buckets: Dict[str, List[float]] = {}

    def check_and_record(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_sec
        hits = [ts for ts in self._buckets.get(key, []) if ts > cutoff]  # 只保留最近的６０秒之内
        if len(hits) >= self.max_attempts:
            raise AuthError("登录尝试过于频繁，请稍后再试。", 429, "RATE_LIMITED")
        hits.append(now)
        self._buckets[key] = hits


# ==============================================================================
# Anti-Bypass Authorization & Three-Officer Separation Rules (Pure Functions)
# ==============================================================================


def assert_password_changed(user: UserContext) -> None:
    """Users with one-time reset passwords cannot call any business endpoint until changed."""
    if not user.is_active:
        raise AuthError("账号已停用。", 403, "ACCOUNT_DISABLED")
    if user.must_change_password:
        raise AuthError(
            "首次登录或密码重置后必须先修改密码，当前禁止访问业务接口。",
            403,
            "PASSWORD_CHANGE_REQUIRED",
        )


def assert_can_query_business_rag(user: UserContext) -> None:
    """Auditor is read-only audit and strictly barred from business RAG retrieval."""
    assert_password_changed(user)
    if user.role == UserRole.AUDITOR:
        raise AuthError(
            "三员分立限制：安全审计员（auditor）禁止访问业务检索问答接口。",
            403,
            "AUDITOR_NO_BUSINESS_ACCESS",
        )


def assert_can_manage_documents(
    user: UserContext,
    target_sensitivity: SensitivityLevel,
    target_departments: Iterable[str],
    existing_family_sensitivity: Optional[SensitivityLevel] = None,
) -> None:
    """Enforce doc_admin department scope and BLOCK version-upload sensitivity downgrade."""
    assert_password_changed(user)
    if user.role not in (UserRole.DOC_ADMIN, UserRole.SUPER_ADMIN):
        raise AuthError("仅文档管理员（doc_admin）或超级管理员可执行手册上传与版本管理。", 403, "FORBIDDEN")

    # L4 uploads require explicit sec_admin coordination or dedicated high-clearance workflow;
    # here doc_admin may only upload L1-L3 within their managed departments unless L4 is pre-registered by sec_admin.
    if target_sensitivity == SensitivityLevel.L4_RESTRICTED and existing_family_sensitivity != SensitivityLevel.L4_RESTRICTED:
        raise AuthError(
            "新建 L4 绝密级文档族必须先由安全保密管理员（sec_admin）登记建档并指定业务负责人。",
            403,
            "L4_FAMILY_REQUIRES_SEC_ADMIN",
        )

    # Anti-Bypass #1: uploading a new version can NEVER downgrade the family's sensitivity!
    if existing_family_sensitivity is not None:
        if SENSITIVITY_RANK[target_sensitivity] < SENSITIVITY_RANK[existing_family_sensitivity]:
            raise AuthError(
                f"禁止借发布新版本降低文档密级（当前文档族密级为 {existing_family_sensitivity.value}，"
                f"不可降为 {target_sensitivity.value}）。如需降密须由安全保密管理员审批。",
                403,
                "SENSITIVITY_DOWNGRADE_BLOCKED",
            )

    # Enforce doc_admin managed_departments scope for L3 documents
    if target_sensitivity == SensitivityLevel.L3_CONFIDENTIAL and user.managed_departments:
        req_depts = set(target_departments)
        allowed_depts = set(user.managed_departments)
        if not req_depts or not req_depts.issubset(allowed_depts):
            raise AuthError(
                "超出文档管理员受托部门范围，无法管理该 L3 机密文档。",
                403,
                "OUT_OF_MANAGED_DEPARTMENTS",
            )

# 被重置密码的个人角色有没有没过期的高密授权
def requires_dual_password_reset_approval(
    target_role: UserRole,
    has_active_high_grants: bool,
) -> bool:
    """Anti-Bypass #2: High-sensitivity accounts require sec_admin dual review before password reset."""
    return target_role in HIGH_SENSITIVITY_ROLES or has_active_high_grants


def assert_valid_grant_request(
    target_user_id: str,
    approver_1: str,
    approver_2: Optional[str],
    sensitivity: SensitivityLevel,
) -> None:
    """Anti-Bypass #3: Forbid self-granting; enforce dual distinct approvers for L4."""
    if approver_1 == target_user_id:
        raise AuthError("安全红线：禁止审批人给自己授权访问高密级文档。", 403, "SELF_GRANT_FORBIDDEN")
    if sensitivity == SensitivityLevel.L4_RESTRICTED:
        if not approver_2:
            raise AuthError("L4 受控绝密文档族授权必须完成双人会签审批。", 403, "L4_REQUIRES_DUAL_APPROVAL")
        if approver_2 == target_user_id:
            raise AuthError("安全红线：第二审批人不可为被授权人本人。", 403, "SELF_GRANT_FORBIDDEN")
        if approver_1 == approver_2:
            raise AuthError("安全红线：双人审批必须由两名不同审批人会签。", 403, "DUPLICATE_APPROVER")


def can_user_access_family(
    user: UserContext,
    family_id: str,
    family_sensitivity: SensitivityLevel,
    family_departments: Iterable[str],
    granted_family_ids: Set[str],
) -> bool:
    """Single-source access decision used for both live search and historical message filtering."""
    if user.role == UserRole.AUDITOR:
        return False
    if family_id in granted_family_ids:
        return True
    if family_sensitivity == SensitivityLevel.L4_RESTRICTED:
        return False
    if family_sensitivity not in user.default_sensitivities:
        return False
    if family_sensitivity == SensitivityLevel.L3_CONFIDENTIAL:
        depts = set(family_departments)
        if not depts:
            return False
        if user.role in (UserRole.DOC_ADMIN, UserRole.SUPER_ADMIN) and user.managed_departments:
            return bool(depts & set(user.managed_departments))
        return user.department in depts
    return True

# 防止绕过权限
def filter_history_messages_by_access(
    raw_messages: List[Dict[str, Any]],
    allowed_family_ids: Set[str],
    cipher: FieldCipher,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    """Anti-Bypass #4: Re-check permissions on historical messages & decrypt allowed L3/L4 entries.

    Returns:
        (ui_messages, llm_safe_history)
        Revoked messages display a masked placeholder in UI and are NEVER injected into LLM context.
    """
    ui_messages: List[Dict[str, Any]] = []
    llm_history: List[Dict[str, str]] = []

    for msg in raw_messages:
        ref_families = set(msg.get("referenced_doc_family_ids") or [])
        revoked = bool(ref_families) and not ref_families.issubset(allowed_family_ids)
        if revoked:
            ui_messages.append(
                {
                    "message_id": msg["message_id"],
                    "role": msg["role"],
                    "content": "内容因权限变更不可见",
                    "safety_warnings": [],
                    "citations": [],
                    "verification_warnings": [],
                    "revoked": True,
                    "created_at": msg.get("created_at"),
                }
            )
            continue

        content = msg.get("content")
        citations = msg.get("citations") or []
        safety_warnings = msg.get("safety_warnings") or []

        # Decrypt L3/L4 message payload if encrypted
        if msg.get("encrypted_payload") and msg.get("enc_key_version"):
            decrypted = cipher.decrypt_json(
                msg["enc_key_version"],
                bytes(msg["encrypted_payload"]),
                aad=f"messages:{msg['message_id']}",
            )
            content = decrypted.get("content", "")
            citations = decrypted.get("citations", [])
            safety_warnings = decrypted.get("safety_warnings", [])

        ui_messages.append(
            {
                "message_id": msg["message_id"],
                "role": msg["role"],
                "content": content or "",
                "safety_warnings": safety_warnings,
                "citations": citations,
                "verification_warnings": msg.get("verification_warnings") or [],
                "revoked": False,
                "trace_id": msg.get("trace_id"),
                "created_at": msg.get("created_at"),
            }
        )
        if content:
            llm_history.append({"role": msg["role"], "content": content})

    return ui_messages, llm_history
