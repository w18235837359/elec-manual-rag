"""V2.0 Preview token manager (separate secret), 7x4 RBAC matrix, L1/L2 PNG LRU, and renderer client."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import OrderedDict
from typing import Any, Dict, Optional, Tuple

import httpx

from app.core.auth import AuthError
from app.core.config import SensitivityLevel, Settings, UserRole
from app.core.security import OutboundGuard


def _b64u_enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def generate_watermark_id() -> str:
    """Generate opaque 64-bit hex watermark_id (zero PII)."""
    return secrets.token_hex(8)


def can_role_preview_sensitivity(
    role: UserRole,
    sensitivity: SensitivityLevel,
    *,
    same_dept: bool = False,
    has_explicit_grant: bool = False,
) -> bool:
    """Authoritative 7-role x 4-sensitivity preview matrix per PRD_v2.md (rev 2.6) §2.2."""
    if role == UserRole.AUDITOR:
        return False
    if sensitivity == SensitivityLevel.L1_PUBLIC:
        return True
    if role in (UserRole.GUEST_VIEWER, UserRole.SYS_ADMIN):
        return False
    if role == UserRole.SEC_ADMIN:
        # sec_admin defaults to L1 only; L2-L4 requires independent dual-approval explicit grant
        return bool(has_explicit_grant)
    if sensitivity == SensitivityLevel.L2_INTERNAL:
        return role in (UserRole.FIELD_ENGINEER, UserRole.RD_ENGINEER, UserRole.DOC_ADMIN) or has_explicit_grant
    if sensitivity == SensitivityLevel.L3_CONFIDENTIAL:
        if has_explicit_grant:
            return True
        return role in (UserRole.RD_ENGINEER, UserRole.DOC_ADMIN) and same_dept
    if sensitivity == SensitivityLevel.L4_RESTRICTED:
        return bool(has_explicit_grant)
    return False


class PreviewTokenManager:
    """HS256 short-lived preview token manager with strictly separate signing keys & kid rotation."""

    def __init__(self, keys_map: Dict[str, str], ttl_sec: int = 30, renew_grace_sec: int = 10) -> None:
        if not keys_map:
            raise ValueError("PreviewTokenManager requires at least one signing key.")
        self.keys_map = dict(keys_map)
        self.active_kid = next(iter(self.keys_map.keys()))
        self.ttl_sec = int(ttl_sec)
        self.renew_grace_sec = int(renew_grace_sec)

    @classmethod
    def from_settings(cls, settings: Settings) -> "PreviewTokenManager":
        return cls(
            keys_map=settings.preview_keys_map,
            ttl_sec=settings.preview_token_ttl_sec,
            renew_grace_sec=settings.preview_token_renew_grace_sec,
        )

    def issue_token(
        self,
        *,
        user_id: str,
        doc_id: str,
        pdf_page_index: int,
        token_version: int,
        auth_version: int,
        watermark_id: str,
        sensitivity: str,
        now_ts: Optional[int] = None,
    ) -> str:
        now = int(time.time()) if now_ts is None else int(now_ts)
        header = {"alg": "HS256", "typ": "PVT", "kid": self.active_kid}
        payload = {
            "uid": user_id,
            "did": doc_id,
            "page": int(pdf_page_index),
            "tv": int(token_version),
            "av": int(auth_version),
            "wid": watermark_id,
            "sens": sensitivity,
            "iat": now,
            "exp": now + self.ttl_sec,
        }
        h_b64 = _b64u_enc(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        p_b64 = _b64u_enc(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(self.keys_map[self.active_kid].encode("utf-8"), signing_input, hashlib.sha256).digest()
        return f"{h_b64}.{p_b64}.{_b64u_enc(sig)}"

    def _verify_signature_and_parse(self, token: str) -> Dict[str, Any]:
        parts = (token or "").split(".")
        if len(parts) != 3:
            raise AuthError("预览令牌格式非法。", 401, "INVALID_PREVIEW_TOKEN")
        try:
            header = json.loads(_b64u_dec(parts[0]).decode("utf-8"))
            payload = json.loads(_b64u_dec(parts[1]).decode("utf-8"))
            sig = _b64u_dec(parts[2])
        except Exception as exc:
            raise AuthError("预览令牌解码失败。", 401, "INVALID_PREVIEW_TOKEN") from exc

        if header.get("alg") != "HS256" or header.get("typ") != "PVT":
            raise AuthError("预览令牌算法不受支持。", 401, "INVALID_PREVIEW_TOKEN")
        kid = header.get("kid")
        secret = self.keys_map.get(str(kid))
        if not secret:
            raise AuthError("预览令牌密钥版本无效。", 401, "INVALID_PREVIEW_TOKEN")

        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected_sig):
            raise AuthError("预览令牌签名校验失败。", 401, "INVALID_PREVIEW_TOKEN")
        return payload

    def verify_for_image(
        self,
        token: str,
        *,
        expected_uid: str,
        expected_doc_id: str,
        expected_page: int,
        now_ts: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Strict verification for GET /preview: NO grace period, MUST bind Cookie uid & path."""
        payload = self._verify_signature_and_parse(token)
        now = int(time.time()) if now_ts is None else int(now_ts)
        if int(payload.get("exp", 0)) <= now:
            raise AuthError("预览令牌已过期，请刷新预览。", 401, "TOKEN_EXPIRED")
        if payload.get("uid") != expected_uid:
            raise AuthError("预览令牌与当前登录用户不匹配。", 403, "TOKEN_USER_MISMATCH")
        if payload.get("did") != expected_doc_id or int(payload.get("page", -1)) != int(expected_page):
            raise AuthError("预览令牌与目标文档页码不匹配。", 403, "TOKEN_SCOPE_MISMATCH")
        return payload

    def verify_for_renewal(
        self,
        token: str,
        *,
        expected_uid: str,
        expected_doc_id: str,
        expected_page: int,
        current_token_version: int,
        current_auth_version: int,
        now_ts: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        """Renewal-only verification allowing <=10s grace period to reuse watermark_id."""
        try:
            payload = self._verify_signature_and_parse(token)
        except AuthError:
            return None
        now = int(time.time()) if now_ts is None else int(now_ts)
        if int(payload.get("exp", 0)) + self.renew_grace_sec < now:
            return None
        if payload.get("uid") != expected_uid:
            return None
        if payload.get("did") != expected_doc_id or int(payload.get("page", -1)) != int(expected_page):
            return None
        if int(payload.get("tv", -1)) != int(current_token_version):
            return None
        if int(payload.get("av", -1)) != int(current_auth_version):
            return None
        return payload


class PreviewBaseImageLRU:
    """In-memory lossless PNG LRU cache in rag-app process (STRICTLY L1/L2 only, key includes auth_version)."""

    def __init__(self, max_pages: int = 64, max_bytes: int = 268_435_456, ttl_sec: int = 300) -> None:
        self.max_pages = max_pages
        self.max_bytes = max_bytes
        self.ttl_sec = ttl_sec
        self._store: "OrderedDict[Tuple[str, int, int, int], Tuple[float, bytes]]" = OrderedDict()
        self._total_bytes = 0

    @staticmethod
    def is_cacheable(sensitivity: SensitivityLevel) -> bool:
        return sensitivity in (SensitivityLevel.L1_PUBLIC, SensitivityLevel.L2_INTERNAL)

    def get(
        self,
        *,
        sensitivity: SensitivityLevel,
        doc_id: str,
        auth_version: int,
        pdf_page_index: int,
        dpi: int,
        now_ts: Optional[float] = None,
    ) -> Optional[bytes]:
        if not self.is_cacheable(sensitivity):
            return None
        key = (doc_id, int(auth_version), int(pdf_page_index), int(dpi))
        item = self._store.get(key)
        if item is None:
            return None
        ts, data = item
        now = time.monotonic() if now_ts is None else now_ts
        if now - ts > self.ttl_sec:
            self._store.pop(key, None)
            self._total_bytes -= len(data)
            return None
        self._store.move_to_end(key)
        return data

    def put(
        self,
        *,
        sensitivity: SensitivityLevel,
        doc_id: str,
        auth_version: int,
        pdf_page_index: int,
        dpi: int,
        png_bytes: bytes,
        now_ts: Optional[float] = None,
    ) -> bool:
        if not self.is_cacheable(sensitivity):
            return False
        if len(png_bytes) > self.max_bytes:
            return False
        key = (doc_id, int(auth_version), int(pdf_page_index), int(dpi))
        old = self._store.pop(key, None)
        if old is not None:
            self._total_bytes -= len(old[1])
        now = time.monotonic() if now_ts is None else now_ts
        self._store[key] = (now, png_bytes)
        self._total_bytes += len(png_bytes)
        while len(self._store) > self.max_pages or self._total_bytes > self.max_bytes:
            _, (_, evicted) = self._store.popitem(last=False)
            self._total_bytes -= len(evicted)
        return True

    def invalidate_doc(self, doc_id: str) -> int:
        keys = [k for k in self._store.keys() if k[0] == doc_id]
        for k in keys:
            _, data = self._store.pop(k)
            self._total_bytes -= len(data)
        return len(keys)


class PreviewRendererClient:
    """Async HTTP client talking to isolated preview-renderer container over backend_net."""

    def __init__(self, settings: Settings, guard: OutboundGuard) -> None:
        self.base_url = settings.preview_renderer_url.rstrip("/")
        guard.validate_url(self.base_url)
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=settings.preview_render_timeout_sec + 2.0,
            verify=self.base_url.startswith("https://"),
            trust_env=False,
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def render(self, payload: Dict[str, Any]) -> Tuple[bytes, Dict[str, str]]:
        resp = await self._client.post("/internal/render", json=payload)
        if resp.status_code == 503:
            raise AuthError("预览渲染繁忙，请稍后重试。", 503, "SERVICE_BUSY")
        if resp.status_code == 422:
            raise AuthError("该 PDF 已加密或损坏，暂不支持预览。", 422, "PDF_RENDER_UNSUPPORTED")
        if resp.status_code == 404:
            raise AuthError("原 PDF 文件不存在。", 404, "NOT_FOUND")
        resp.raise_for_status()
        return resp.content, dict(resp.headers)
