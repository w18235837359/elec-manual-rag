"""Security guards: outbound URL allowlist, AES-256-GCM field cipher, redaction, and PDF validation."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from typing import Any, Dict, Optional, Set, Tuple
from urllib.parse import urlparse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import Settings, parse_versioned_secrets


class OutboundSecurityError(RuntimeError):
    """Raised when an outbound HTTP target violates the private intranet allowlist."""


class OutboundGuard:
    """Application-layer defense-in-depth guard preventing unauthorized external egress.

    Note: In production this pairs with Docker `backend_net (internal: true)` for pure backend
    services and host `iptables / DOCKER-USER` rules for `rag-app`.
    """

    def __init__(self, allowed_hosts: Set[str], allow_private_ips: bool = True) -> None:
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.allow_private_ips = allow_private_ips

    @classmethod
    def from_settings(cls, settings: Settings) -> "OutboundGuard":
        hosts = set(settings.allowed_outbound_host_set)
        hosts.add("preview-renderer")
        hosts.add("ocr-service")
        hosts.add("cloud-llm-gateway")
        return cls(allowed_hosts=hosts)

    def validate_url(self, url: str) -> str:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            raise OutboundSecurityError(f"Unsupported outbound scheme: {parsed.scheme!r}")
        host = (parsed.hostname or "").strip().lower()
        if not host:
            raise OutboundSecurityError(f"Empty host in outbound URL: {url!r}")

        if host in self.allowed_hosts:
            return url

        # Allow explicit RFC1918 / loopback IP literals only when explicitly permitted
        if self.allow_private_ips:
            try:
                ip_obj = ipaddress.ip_address(host)
                if ip_obj.is_private or ip_obj.is_loopback:
                    return url
            except ValueError:
                pass

        raise OutboundSecurityError(
            f"Outbound request blocked by security policy: host '{host}' is not in intranet allowlist."
        )


class FieldCipher:
    """Versioned AES-256-GCM cipher for encrypting L3/L4 content in query_traces and messages.

    Residual risk note: Because the application holds decryption keys in process memory, this
    protects against backup/archive leakage and raw DB account inspection, NOT host root compromise.
    """

    NONCE_LEN = 12

    def __init__(self, key_map: Dict[str, str]) -> None:
        if not key_map:
            raise ValueError("FieldCipher requires at least one encryption key.")
        self._keys: Dict[str, bytes] = {
            ver: hashlib.sha256(secret.encode("utf-8")).digest()
            for ver, secret in key_map.items()
        }
        self.active_version: str = next(iter(self._keys.keys()))

    @classmethod
    def from_settings(cls, settings: Settings) -> "FieldCipher":
        return cls(parse_versioned_secrets(settings.trace_enc_keys))

    def encrypt_json(self, payload: Dict[str, Any], aad: str = "") -> Tuple[str, bytes]:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        nonce = os.urandom(self.NONCE_LEN)
        aesgcm = AESGCM(self._keys[self.active_version])
        ciphertext = aesgcm.encrypt(nonce, raw, aad.encode("utf-8") if aad else None)
        return self.active_version, nonce + ciphertext

    def decrypt_json(self, key_version: str, blob: bytes, aad: str = "") -> Dict[str, Any]:
        if key_version not in self._keys:
            raise KeyError(f"Unknown encryption key version: {key_version!r}")
        if len(blob) <= self.NONCE_LEN:
            raise ValueError("Corrupted encrypted payload.")
        nonce = blob[: self.NONCE_LEN]
        ciphertext = blob[self.NONCE_LEN :]
        aesgcm = AESGCM(self._keys[key_version])
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad.encode("utf-8") if aad else None)
        return json.loads(plaintext.decode("utf-8"))


# Deterministic rule-based redaction for auditor-safe trace summaries (zero LLM cost).
_REDACT_PATTERNS = [
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[IP]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL]"),
    (re.compile(r"(?i)(?:password|passwd|pwd|密码|口令|密钥|pin)\s*[:：=]?\s*\S+"), "[SECRET]"),
    (re.compile(r"\b(?:SN|S/N|序列号)[-:\s]?[A-Za-z0-9]{6,}\b", re.IGNORECASE), "[SERIAL]"),
    (re.compile(r"\b\d{11}\b"), "[PHONE]"),
]


def redact_summary(text: str, max_len: int = 80, is_high_sensitivity: bool = False) -> str:
    """Create a deterministic, auditor-safe redacted summary without invoking any LLM."""
    cleaned = " ".join((text or "").split())
    for pattern, repl in _REDACT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    if is_high_sensitivity:
        # For L3/L4 queries, also mask standalone multi-digit numbers so custom parameters do not leak.
        cleaned = re.sub(r"\b\d+(?:\.\d+)?\s*(?:kV|V|kW|W|mA|A|Hz|Ω|kΩ|N·m)\b", "[PARAM]", cleaned, flags=re.IGNORECASE)
        cleaned = f"[L3/L4已脱敏] {cleaned}"
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def validate_pdf_upload(filename: str, content: bytes, max_size_mb: int = 100) -> str:
    """Validate uploaded PDF filename, size cap, and '%PDF-' magic header; return SHA-256 hex."""
    if not filename or not filename.lower().endswith(".pdf"):
        raise ValueError("仅支持上传 .pdf 格式的电气设备说明书。")
    if not content:
        raise ValueError("上传文件为空。")
    max_bytes = max_size_mb * 1024 * 1024
    if len(content) > max_bytes:
        raise ValueError(f"文件大小超过限制（最大 {max_size_mb} MB）。")
    if not content[:5] == b"%PDF-":
        raise ValueError("文件头校验失败：不是合法的 PDF 文件（缺少 %PDF- 魔数）。")
    return hashlib.sha256(content).hexdigest()


def compute_audit_row_hash(prev_hash: str, canonical_payload: Dict[str, Any]) -> str:
    """Compute SHA-256 hash chain link for admin_audit_logs."""
    serialized = json.dumps(canonical_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    h = hashlib.sha256()
    h.update(prev_hash.encode("utf-8"))
    h.update(b"|")
    h.update(serialized.encode("utf-8"))
    return h.hexdigest()


def resolve_trusted_client_ip(
    peer_ip: str,
    headers: Dict[str, str],
    trusted_proxies: Set[str],
) -> str:
    """Only trust Nginx-overwritten X-Real-IP when peer_ip is in TRUSTED_PROXY_IPS."""
    if peer_ip in trusted_proxies:
        for k, v in headers.items():
            if k.lower() == "x-real-ip" and v.strip():
                return v.strip()
    return peer_ip or "unknown"
