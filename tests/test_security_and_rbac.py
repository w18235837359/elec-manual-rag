"""Security, RBAC Three-Officer Separation, Anti-Bypass, Cipher, and Config Hard-Budget Tests."""

from __future__ import annotations

import unittest

from pydantic import ValidationError

from app.core.auth import (
    AuthError,
    JWTManager,
    UserContext,
    assert_can_manage_documents,
    assert_can_query_business_rag,
    assert_password_changed,
    assert_valid_grant_request,
    can_user_access_family,
    filter_history_messages_by_access,
    hash_password,
    requires_dual_password_reset_approval,
    verify_password,
)
from app.core.config import SensitivityLevel, Settings, UserRole
from app.core.security import (
    FieldCipher,
    OutboundGuard,
    OutboundSecurityError,
    compute_audit_row_hash,
    redact_summary,
    validate_pdf_upload,
)


def _make_user(
    role: UserRole,
    user_id: str = "u_test",
    dept: str = "drive_rd",
    managed: tuple[str, ...] = (),
    must_change: bool = False,
) -> UserContext:
    return UserContext(
        user_id=user_id,
        username=user_id,
        role=role,
        department=dept,
        managed_departments=managed,
        is_active=True,
        must_change_password=must_change,
        token_version=1,
    )


class TestSecurityAndRBAC(unittest.TestCase):
    def test_config_rejects_context_window_overflow(self) -> None:
        # B-profile 4096 MUST fail fast if budgets exceed 4096!
        with self.assertRaises(ValidationError):
            Settings(
                llm_context_length=4096,
                max_system_tokens=450,
                max_history_tokens=500,
                max_context_tokens=3500,  # exceeds 4096 when combined with output!
                max_safety_tokens=250,
                max_output_tokens=768,
            )

    def test_config_rejects_non_compliant_retention_under_180_days(self) -> None:
        with self.assertRaises(ValidationError):
            Settings(audit_log_retention_days=90)
        with self.assertRaises(ValidationError):
            Settings(tombstone_purge_days=30)

    def test_outbound_guard_blocks_external_hosts(self) -> None:
        guard = OutboundGuard(allowed_hosts={"qdrant", "model-service", "host.docker.internal"})
        self.assertEqual(guard.validate_url("http://qdrant:6333"), "http://qdrant:6333")
        self.assertEqual(guard.validate_url("http://192.168.1.50:30000/v1"), "http://192.168.1.50:30000/v1")
        with self.assertRaises(OutboundSecurityError):
            guard.validate_url("https://api.openai.com/v1/chat/completions")
        with self.assertRaises(OutboundSecurityError):
            guard.validate_url("http://8.8.8.8:8080")

        # Strict prod profile disables host.docker.internal
        prod_settings = Settings(allow_host_docker_internal=False)
        prod_guard = OutboundGuard.from_settings(prod_settings)
        with self.assertRaises(OutboundSecurityError):
            prod_guard.validate_url("http://host.docker.internal:11434")

    def test_field_cipher_aes256_gcm_rotation_and_aad(self) -> None:
        cipher = FieldCipher(
            {
                "v2": "NEW_ROTATED_SECRET_KEY_AT_LEAST_32_CHARS",
                "v1": "OLD_SECRET_KEY_AT_LEAST_32_CHARS_LONG",
            }
        )
        ver, blob = cipher.encrypt_json({"answer": "380V 内部参数"}, aad="messages:m1")
        self.assertEqual(ver, "v2")
        dec = cipher.decrypt_json(ver, blob, aad="messages:m1")
        self.assertEqual(dec["answer"], "380V 内部参数")
        # Tampered AAD must fail authentication
        with self.assertRaises(Exception):
            cipher.decrypt_json(ver, blob, aad="messages:m2")

    def test_jwt_hs256_and_key_rotation(self) -> None:
        mgr_old = JWTManager({"k1": "SECRET_KEY_ONE_OVER_32_CHARACTERS_LONG"})
        user = _make_user(UserRole.FIELD_ENGINEER)
        tok, _ = mgr_old.create_token(user)
        # Rotated manager still verifies k1 tokens
        mgr_rot = JWTManager(
            {
                "k2": "SECRET_KEY_TWO_OVER_32_CHARACTERS_LONG",
                "k1": "SECRET_KEY_ONE_OVER_32_CHARACTERS_LONG",
            }
        )
        claims = mgr_rot.decode_token(tok)
        self.assertEqual(claims["sub"], user.user_id)
        self.assertEqual(claims["ver"], 1)

    def test_password_hash_and_verify(self) -> None:
        h = hash_password("StrongPass@2026!")
        self.assertTrue(verify_password("StrongPass@2026!", h))
        self.assertFalse(verify_password("WrongPass@2026!", h))

    def test_antibypass_1_version_upload_cannot_downgrade_sensitivity(self) -> None:
        doc_admin = _make_user(UserRole.DOC_ADMIN, managed=("drive_rd",))
        # Uploading L1 into an existing L3 family must be BLOCKED!
        with self.assertRaises(AuthError) as ctx:
            assert_can_manage_documents(
                user=doc_admin,
                target_sensitivity=SensitivityLevel.L1_PUBLIC,
                target_departments=["drive_rd"],
                existing_family_sensitivity=SensitivityLevel.L3_CONFIDENTIAL,
            )
        self.assertEqual(ctx.exception.code, "SENSITIVITY_DOWNGRADE_BLOCKED")

        # Uploading L3 into L3 family within managed_departments succeeds
        assert_can_manage_documents(
            user=doc_admin,
            target_sensitivity=SensitivityLevel.L3_CONFIDENTIAL,
            target_departments=["drive_rd"],
            existing_family_sensitivity=SensitivityLevel.L3_CONFIDENTIAL,
        )

        # Out-of-managed department L3 upload is BLOCKED
        with self.assertRaises(AuthError) as ctx2:
            assert_can_manage_documents(
                user=doc_admin,
                target_sensitivity=SensitivityLevel.L3_CONFIDENTIAL,
                target_departments=["other_dept"],
                existing_family_sensitivity=None,
            )
        self.assertEqual(ctx2.exception.code, "OUT_OF_MANAGED_DEPARTMENTS")

    def test_antibypass_2_high_sensitivity_reset_and_forced_pw_change(self) -> None:
        self.assertTrue(requires_dual_password_reset_approval(UserRole.RD_ENGINEER, False))
        self.assertTrue(requires_dual_password_reset_approval(UserRole.FIELD_ENGINEER, True))
        self.assertFalse(requires_dual_password_reset_approval(UserRole.FIELD_ENGINEER, False))

        # User with one-time password cannot access business RAG until password changed
        temp_user = _make_user(UserRole.RD_ENGINEER, must_change=True)
        with self.assertRaises(AuthError) as ctx:
            assert_password_changed(temp_user)
        self.assertEqual(ctx.exception.code, "PASSWORD_CHANGE_REQUIRED")

    def test_antibypass_3_no_self_grant_and_l4_dual_approval(self) -> None:
        with self.assertRaises(AuthError) as ctx1:
            assert_valid_grant_request("u_sec1", "u_sec1", None, SensitivityLevel.L3_CONFIDENTIAL)
        self.assertEqual(ctx1.exception.code, "SELF_GRANT_FORBIDDEN")

        with self.assertRaises(AuthError) as ctx2:
            assert_valid_grant_request("u_rd1", "u_sec1", None, SensitivityLevel.L4_RESTRICTED)
        self.assertEqual(ctx2.exception.code, "L4_REQUIRES_DUAL_APPROVAL")

        with self.assertRaises(AuthError) as ctx3:
            assert_valid_grant_request("u_rd1", "u_sec1", "u_sec1", SensitivityLevel.L4_RESTRICTED)
        self.assertEqual(ctx3.exception.code, "DUPLICATE_APPROVER")

        # Valid distinct dual approval passes
        assert_valid_grant_request("u_rd1", "u_sec1", "u_owner", SensitivityLevel.L4_RESTRICTED)

    def test_three_officer_auditor_cannot_query_business_rag_or_access_families(self) -> None:
        auditor = _make_user(UserRole.AUDITOR)
        with self.assertRaises(AuthError) as ctx:
            assert_can_query_business_rag(auditor)
        self.assertEqual(ctx.exception.code, "AUDITOR_NO_BUSINESS_ACCESS")
        self.assertFalse(
            can_user_access_family(auditor, "fam1", SensitivityLevel.L1_PUBLIC, [], {"fam1"})
        )

    def test_antibypass_4_encrypted_history_and_revoked_access_masking(self) -> None:
        cipher = FieldCipher({"v1": "HISTORY_ENC_KEY_OVER_32_CHARS_LONG_2026"})
        ver, blob = cipher.encrypt_json(
            {"content": "L3 内部调试密码为 8842", "citations": [{"index": 1}], "safety_warnings": []},
            aad="messages:m_l3",
        )
        raw_msgs = [
            {
                "message_id": "m_l1",
                "role": "user",
                "content": "MD500 基本参数",
                "referenced_doc_family_ids": ["fam_public"],
            },
            {
                "message_id": "m_l3",
                "role": "assistant",
                "content": None,
                "enc_key_version": ver,
                "encrypted_payload": blob,
                "referenced_doc_family_ids": ["fam_secret_l3"],
            },
        ]

        # When user still holds permission to fam_secret_l3 -> decrypted cleanly
        ui_ok, hist_ok = filter_history_messages_by_access(raw_msgs, {"fam_public", "fam_secret_l3"}, cipher)
        self.assertIn("8842", ui_ok[1]["content"])
        self.assertEqual(len(hist_ok), 2)

        # When user's permission to fam_secret_l3 is REVOKED -> masked in UI & dropped from LLM history!
        ui_rev, hist_rev = filter_history_messages_by_access(raw_msgs, {"fam_public"}, cipher)
        self.assertEqual(ui_rev[1]["content"], "内容因权限变更不可见")
        self.assertTrue(ui_rev[1]["revoked"])
        self.assertEqual(len(hist_rev), 1)
        self.assertNotIn("8842", str(hist_rev))

    def test_pdf_magic_validation_redaction_and_audit_hash(self) -> None:
        with self.assertRaises(ValueError):
            validate_pdf_upload("manual.pdf", b"NOT_A_PDF_HEADER")
        digest = validate_pdf_upload("manual.pdf", b"%PDF-1.4\nhello")
        self.assertEqual(len(digest), 64)

        red = redact_summary("设备IP 10.20.30.40 额定电压 380V 密码:abc12345", is_high_sensitivity=True)
        self.assertNotIn("10.20.30.40", red)
        self.assertNotIn("380V", red)
        self.assertNotIn("abc12345", red)

        h1 = compute_audit_row_hash("GENESIS", {"action": "UPLOAD", "id": "1"})
        h2 = compute_audit_row_hash(h1, {"action": "DELETE", "id": "2"})
        self.assertNotEqual(h1, h2)
        self.assertEqual(len(h2), 64)


if __name__ == "__main__":
    unittest.main()
