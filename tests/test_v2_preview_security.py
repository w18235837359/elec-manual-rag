"""V2.0 Step 4 security suite: 28 table-driven (7x4) RBAC matrix cases + 14 penetration cases (= 42 total)."""

from __future__ import annotations

import unittest

from app.core.auth import AuthError
from app.core.config import SensitivityLevel, UserRole
from app.preview.service import (
    PreviewBaseImageLRU,
    PreviewTokenManager,
    can_role_preview_sensitivity,
    generate_watermark_id,
)


class TestV2PreviewSecuritySuite(unittest.TestCase):
    def setUp(self) -> None:
        self.mgr = PreviewTokenManager(
            keys_map={
                "pk2": "NEW_ROTATED_PREVIEW_SECRET_KEY_2026_V2",
                "pk1": "OLD_PREVIOUS_PREVIEW_SECRET_KEY_2026_V1",
            },
            ttl_sec=30,
            renew_grace_sec=10,
        )

    # =========================================================================
    # Part 1: 28 Table-Driven Permission Matrix Cases (7 roles x 4 sensitivities)
    # =========================================================================
    def test_28_table_driven_7_roles_x_4_sensitivities_matrix(self) -> None:
        # Default (no explicit grant, same_dept=True for rd_engineer & doc_admin)
        expected_matrix = {
            (UserRole.GUEST_VIEWER, SensitivityLevel.L1_PUBLIC): True,
            (UserRole.GUEST_VIEWER, SensitivityLevel.L2_INTERNAL): False,
            (UserRole.GUEST_VIEWER, SensitivityLevel.L3_CONFIDENTIAL): False,
            (UserRole.GUEST_VIEWER, SensitivityLevel.L4_RESTRICTED): False,
            (UserRole.FIELD_ENGINEER, SensitivityLevel.L1_PUBLIC): True,
            (UserRole.FIELD_ENGINEER, SensitivityLevel.L2_INTERNAL): True,
            (UserRole.FIELD_ENGINEER, SensitivityLevel.L3_CONFIDENTIAL): False,
            (UserRole.FIELD_ENGINEER, SensitivityLevel.L4_RESTRICTED): False,
            (UserRole.RD_ENGINEER, SensitivityLevel.L1_PUBLIC): True,
            (UserRole.RD_ENGINEER, SensitivityLevel.L2_INTERNAL): True,
            (UserRole.RD_ENGINEER, SensitivityLevel.L3_CONFIDENTIAL): True,
            (UserRole.RD_ENGINEER, SensitivityLevel.L4_RESTRICTED): False,
            (UserRole.DOC_ADMIN, SensitivityLevel.L1_PUBLIC): True,
            (UserRole.DOC_ADMIN, SensitivityLevel.L2_INTERNAL): True,
            (UserRole.DOC_ADMIN, SensitivityLevel.L3_CONFIDENTIAL): True,
            (UserRole.DOC_ADMIN, SensitivityLevel.L4_RESTRICTED): False,
            (UserRole.SYS_ADMIN, SensitivityLevel.L1_PUBLIC): True,
            (UserRole.SYS_ADMIN, SensitivityLevel.L2_INTERNAL): False,
            (UserRole.SYS_ADMIN, SensitivityLevel.L3_CONFIDENTIAL): False,
            (UserRole.SYS_ADMIN, SensitivityLevel.L4_RESTRICTED): False,
            (UserRole.SEC_ADMIN, SensitivityLevel.L1_PUBLIC): True,
            (UserRole.SEC_ADMIN, SensitivityLevel.L2_INTERNAL): False,
            (UserRole.SEC_ADMIN, SensitivityLevel.L3_CONFIDENTIAL): False,
            (UserRole.SEC_ADMIN, SensitivityLevel.L4_RESTRICTED): False,
            (UserRole.AUDITOR, SensitivityLevel.L1_PUBLIC): False,
            (UserRole.AUDITOR, SensitivityLevel.L2_INTERNAL): False,
            (UserRole.AUDITOR, SensitivityLevel.L3_CONFIDENTIAL): False,
            (UserRole.AUDITOR, SensitivityLevel.L4_RESTRICTED): False,
        }
        self.assertEqual(len(expected_matrix), 28)
        for (role, sens), expected in expected_matrix.items():
            with self.subTest(role=role.value, sensitivity=sens.value):
                actual = can_role_preview_sensitivity(
                    role,
                    sens,
                    same_dept=(role in (UserRole.RD_ENGINEER, UserRole.DOC_ADMIN)),
                    has_explicit_grant=False,
                )
                self.assertEqual(actual, expected)

    # =========================================================================
    # Part 2: 14 Behavioral Security & Anti-Bypass Penetration Cases
    # =========================================================================
    def test_pen_01_auditor_denied_even_with_explicit_grant(self) -> None:
        self.assertFalse(
            can_role_preview_sensitivity(
                UserRole.AUDITOR, SensitivityLevel.L1_PUBLIC, same_dept=True, has_explicit_grant=True
            )
        )

    def test_pen_02_rd_engineer_blocked_from_other_dept_l3(self) -> None:
        self.assertFalse(
            can_role_preview_sensitivity(
                UserRole.RD_ENGINEER, SensitivityLevel.L3_CONFIDENTIAL, same_dept=False, has_explicit_grant=False
            )
        )

    def test_pen_03_sec_admin_can_access_l4_only_with_dual_grant(self) -> None:
        self.assertFalse(
            can_role_preview_sensitivity(UserRole.SEC_ADMIN, SensitivityLevel.L4_RESTRICTED, has_explicit_grant=False)
        )
        self.assertTrue(
            can_role_preview_sensitivity(UserRole.SEC_ADMIN, SensitivityLevel.L4_RESTRICTED, has_explicit_grant=True)
        )

    def test_pen_04_stolen_preview_token_rejected_when_cookie_uid_differs(self) -> None:
        wid = generate_watermark_id()
        tok = self.mgr.issue_token(
            user_id="u_alice", doc_id="doc_1", pdf_page_index=15,
            token_version=1, auth_version=1, watermark_id=wid, sensitivity="L3_CONFIDENTIAL", now_ts=1000,
        )
        with self.assertRaises(AuthError) as ctx:
            self.mgr.verify_for_image(tok, expected_uid="u_bob", expected_doc_id="doc_1", expected_page=15, now_ts=1005)
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "TOKEN_USER_MISMATCH")

    def test_pen_05_token_scoped_to_single_doc_and_page_cannot_be_reused_on_other_page(self) -> None:
        tok = self.mgr.issue_token(
            user_id="u_alice", doc_id="doc_1", pdf_page_index=15,
            token_version=1, auth_version=1, watermark_id=generate_watermark_id(), sensitivity="L2_INTERNAL", now_ts=1000,
        )
        with self.assertRaises(AuthError) as ctx:
            self.mgr.verify_for_image(tok, expected_uid="u_alice", expected_doc_id="doc_1", expected_page=16, now_ts=1005)
        self.assertEqual(ctx.exception.code, "TOKEN_SCOPE_MISMATCH")

    def test_pen_06_get_preview_has_zero_grace_period_after_30s_expiry(self) -> None:
        tok = self.mgr.issue_token(
            user_id="u_alice", doc_id="doc_1", pdf_page_index=15,
            token_version=1, auth_version=1, watermark_id=generate_watermark_id(), sensitivity="L3_CONFIDENTIAL", now_ts=1000,
        )
        # Valid at t=1029
        self.mgr.verify_for_image(tok, expected_uid="u_alice", expected_doc_id="doc_1", expected_page=15, now_ts=1029)
        # Strictly rejected at t=1030 (even 1s into renewal grace window!)
        with self.assertRaises(AuthError) as ctx:
            self.mgr.verify_for_image(tok, expected_uid="u_alice", expected_doc_id="doc_1", expected_page=15, now_ts=1030)
        self.assertEqual(ctx.exception.code, "TOKEN_EXPIRED")

    def test_pen_07_renewal_reuses_watermark_id_within_10s_grace_window(self) -> None:
        wid = generate_watermark_id()
        tok = self.mgr.issue_token(
            user_id="u_alice", doc_id="doc_1", pdf_page_index=15,
            token_version=2, auth_version=3, watermark_id=wid, sensitivity="L3_CONFIDENTIAL", now_ts=1000,
        )
        # Renewal at t=1035 (within 10s grace) -> succeeds & preserves wid
        renewed = self.mgr.verify_for_renewal(
            tok, expected_uid="u_alice", expected_doc_id="doc_1", expected_page=15,
            current_token_version=2, current_auth_version=3, now_ts=1035,
        )
        self.assertIsNotNone(renewed)
        assert renewed is not None
        self.assertEqual(renewed["wid"], wid)
        # Past 10s grace (t=1041) -> renewal refused
        self.assertIsNone(
            self.mgr.verify_for_renewal(
                tok, expected_uid="u_alice", expected_doc_id="doc_1", expected_page=15,
                current_token_version=2, current_auth_version=3, now_ts=1041,
            )
        )

    def test_pen_08_revocation_bumps_token_version_blocks_renewal_within_30s(self) -> None:
        tok = self.mgr.issue_token(
            user_id="u_alice", doc_id="doc_1", pdf_page_index=15,
            token_version=2, auth_version=3, watermark_id=generate_watermark_id(), sensitivity="L3_CONFIDENTIAL", now_ts=1000,
        )
        # User revoked -> token_version bumped to 3 -> renewal rejected!
        self.assertIsNone(
            self.mgr.verify_for_renewal(
                tok, expected_uid="u_alice", expected_doc_id="doc_1", expected_page=15,
                current_token_version=3, current_auth_version=3, now_ts=1025,
            )
        )

    def test_pen_09_sensitivity_upgrade_bumps_auth_version_blocks_renewal(self) -> None:
        tok = self.mgr.issue_token(
            user_id="u_alice", doc_id="doc_1", pdf_page_index=15,
            token_version=2, auth_version=3, watermark_id=generate_watermark_id(), sensitivity="L2_INTERNAL", now_ts=1000,
        )
        self.assertIsNone(
            self.mgr.verify_for_renewal(
                tok, expected_uid="u_alice", expected_doc_id="doc_1", expected_page=15,
                current_token_version=2, current_auth_version=4, now_ts=1025,
            )
        )

    def test_pen_10_forged_signature_or_wrong_key_rejected(self) -> None:
        other_mgr = PreviewTokenManager(keys_map={"pk2": "COMPLETELY_DIFFERENT_ATTACKER_SECRET_KEY"})
        fake_tok = other_mgr.issue_token(
            user_id="u_alice", doc_id="doc_1", pdf_page_index=15,
            token_version=1, auth_version=1, watermark_id=generate_watermark_id(), sensitivity="L1_PUBLIC", now_ts=1000,
        )
        with self.assertRaises(AuthError):
            self.mgr.verify_for_image(fake_tok, expected_uid="u_alice", expected_doc_id="doc_1", expected_page=15, now_ts=1005)

    def test_pen_11_key_rotation_accepts_previous_kid_gracefully(self) -> None:
        old_mgr = PreviewTokenManager(keys_map={"pk1": "OLD_PREVIOUS_PREVIEW_SECRET_KEY_2026_V1"})
        tok = old_mgr.issue_token(
            user_id="u_alice", doc_id="doc_1", pdf_page_index=1,
            token_version=1, auth_version=1, watermark_id=generate_watermark_id(), sensitivity="L1_PUBLIC", now_ts=1000,
        )
        claims = self.mgr.verify_for_image(tok, expected_uid="u_alice", expected_doc_id="doc_1", expected_page=1, now_ts=1010)
        self.assertEqual(claims["uid"], "u_alice")

    def test_pen_12_lru_strictly_refuses_caching_l3_and_l4_base_images(self) -> None:
        lru = PreviewBaseImageLRU(max_pages=4, max_bytes=1024 * 1024, ttl_sec=300)
        self.assertFalse(
            lru.put(sensitivity=SensitivityLevel.L3_CONFIDENTIAL, doc_id="d1", auth_version=1, pdf_page_index=1, dpi=150, png_bytes=b"PNG")
        )
        self.assertFalse(
            lru.put(sensitivity=SensitivityLevel.L4_RESTRICTED, doc_id="d2", auth_version=1, pdf_page_index=1, dpi=150, png_bytes=b"PNG")
        )
        self.assertIsNone(
            lru.get(sensitivity=SensitivityLevel.L3_CONFIDENTIAL, doc_id="d1", auth_version=1, pdf_page_index=1, dpi=150)
        )

    def test_pen_13_lru_key_includes_auth_version_so_sensitivity_upgrade_invalidates_immediately(self) -> None:
        lru = PreviewBaseImageLRU(max_pages=4, max_bytes=1024 * 1024, ttl_sec=300)
        self.assertTrue(
            lru.put(sensitivity=SensitivityLevel.L1_PUBLIC, doc_id="d1", auth_version=1, pdf_page_index=5, dpi=150, png_bytes=b"PNG_DATA", now_ts=100.0)
        )
        self.assertEqual(
            lru.get(sensitivity=SensitivityLevel.L1_PUBLIC, doc_id="d1", auth_version=1, pdf_page_index=5, dpi=150, now_ts=110.0),
            b"PNG_DATA",
        )
        # Document family auth_version bumped to 2 -> cache miss immediately!
        self.assertIsNone(
            lru.get(sensitivity=SensitivityLevel.L1_PUBLIC, doc_id="d1", auth_version=2, pdf_page_index=5, dpi=150, now_ts=110.0)
        )

    def test_pen_14_watermark_id_is_opaque_64bit_hex_with_zero_pii(self) -> None:
        wid = generate_watermark_id()
        self.assertEqual(len(wid), 16)
        int(wid, 16)  # valid hex


if __name__ == "__main__":
    unittest.main()
