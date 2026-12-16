"""V2.0 Step 2 foundation tests: preview key separation, trusted X-Real-IP, prod lockdown, migration DDL."""

from __future__ import annotations

import pathlib
import unittest

from app.core.config import Settings
from app.core.security import resolve_trusted_client_ip


class TestV2Foundation(unittest.TestCase):
    def test_preview_token_secret_must_be_separate_from_jwt_secret(self) -> None:
        shared = "k1:SAME_SECRET_SHOULD_BE_REJECTED_BY_VALIDATOR_2026"
        with self.assertRaises(ValueError):
            Settings(
                _env_file=None,
                jwt_secret_keys=shared,
                preview_token_secret_keys=shared,
            )

    def test_production_forbids_seed_demo_users(self) -> None:
        with self.assertRaises(ValueError):
            Settings(
                _env_file=None,
                app_env="production",
                allow_seed_demo_users=True,
            )
        # Valid production config with demo seeding disabled passes
        s = Settings(
            _env_file=None,
            app_env="production",
            allow_seed_demo_users=False,
        )
        self.assertIn("preview-renderer", s.allowed_outbound_host_set)
        self.assertIn("pk1", s.preview_keys_map)

    def test_get_client_ip_only_trusts_x_real_ip_from_trusted_proxy(self) -> None:
        settings = Settings(_env_file=None, trusted_proxy_ips="127.0.0.1,172.18.0.1")

        # Trusted proxy with Nginx-overwritten X-Real-IP -> accepted (ignores spoofed X-Forwarded-For)
        self.assertEqual(
            resolve_trusted_client_ip(
                "172.18.0.1",
                {"X-Real-IP": "10.20.30.40", "X-Forwarded-For": "1.2.3.4"},
                settings.trusted_proxy_ip_set,
            ),
            "10.20.30.40",
        )

        # Untrusted direct client forging X-Real-IP and X-Forwarded-For -> ignored, returns peer IP
        self.assertEqual(
            resolve_trusted_client_ip(
                "10.99.88.77",
                {"X-Real-IP": "10.0.0.1", "X-Forwarded-For": "10.0.0.2"},
                settings.trusted_proxy_ip_set,
            ),
            "10.99.88.77",
        )

    def test_v2_migration_sql_contains_all_required_tables_and_columns(self) -> None:
        mig_path = pathlib.Path(__file__).resolve().parents[1] / "app" / "storage" / "migrations" / "v2_0_schema.sql"
        sql = mig_path.read_text(encoding="utf-8")
        for token in (
            "auth_version",
            "active_index_gen",
            "page_label_map",
            "diagram_pages",
            "index_generation",
            "CREATE TABLE IF NOT EXISTS preview_rate_events",
            "tile_key",
            "CREATE TABLE IF NOT EXISTS preview_watermarks",
            "CREATE TABLE IF NOT EXISTS eval_cases",
            "review_status",
            "content_reviewed_by",
        ):
            self.assertIn(token, sql)
        # V2.0 eval_cases strictly excludes L4_RESTRICTED
        eval_section = sql.split("CREATE TABLE IF NOT EXISTS eval_cases")[1]
        self.assertNotIn("L4_RESTRICTED", eval_section)


if __name__ == "__main__":
    unittest.main()
