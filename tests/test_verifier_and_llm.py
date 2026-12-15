"""Tests for DeterministicVerifier (normalization, TPR/FPR), hard context budgets, and Qwen3 think stripping."""

from __future__ import annotations

import unittest

from app.core.config import Settings
from app.core.security import OutboundGuard
from app.generation.llm_client import LocalLLMClient, StreamThinkStripper, strip_think_blocks
from app.generation.prompts import build_budgeted_messages
from app.generation.verifier import DeterministicVerifier


class TestVerifierBudgetAndLLM(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = DeterministicVerifier()

    def test_verifier_passes_unit_range_fullwidth_and_chinese_numeral_equivalences(self) -> None:
        ctx = ["MD500 额定输入电压 380~480V，额定功率 0.5kW，额定电流 1A，拆盖前须断电等待 5分钟，防护等级 IP65。"]
        # Equivalences: fullwidth ３８０－４８０Ｖ, 500W==0.5kW, 1000mA==1A, 五分钟==5分钟, 300s==5分钟
        ans = "MD500 输入电压 ３８０-４８０ V，功率 500W，电流 1000mA，拆盖前需断电等待五分钟（300s），防护 IP65 [1]。"
        rep = self.verifier.verify(ans, ctx, num_citations=1, strict_mode=True)
        self.assertTrue(rep.passed, f"Unexpected warnings: {rep.warnings}")
        self.assertFalse(rep.strict_should_downgrade)

    def test_verifier_catches_tampered_voltage_fault_code_and_fake_citation(self) -> None:
        ctx = ["MD500 额定输入电压 380~480V，报 E.OC1 表示加速过流。"]
        ans = "MD500 输入电压 690V，故障码 E.OC9 表示过压 [4]。"
        rep = self.verifier.verify(ans, ctx, num_citations=1, strict_mode=True)
        self.assertFalse(rep.passed)
        self.assertTrue(rep.strict_should_downgrade)
        self.assertEqual(rep.invalid_citations, [4])
        self.assertIn("690V", rep.ungrounded_params)
        self.assertIn("EOC9", rep.ungrounded_codes)

    def test_b_profile_4096_hard_context_budget_prunes_overflow_safely(self) -> None:
        b_settings = Settings(
            hardware_profile="demo_3060",
            llm_context_length=4096,
            max_system_tokens=450,
            max_history_tokens=500,
            max_context_tokens=1800,
            max_safety_tokens=250,
            max_output_tokens=768,
        )
        long_history = [{"role": "user", "content": "历史问题 " * 80} for _ in range(8)]
        long_ctx = [(i, f"[{i}] " + "额定参数表格内容 380V 15A " * 120) for i in range(1, 5)]
        budgeted = build_budgeted_messages(b_settings, "MD500 电压是多少？", long_history, long_ctx)

        self.assertLessEqual(
            budgeted.estimated_prompt_tokens + b_settings.max_output_tokens,
            b_settings.llm_context_length,
        )
        self.assertGreater(budgeted.pruned_history_count, 0)

    def test_qwen3_thinking_disabled_in_sglang_and_ollama_payloads(self) -> None:
        settings_sg = Settings(llm_provider="sglang", llm_base_url="http://sglang:30000/v1", llm_enable_thinking=False)
        client_sg = LocalLLMClient(settings_sg, OutboundGuard.from_settings(settings_sg))
        sg_payload = client_sg.build_sglang_payload([{"role": "user", "content": "hi"}], max_tokens=256)
        self.assertEqual(sg_payload["chat_template_kwargs"], {"enable_thinking": False})

        settings_ol = Settings(llm_provider="ollama", llm_base_url="http://host.docker.internal:11434", llm_enable_thinking=False)
        client_ol = LocalLLMClient(settings_ol, OutboundGuard.from_settings(settings_ol))
        ol_payload = client_ol.build_ollama_payload([{"role": "user", "content": "hi"}], max_tokens=256)
        self.assertFalse(ol_payload["think"])
        self.assertEqual(ol_payload["options"]["num_ctx"], 4096)

    def test_streaming_think_tag_stripper_handles_split_chunks(self) -> None:
        self.assertEqual(strip_think_blocks("<think>internal chain</think>\n最终答案 [1]"), "最终答案 [1]")

        stripper = StreamThinkStripper()
        chunks = ["<thi", "nk>秘密推理", "过程...</th", "ink>\nMD500 电压为 ", "380V [1]。"]
        out = "".join(stripper.feed(c) for c in chunks) + stripper.flush()
        self.assertEqual(out, "MD500 电压为 380V [1]。")


if __name__ == "__main__":
    unittest.main()
