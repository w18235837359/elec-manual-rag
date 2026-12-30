"""Query understanding: Turn-1 zero-latency model matching, multi-turn rewrite, and CRAG expansion."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from app.generation.llm_client import LocalLLMClient
from app.ingestion.model_matcher import ModelMatcher
from app.ingestion.safety_extractor import detect_operation_tags

logger = logging.getLogger(__name__)

_REWRITE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "standalone_query": {"type": "string"},
        "detected_models": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["standalone_query", "detected_models"],
    "additionalProperties": False,
}

_CRAG_EXPAND_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "expanded_query": {"type": "string"},
        "relax_model_filter": {"type": "boolean"},
    },
    "required": ["expanded_query", "relax_model_filter"],
    "additionalProperties": False,
}

# Deterministic colloquial -> standard industrial electrical term expansion (zero-LLM fallback too!)
_COLLOQUIAL_TERM_MAP = {
    "跳闸": "过流保护 短路保护 过载报警 脱扣",
    "跳电": "输入端短路 接地故障 漏电保护 过流",
    "烧了": "过温 过流 器件损坏 烧毁",
    "没反应": "无显示 电源未接通 使能信号 启动条件",
    "拆开": "拆盖 拆卸 断电 电容放电",
    "重置": "恢复出厂设置 参数初始化",
}


# Anaphoric / comparative markers indicating current turn genuinely depends on prior conversation
_FOLLOWUP_REFERENCE_TERMS = (
    "它", "这个", "那个", "该型号", "上述", "上面", "刚才", "前面",
    "继续", "还有", "另外", "区别", "对比", "比较", "一样吗", "相同吗", "不同",
)
# 上传新图时，仅显式对比/引用上文才需要多轮改写（“这个图”指代当前新图，不应继承旧设备历史）
_IMAGE_EXPLICIT_HISTORY_TERMS = (
    "上述", "上面", "刚才", "前面", "区别", "对比", "比较", "一样吗", "相同吗", "不同",
)


@dataclass
class ProcessedQuery:
    raw_query: str
    standalone_query: str
    detected_models: List[str]
    operation_tags: List[str]
    query_path: str  # first_turn | multi_turn
    was_rewritten: bool = False
    detected_brands: List[str] = field(default_factory=list)
    unregistered_models: List[str] = field(default_factory=list)


class QueryProcessor:
    """Turn-1 uses pure regex/dict matching (0 ms LLM overhead); multi-turn uses structured JSON rewrite."""

    def __init__(self, llm: LocalLLMClient) -> None:
        self.llm = llm

    async def process(
        self,
        raw_query: str,
        history: Sequence[Dict[str, str]],
        matcher: ModelMatcher,
        selected_models: Optional[Sequence[str]] = None,
        has_image: bool = False,
    ) -> ProcessedQuery:
        direct_models = matcher.extract_models(raw_query)
        direct_brands = matcher.extract_brands(raw_query)
        unreg_models = matcher.extract_unregistered_model_candidates(raw_query)
        merged_models: List[str] = []
        for m in list(selected_models or []) + direct_models:
            if m and m not in merged_models:
                merged_models.append(m)

        op_tags = detect_operation_tags(raw_query)

        # Turn 1 OR self-contained explicit-model query OR fresh image upload without explicit comparison/followup:
        # Skip LLM multi-turn rewrite to guarantee 0ms overhead and prevent cross-device history contamination!
        has_followup_ref = any(tok in raw_query for tok in _FOLLOWUP_REFERENCE_TERMS)
        image_needs_history = any(tok in raw_query for tok in _IMAGE_EXPLICIT_HISTORY_TERMS)
        if not history or (has_image and not image_needs_history) or ((direct_models or unreg_models) and not has_followup_ref):
            return ProcessedQuery(
                raw_query=raw_query,
                standalone_query=raw_query,
                detected_models=merged_models,
                operation_tags=op_tags,
                query_path="first_turn",
                was_rewritten=False,
                detected_brands=direct_brands,
                unregistered_models=unreg_models,
            )

        # Multi-turn: inherit models from recent history deterministically first
        hist_models: List[str] = []
        for msg in reversed(history[-4:]):
            found = matcher.extract_models(msg.get("content", ""))
            for m in found:
                if m not in hist_models:
                    hist_models.append(m)
            if hist_models:
                break

        standalone = raw_query
        was_rewritten = False
        try:
            recent_lines = "\n".join(
                f"{m['role']}: {m['content'][:220]}" for m in history[-4:]
            )
            prompt_msgs = [
                {
                    "role": "system",
                    "content": (
                        "你是电气设备检索查询改写器。根据最近对话历史，将用户当前追问改写为语义完整的独立检索问句，"
                        "保留所有设备型号、故障码和端子号，严禁编造历史中未出现的新型号。输出严格 JSON。"
                    ),
                },
                {
                    "role": "user",
                    "content": f"对话历史：\n{recent_lines}\n\n当前追问：{raw_query}",
                },
            ]
            parsed = await self.llm.complete_json(prompt_msgs, json_schema=_REWRITE_SCHEMA, max_tokens=180)
            if parsed.get("standalone_query"):
                standalone = str(parsed["standalone_query"]).strip()
                was_rewritten = standalone != raw_query
            is_comparison = any(tok in raw_query for tok in ("区别", "对比", "比较", "一样吗", "相同吗", "不同"))
            if not direct_models or is_comparison:
                for m in parsed.get("detected_models") or []:
                    # Verify LLM-emitted model against dictionary or direct mentions
                    validated = matcher.extract_models(str(m))
                    for vm in validated:
                        if vm not in merged_models:
                            merged_models.append(vm)
        except Exception as exc:
            logger.warning("Multi-turn LLM rewrite failed, falling back to deterministic merge: %s", exc)
            if not merged_models and hist_models:
                standalone = f"{' '.join(hist_models)} {raw_query}"

        if not merged_models and hist_models:
            merged_models.extend(hist_models)

        op_tags = detect_operation_tags(standalone)
        final_brands = direct_brands or matcher.extract_brands(standalone)
        final_unreg = unreg_models if not merged_models else []
        return ProcessedQuery(
            raw_query=raw_query,
            standalone_query=standalone,
            detected_models=merged_models,
            operation_tags=op_tags,
            query_path="multi_turn",
            was_rewritten=was_rewritten,
            detected_brands=final_brands,
            unregistered_models=final_unreg,
        )

    async def expand_for_crag(
        self, query: str, current_models: Sequence[str]
    ) -> tuple[str, bool]:
        """Single corrective-RAG terminology expansion when initial Rerank fails threshold."""
        # Fast rule augmentation first
        rule_extras = [v for k, v in _COLLOQUIAL_TERM_MAP.items() if k in query]
        try:
            prompt_msgs = [
                {
                    "role": "system",
                    "content": (
                        "你是工业电气术语专家。用户的原始查询未命中设备说明书，请将其口语症状翻译为标准电气术语"
                        "（如过流、过压、接地、参数初始化、端子定义），保持简洁以便关键词与向量检索。输出严格 JSON。"
                    ),
                },
                {
                    "role": "user",
                    "content": f"原始查询：{query}\n当前限定型号：{list(current_models)}",
                },
            ]
            res = await self.llm.complete_json(prompt_msgs, json_schema=_CRAG_EXPAND_SCHEMA, max_tokens=160)
            expanded = str(res.get("expanded_query") or "").strip()
            relax = bool(res.get("relax_model_filter", False))
            if expanded:
                return f"{query} {expanded}".strip(), relax
        except Exception as exc:
            logger.warning("CRAG LLM expansion failed, using deterministic term map: %s", exc)

        if rule_extras:
            return f"{query} {' '.join(rule_extras)}", bool(current_models)
        return query, bool(current_models)
