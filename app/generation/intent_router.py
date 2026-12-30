"""Pure-CPU deterministic intent router for Track A / Track B / (future) Track C.

Design invariants (PRD v2.6 / TDD v2.1):
1. Pure CPU regex + lightweight rule scoring (< 5 ms), NEVER touches the local LLM queue.
2. High-risk operational intent ALWAYS overrides low-risk diagram overview intent.
3. Low confidence (< min_confidence) fails closed to Track A.
4. Stateless per turn: routing decisions NEVER inherit across conversation turns.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

RouteTrack = Literal["A", "B", "C"]
IntentKind = Literal["high_risk_ops", "diagram_overview", "general"]

# 高风险电气实操词表（含常见现场口语与同义改写；命中即绝对禁止进入轨道 B）
_HIGH_RISK_OPS_RE = re.compile(
    r"(?:"
    r"接线|怎么接|咋接|接哪|接什么|接几号|接端子|怎么连|咋连|连哪|线怎么走|配线|怎么配|"
    r"端接|短接|跳线|并接|串接|接地怎么|"
    r"改参数|怎么调|咋调|调多少|调成|设多少|设为|设置成|怎么设|咋设|出厂值|调参|参数设置|设定值|"
    r"复位|怎么修|咋修|维修|排查|拆机|检修|故障处理|报错怎么办|报警怎么|"
    r"耐压|额定电流|额定电压|额定功率|多大电流|多大电压|多少伏|多少安|选多大|换多大|多大线径|多粗的线|"
    r"通电|上电|送电|带电|烧毁|保险丝|熔断器选型|空开选型|断路器选型|接触器选型|"
    r"能用吗|能不能用|能不能接|可以接吗|行不行|直接接|改一下|怎么改"
    r")",
    re.IGNORECASE,
)

# 低风险图面理解词表（仅当 has_image=True 且未命中高风险时生效；不强依赖“图”字）
_DIAGRAM_OVERVIEW_RE = re.compile(
    r"(?:"
    r"解释|大概.*意思|什么意思|啥意思|讲一下|讲讲|看懂|能看懂|"
    r"这是啥|是什么|什么图|什么元件|有什么元件|有哪些元件|有哪些部分|"
    r"介绍一下|介绍下|帮我看|看看这|说明一下|内容是什么|讲了什么|画的是什么|概览|梳理一下"
    r")",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RouteDecision:
    """Stateless per-turn intent routing decision."""

    track: RouteTrack
    intent: IntentKind
    confidence: float
    reason: str


def classify_intent(
    query: str,
    *,
    has_image: bool,
    min_confidence: float = 0.85,
) -> RouteDecision:
    """Classify a single turn's query into safe intent categories on CPU only.

    Note:
        Returning `intent="diagram_overview"` only grants eligibility for Track B;
        `RagOrchestrator` still runs Track A retrieval first and ONLY activates
        Track B on `DOCUMENT_NOT_FOUND` or `BELOW_RERANK_THRESHOLD` refusals
        (NEVER on `permission_blocked`).
    """
    cleaned = (query or "").strip()
    if not cleaned:
        return RouteDecision(track="A", intent="general", confidence=0.0, reason="empty_query_fail_closed")

    # Rule 1: High-risk operational intent ALWAYS takes absolute precedence
    m_high = _HIGH_RISK_OPS_RE.search(cleaned)
    if m_high:
        return RouteDecision(
            track="A",
            intent="high_risk_ops",
            confidence=1.0,
            reason=f"high_risk_keyword:{m_high.group(0)}",
        )

    # Rule 2: Low-risk diagram overview (only eligible when user uploaded an image)
    if has_image:
        m_overview = _DIAGRAM_OVERVIEW_RE.search(cleaned)
        if m_overview:
            conf = 0.92
            # Rule 3: Fail-closed if below configured confidence threshold
            if conf >= min_confidence:
                return RouteDecision(
                    track="B",
                    intent="diagram_overview",
                    confidence=conf,
                    reason=f"diagram_overview_keyword:{m_overview.group(0)}",
                )
            return RouteDecision(
                track="A",
                intent="general",
                confidence=conf,
                reason="low_confidence_fail_closed",
            )

    # Rule 3/4: Default conservative fallback to Track A
    return RouteDecision(
        track="A",
        intent="general",
        confidence=0.50,
        reason="default_track_a",
    )
