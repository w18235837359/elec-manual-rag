#!/usr/bin/env python3
"""Offline electrical terminal & wiring topology graph extractor (Graph-in-PG).

Reads terminal/jumper/wiring parent chunks from PostgreSQL for active manuals,
extracts strictly structured JSON (`wiring_terminals` + `wiring_edges`) via an
OpenAI-compatible LLM (e.g. Qwen3.6-35B-A3B-AWQ or DeepSeek), performs
deterministic source-text grounding validation (blocks hallucinated terminal
codes), and persists normalized nodes, edges, and SHA-256 verifiable snapshots.

Usage examples:
  # Preview extraction without writing to DB (using DeepSeek fallback API or local 35B)
  python scripts/extract_wiring_graph.py --models MD310,CP320 --dry-run

  # Persist extracted wiring graph into PostgreSQL
  python scripts/extract_wiring_graph.py --models MD310,CP320 --apply

  # Override LLM endpoint explicitly (e.g. DeepSeek API for offline L1 manuals)
  python scripts/extract_wiring_graph.py --models MD310,CP320 --apply \
      --api-base https://api.deepseek.com/v1 --api-key "$FALLBACK_CLOUD_API_KEY" --model deepseek-chat
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import httpx

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]

# Ensure project root is importable when invoked as `python scripts/extract_wiring_graph.py`
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.core.config import get_settings

_WIRING_CHUNK_KEYWORDS: Tuple[str, ...] = (
    "主回路端子",
    "控制回路端子",
    "端子说明",
    "端子定义",
    "端子功能",
    "端子排",
    "跳线",
    "漏型",
    "源型",
    "AI1",
    "AI2",
    "AO1",
    "DI1",
    "T/A",
    "R、S、T",
    "U、V、W",
)

_EXTRACT_SYSTEM_PROMPT = """你是工业电气手册结构化抽取专家。你的任务是严格从下方原版说明书片段中提取：
1. `terminals`（端子/跳线定义节点列表）
2. `edges`（接线连接、短接、跳线切换、电源/接地关系边列表）

必须严格遵守以下红线：
- 只输出合法 JSON 对象，格式为 `{"terminals": [...], "edges": [...]}`，不要输出 Markdown 代码块或任何多余解释。
- 每个 terminal 对象字段：`terminal_code`（精确端子号如 R, S, T, U, V, W, (+1), (+2), PE, AI1, AI2, AO1, DI1, DI5, COM, OP, +24V, +10V, GND, FM, DO1, CME, T/A, T/B, T/C）、`terminal_group`（所属分组如 主回路输入/主回路输出/模拟量输入/逻辑输入/脉冲输入/继电器输出/电源）、`signal_spec`（原文电气规格，如 0V~10V / 4mA~20mA）、`jumper_ref`（关联跳线号如 J7/J9/J10/J14，无则空字符串）、`jumper_default`（默认跳线位或阻值，无则空字符串）、`diagram_ref`（图号或表号如 图 3-5 / 表 3-3，无则空字符串）。
- 每个 edge 对象字段：`src_node`（源端子或器件）、`dst_node`（目标端子或器件）、`relation_type`（仅限 connects_to / short_circuit / jumper_select / power_supply / ground）、`wire_spec`（线缆/屏蔽要求，无则空字符串）、`condition`（前提条件如 漏型接线出厂默认 / 使用外部24V电源时，无则空字符串）。
- 严禁编造原文片段中未出现的端子号、跳线号或电气数值！若片段不含端子或接线信息，返回 `{"terminals": [], "edges": []}`。"""


def _norm_token(text: str) -> str:
    return re.sub(r"[\s\-_/（）()]+", "", (text or "").upper())


def validate_extracted_graph_items(
    raw_obj: Dict[str, Any],
    source_text: str,
) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """Deterministically filter out any hallucinated terminal/edge whose code is absent from source text."""
    src_upper = (source_text or "").upper()
    src_compact = _norm_token(source_text)

    def _grounded(code: str) -> bool:
        c = (code or "").strip()
        if not c or len(c) > 40:
            return False
        if c.upper() in src_upper:
            return True
        nc = _norm_token(c)
        return len(nc) >= 2 and nc in src_compact

    valid_terminals: List[Dict[str, str]] = []
    for item in raw_obj.get("terminals") or []:
        if not isinstance(item, dict):
            continue
        code = str(item.get("terminal_code") or "").strip()
        if not _grounded(code):
            continue
        valid_terminals.append(
            {
                "terminal_code": code,
                "terminal_group": str(item.get("terminal_group") or "").strip()[:80],
                "signal_spec": str(item.get("signal_spec") or "").strip()[:240],
                "jumper_ref": str(item.get("jumper_ref") or "").strip()[:60],
                "jumper_default": str(item.get("jumper_default") or "").strip()[:120],
                "diagram_ref": str(item.get("diagram_ref") or "").strip()[:60],
            }
        )

    valid_rels = {"connects_to", "short_circuit", "jumper_select", "power_supply", "ground"}
    valid_edges: List[Dict[str, str]] = []
    for item in raw_obj.get("edges") or []:
        if not isinstance(item, dict):
            continue
        src_n = str(item.get("src_node") or "").strip()
        dst_n = str(item.get("dst_node") or "").strip()
        if not (_grounded(src_n) and _grounded(dst_n)):
            continue
        rel = str(item.get("relation_type") or "connects_to").strip().lower()
        if rel not in valid_rels:
            rel = "connects_to"
        valid_edges.append(
            {
                "src_node": src_n,
                "dst_node": dst_n,
                "relation_type": rel,
                "wire_spec": str(item.get("wire_spec") or "").strip()[:160],
                "condition": str(item.get("condition") or "").strip()[:200],
            }
        )

    return valid_terminals, valid_edges


def build_wiring_snapshot_markdown(
    *,
    device_model: str,
    file_name: str,
    terminals: Sequence[Dict[str, Any]],
    edges: Sequence[Dict[str, Any]],
) -> str:
    """Build deterministic, tamper-evident Markdown snapshot card for a (doc_id, device_model) graph."""
    lines: List[str] = [
        f"【电气端子与接线拓扑图谱】型号：{device_model}（来源：{file_name}）",
        "",
        "### 一、端子与跳线定义表",
        "| 端子 | 分组 | 电气规格 | 跳线/默认配置 | 图号/页码 |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for t in terminals:
        jmp = " / ".join(x for x in [t.get("jumper_ref", ""), t.get("jumper_default", "")] if x)
        loc = " ".join(x for x in [t.get("diagram_ref", ""), f"P.{t.get('page_num', 1)}"] if x)
        lines.append(
            f"| {t['terminal_code']} | {t.get('terminal_group') or '-'} | "
            f"{t.get('signal_spec') or '-'} | {jmp or '-'} | {loc} |"
        )

    if edges:
        lines.extend(
            [
                "",
                "### 二、接线与短接拓扑关系",
                "| 源节点 | 关系 | 目标节点 | 接线/线缆要求 | 适用条件 | 页码 |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for e in edges:
            lines.append(
                f"| {e['src_node']} | {e['relation_type']} | {e['dst_node']} | "
                f"{e.get('wire_spec') or '-'} | {e.get('condition') or '-'} | P.{e.get('page_num', 1)} |"
            )

    return "\n".join(lines).strip()


def _parse_json_loose(raw_text: str) -> Dict[str, Any]:
    txt = (raw_text or "").strip()
    if txt.startswith("```"):
        txt = re.sub(r"^```(?:json)?\s*", "", txt)
        txt = re.sub(r"\s*```$", "", txt)
    start = txt.find("{")
    end = txt.rfind("}")
    if start != -1 and end > start:
        txt = txt[start : end + 1]
    parsed = json.loads(txt)
    return parsed if isinstance(parsed, dict) else {"terminals": [], "edges": []}


def _call_llm_extract(
    client: httpx.Client,
    *,
    api_base: str,
    api_key: str,
    model: str,
    device_model: str,
    chunk_text: str,
    page_num: int,
) -> Dict[str, Any]:
    url = api_base.rstrip("/")
    if not url.endswith("/v1"):
        url += "/v1"
    headers = {"Content-Type": "application/json"}
    if api_key and api_key != "EMPTY":
        headers["Authorization"] = f"Bearer {api_key}"
    payload: Dict[str, Any] = {
        "model": model,
        "temperature": 0.0,
        "max_tokens": 2048,
        "messages": [
            {"role": "system", "content": _EXTRACT_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"设备型号：{device_model}（页码 P.{page_num}）\n\n"
                    f"<manual_excerpt>\n{chunk_text}\n</manual_excerpt>\n\n"
                    "请输出严格 JSON："
                ),
            },
        ],
    }
    if "deepseek.com" not in url.lower():
        payload["chat_template_kwargs"] = {"enable_thinking": False}

    resp = client.post(f"{url}/chat/completions", headers=headers, json=payload)
    resp.raise_for_status()
    data = resp.json()
    content = str(data["choices"][0]["message"]["content"] or "")
    return _parse_json_loose(content)


def _select_candidate_parents(conn: psycopg.Connection, doc_id: str, max_chunks: int) -> List[Dict[str, Any]]:
    like_clauses = " OR ".join("content ILIKE %s" for _ in _WIRING_CHUNK_KEYWORDS)
    params: List[Any] = [doc_id] + [f"%{kw}%" for kw in _WIRING_CHUNK_KEYWORDS] + [max_chunks]
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            f"""
            SELECT parent_id, doc_id, page_start, page_end, section_path, content
              FROM parent_chunks
             WHERE doc_id = %s
               AND ({like_clauses})
             ORDER BY page_start ASC
             LIMIT %s
            """,
            params,
        )
        return list(cur.fetchall())


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract electrical wiring graph into PostgreSQL.")
    parser.add_argument("--models", default="", help="Comma-separated model names, e.g. MD310,CP320")
    parser.add_argument("--doc-ids", default="", help="Comma-separated doc_ids (overrides --models)")
    parser.add_argument("--max-chunks-per-doc", type=int, default=12, help="Max candidate parent chunks per manual")
    parser.add_argument("--api-base", default="", help="OpenAI-compatible API base URL")
    parser.add_argument("--api-key", default="", help="API key (default from .env)")
    parser.add_argument("--model", default="", help="Model name (default from .env)")
    parser.add_argument("--apply", action="store_true", help="Write extracted graph into PostgreSQL")
    parser.add_argument("--dry-run", action="store_true", help="Preview extraction without DB writes")
    args = parser.parse_args()

    settings = get_settings()
    api_base = args.api_base or os.getenv("FALLBACK_CLOUD_API_BASE_URL") or settings.llm_base_url
    api_key = args.api_key or os.getenv("FALLBACK_CLOUD_API_KEY") or settings.llm_api_key
    model_name = args.model or os.getenv("FALLBACK_CLOUD_MODEL_NAME") or settings.llm_model_name

    target_models = {m.strip().upper() for m in args.models.split(",") if m.strip()}
    target_doc_ids = {d.strip() for d in args.doc_ids.split(",") if d.strip()}

    with psycopg.connect(settings.postgres_dsn, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT d.doc_id, d.file_name, d.brand, d.device_models, df.sensitivity, d.allow_cloud_egress
                  FROM documents d
                  JOIN document_families df ON df.doc_family_id = d.doc_family_id
                 WHERE d.is_active = TRUE AND d.status = 'ready'
                 ORDER BY d.file_name ASC
                """
            )
            docs = list(cur.fetchall())

        selected_docs = []
        for doc in docs:
            if target_doc_ids:
                if doc["doc_id"] in target_doc_ids:
                    selected_docs.append(doc)
                continue
            if target_models:
                doc_models = {str(m).upper() for m in (doc.get("device_models") or [])}
                if doc_models & target_models:
                    selected_docs.append(doc)
            else:
                selected_docs.append(doc)

        if not selected_docs:
            print("No matching active manuals found.", file=sys.stderr)
            return 1

        print(f"Target manuals: {len(selected_docs)} | Extractor LLM: {model_name} @ {api_base}")

        with httpx.Client(timeout=60.0, trust_env=False) as http_client:
            for doc in selected_docs:
                doc_id = str(doc["doc_id"])
                file_name = str(doc["file_name"])
                device_model = str((doc.get("device_models") or [file_name])[0])
                is_public_api = "deepseek.com" in api_base.lower() or "aliyuncs.com" in api_base.lower()
                if is_public_api and (doc["sensitivity"] != "L1_PUBLIC" or not doc["allow_cloud_egress"]):
                    print(f"[SKIP] {file_name} ({doc['sensitivity']}, egress={doc['allow_cloud_egress']}): blocked for public API.")
                    continue

                parents = _select_candidate_parents(conn, doc_id, args.max_chunks_per_doc)
                print(f"\n=== {device_model} ({file_name}): {len(parents)} candidate wiring chunks ===")

                merged_terminals: Dict[str, Dict[str, Any]] = {}
                merged_edges: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}

                for p in parents:
                    p_num = int(p.get("page_start") or 1)
                    try:
                        raw = _call_llm_extract(
                            http_client,
                            api_base=api_base,
                            api_key=api_key,
                            model=model_name,
                            device_model=device_model,
                            chunk_text=str(p["content"]),
                            page_num=p_num,
                        )
                    except Exception as exc:
                        print(f"  [WARN] P.{p_num} extraction failed: {exc}")
                        continue

                    terms, edges = validate_extracted_graph_items(raw, str(p["content"]))
                    for t in terms:
                        key = t["terminal_code"].upper()
                        existing = merged_terminals.get(key)
                        if existing is None or len(t["signal_spec"]) > len(existing["signal_spec"]):
                            merged_terminals[key] = {
                                **t,
                                "page_num": p_num,
                                "source_parent_id": str(p["parent_id"]),
                            }
                    for e in edges:
                        ekey = (
                            e["src_node"].upper(),
                            e["dst_node"].upper(),
                            e["relation_type"],
                            e["condition"][:40],
                        )
                        if ekey not in merged_edges:
                            merged_edges[ekey] = {
                                **e,
                                "page_num": p_num,
                                "source_parent_id": str(p["parent_id"]),
                            }

                term_list = list(merged_terminals.values())
                edge_list = list(merged_edges.values())
                print(f"  -> Validated: {len(term_list)} terminals, {len(edge_list)} wiring edges")
                if not term_list and not edge_list:
                    continue

                snapshot_md = build_wiring_snapshot_markdown(
                    device_model=device_model,
                    file_name=file_name,
                    terminals=term_list,
                    edges=edge_list,
                )
                snapshot_hash = hashlib.sha256(snapshot_md.encode("utf-8")).hexdigest()
                pages = [int(x["page_num"]) for x in [*term_list, *edge_list]]
                p_start = min(pages) if pages else 1
                p_end = max(pages) if pages else 1
                snap_id = f"wg_{doc_id}_{re.sub(r'[^A-Za-z0-9_]+', '_', device_model)}"[:120]

                if args.dry_run or not args.apply:
                    print("\n" + snapshot_md[:1200] + ("\n..." if len(snapshot_md) > 1200 else ""))
                    continue

                with conn.cursor() as cur:
                    cur.execute("DELETE FROM wiring_terminals WHERE doc_id = %s", (doc_id,))
                    cur.execute("DELETE FROM wiring_edges WHERE doc_id = %s", (doc_id,))
                    cur.execute("DELETE FROM wiring_graph_snapshots WHERE doc_id = %s", (doc_id,))

                    for t in term_list:
                        cur.execute(
                            """
                            INSERT INTO wiring_terminals (
                                terminal_id, doc_id, device_model, terminal_code, terminal_group,
                                signal_spec, jumper_ref, jumper_default, diagram_ref, page_num, source_parent_id
                            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                            """,
                            (
                                f"wt_{uuid.uuid4().hex[:16]}",
                                doc_id,
                                device_model,
                                t["terminal_code"],
                                t["terminal_group"],
                                t["signal_spec"],
                                t["jumper_ref"],
                                t["jumper_default"],
                                t["diagram_ref"],
                                t["page_num"],
                                t["source_parent_id"],
                            ),
                        )

                    for e in edge_list:
                        cur.execute(
                            """
                            INSERT INTO wiring_edges (
                                edge_id, doc_id, device_model, src_node, dst_node,
                                relation_type, wire_spec, condition, page_num, source_parent_id
                            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                            """,
                            (
                                f"we_{uuid.uuid4().hex[:16]}",
                                doc_id,
                                device_model,
                                e["src_node"],
                                e["dst_node"],
                                e["relation_type"],
                                e["wire_spec"],
                                e["condition"],
                                e["page_num"],
                                e["source_parent_id"],
                            ),
                        )

                    cur.execute(
                        """
                        INSERT INTO wiring_graph_snapshots (
                            snapshot_id, doc_id, device_model, content, content_hash,
                            page_start, page_end, terminal_count, edge_count
                        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                        """,
                        (
                            snap_id,
                            doc_id,
                            device_model,
                            snapshot_md,
                            snapshot_hash,
                            p_start,
                            p_end,
                            len(term_list),
                            len(edge_list),
                        ),
                    )
                conn.commit()
                print(f"  [SAVED] snapshot_id={snap_id} (sha256={snapshot_hash[:12]}...)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
