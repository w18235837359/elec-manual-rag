"""W1 Hardware Benchmark Script: measures TTFT, decode tok/s, concurrency queue/degrade rate, and Rerank latency.

Run BEFORE procuring production GPUs (or on RTX 3060 6GB demo laptop) to lock real SLA numbers.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import time
from typing import Any, Dict, List

import httpx

SAMPLE_QUERIES = [
    "MD500 变频器报 E.OC1 加速过流故障怎么排查？",
    "ACS510 端子 X1-3 的接线定义和额定电压是多少？",
    "拆盖更换变频器散热风扇前需要断电等待多久？",
    "S7-1200 CPU 1214C 的供电电压范围和防护等级是多少？",
    "ATV320 报 OCF 故障如何处理？",
]


async def run_one_stream(
    client: httpx.AsyncClient,
    token: str,
    query: str,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    ttft_ms = None
    tokens = 0
    queued = False
    degraded = False
    refused = False
    status = "ok"

    async with client.stream(
        "POST",
        "/api/v1/chat/stream",
        headers={"Authorization": f"Bearer {token}"},
        json={"query": query},
    ) as resp:
        if resp.status_code != 200:
            return {"status": f"http_{resp.status_code}", "total_ms": int((time.monotonic() - t0) * 1000)}
        ev_name = "message"
        async for line in resp.aiter_lines():
            if line.startswith("event:"):
                ev_name = line[6:].strip()
            elif line.startswith("data:"):
                data = json.loads(line[5:].strip())
                if ev_name == "queued":
                    queued = True
                elif ev_name == "degraded":
                    degraded = True
                    status = "degraded"
                elif ev_name == "refused":
                    refused = True
                    status = "refused"
                elif ev_name == "token":
                    if ttft_ms is None:
                        ttft_ms = int((time.monotonic() - t0) * 1000)
                    tokens += max(1, len(data.get("delta", "")) // 2)

    total_ms = int((time.monotonic() - t0) * 1000)
    gen_sec = max(0.05, (total_ms - (ttft_ms or total_ms)) / 1000.0)
    return {
        "status": status,
        "ttft_ms": ttft_ms,
        "total_ms": total_ms,
        "approx_tok_per_sec": round(tokens / gen_sec, 1) if tokens else 0.0,
        "queued": queued,
        "degraded": degraded,
        "refused": refused,
    }


def _percentile(values: List[int], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = min(len(s) - 1, max(0, int(round((len(s) - 1) * p))))
    return float(s[k])


async def main() -> None:
    parser = argparse.ArgumentParser(description="W1 Hardware Benchmark for Elec-Manual RAG")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--username", default="field_eng")
    parser.add_argument("--password", default="FieldEng@2026!")
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--requests", type=int, default=10)
    args = parser.parse_args()

    async with httpx.AsyncClient(base_url=args.base_url, timeout=90.0) as client:
        login = await client.post(
            "/api/v1/auth/login",
            json={"username": args.username, "password": args.password},
        )
        login.raise_for_status()
        # Extract HttpOnly cookie set by server for authenticated benchmarking
        cookie_token = login.cookies.get("access_token", "")
        if not cookie_token:
            raise RuntimeError("Login succeeded but no access_token cookie returned.")

        sem = asyncio.Semaphore(args.concurrency)

        async def _worker(i: int) -> Dict[str, Any]:
            async with sem:
                return await run_one_stream(client, cookie_token, SAMPLE_QUERIES[i % len(SAMPLE_QUERIES)])

        t_all = time.monotonic()
        results = await asyncio.gather(*[_worker(i) for i in range(args.requests)])
        wall_sec = time.monotonic() - t_all

    ttfts = [r["ttft_ms"] for r in results if r.get("ttft_ms") is not None]
    totals = [r["total_ms"] for r in results]
    speeds = [r["approx_tok_per_sec"] for r in results if r.get("approx_tok_per_sec", 0) > 0]
    degraded_rate = sum(1 for r in results if r.get("degraded")) / max(1, len(results))
    queued_rate = sum(1 for r in results if r.get("queued")) / max(1, len(results))

    report = {
        "concurrency": args.concurrency,
        "total_requests": args.requests,
        "wall_time_sec": round(wall_sec, 2),
        "throughput_rps": round(args.requests / max(0.01, wall_sec), 2),
        "ttft_p50_ms": _percentile(ttfts, 0.50),
        "ttft_p95_ms": _percentile(ttfts, 0.95),
        "total_p50_ms": _percentile(totals, 0.50),
        "total_p95_ms": _percentile(totals, 0.95),
        "mean_decode_tok_s": round(statistics.mean(speeds), 1) if speeds else 0.0,
        "queued_rate": round(queued_rate, 3),
        "degraded_rate": round(degraded_rate, 3),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
