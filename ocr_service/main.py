"""Lightweight CPU RapidOCR HTTP microservice (0 MB GPU VRAM, Apache-2.0, intranet-only).

Exposes:
  - GET /health
  - POST /ocr  {"image_base64": "..."} -> {"text": "...", "confidence": 0.92, "engine": "rapidocr_onnx_cpu"}

Matches `app.ingestion.multimodal.HttpOcrProvider` contract 1:1.
Install optional runtime in container: `pip install rapidocr-onnxruntime`
"""

from __future__ import annotations

import base64
import io
import logging
from typing import Any, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)
app = FastAPI(title="Elec-RAG Lightweight CPU RapidOCR Service", version="2.2.0")

_ocr_engine: Optional[Any] = None # 全局变量 进程在就在内存中
_ocr_init_error: str = ""


def _get_engine() -> Any:
    global _ocr_engine, _ocr_init_error # 下面都是全局变量
    if _ocr_engine is not None:
        return _ocr_engine
    try:
        from rapidocr_onnxruntime import RapidOCR

        _ocr_engine = RapidOCR() # 只有第一次请求加载内存
        _ocr_init_error = ""
        return _ocr_engine
    except Exception as exc:
        _ocr_init_error = str(exc)
        raise RuntimeError(
            "rapidocr-onnxruntime is not installed. Run `pip install rapidocr-onnxruntime` in the OCR container."
        ) from exc


class OcrRequest(BaseModel):
    image_base64: str = Field(..., min_length=16, max_length=6_000_000)


@app.get("/health")
async def health():
    available = True
    detail = "ready"
    try:
        _get_engine()
    except Exception as exc:
        available = False
        detail = str(exc)
    return {
        "status": "ok" if available else "degraded",
        "engine": "rapidocr_onnx_cpu",
        "vram_mb": 0,
        "detail": detail,
    }


@app.post("/ocr")
async def recognize_image(req: OcrRequest):
    try:
        engine = _get_engine()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    raw_b64 = req.image_base64.split(",", 1)[-1]
    try:
        img_bytes = base64.b64decode(raw_b64, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 image payload.") from exc
    if len(img_bytes) > 4 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Image exceeds 4 MB limit.")

    try:
        import numpy as np
        from PIL import Image

        pil_img = Image.open(io.BytesIO(img_bytes)).convert("RGB")
        arr = np.asarray(pil_img)
        result, _elapse = engine(arr)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Failed to decode or OCR image: {exc}") from exc

    lines: List[str] = []
    confs: List[float] = []
    for item in result or []:
        if len(item) >= 3:
            txt = str(item[1] or "").strip()
            score = float(item[2] or 0.0)
            if txt:
                lines.append(txt)
                confs.append(score)

    avg_conf = round(sum(confs) / len(confs), 4) if confs else 0.0
    return {
        "text": "\n".join(lines),
        "confidence": avg_conf,
        "line_count": len(lines),
        "engine": "rapidocr_onnx_cpu",
    }
