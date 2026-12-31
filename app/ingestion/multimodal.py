"""V2.2 Pluggable Offline OCR Fallback & Cold-Load VLM Diagram Captioning Interfaces.

Design invariants (PRD v2.2 / RTX 3060 6 GB VRAM safety):
1. Native PDF extraction always runs first; OCR only triggers when native chars < threshold.
2. OCR text with confidence < 0.80 is tagged `ocr_low_conf` (retrieval-only, NEVER enters generation/verifier).
3. VLM captions are ALWAYS tagged `diagram_caption` (retrieval-only, NEVER enters parameter generation).
4. Offline VLM uses `cold_load_session()` to guarantee `unload()` in `finally` (releases 6 GB VRAM).
5. All HTTP endpoints are strictly validated by `OutboundGuard` (zero public egress).
"""

from __future__ import annotations

import abc
import asyncio
import base64
import hashlib
import logging
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, AsyncIterator, Dict, Iterable, List, Literal, Optional, Tuple

from app.core.config import Settings
from app.core.security import OutboundGuard

logger = logging.getLogger(__name__)

ChunkProvenanceType = Literal["text", "ocr_low_conf", "diagram_caption"]

# OCR speed & stability defaults: 150 DPI (1/4 pixels of 300 DPI) + 15s per-page hard timeout
OCR_RENDER_DPI = 150
DEFAULT_OCR_PAGE_TIMEOUT_SEC = 15.0

VLM_ELECTRICAL_CAPTION_PROMPT = (
    "你是工业电气设备说明书图纸索引助手。请仅根据图片中肉眼明确可见的内容，"
    "用简洁中文输出一段用于【检索定位】的图注（不超过 120 字）：\n"
    "1) 说明这是什么类型的图（如主回路接线图、控制端子接线图、Profibus 通讯接线图、外形安装尺寸图）；\n"
    "2) 列出图中清晰可见的模块名、端子排编号或接口名（如 DB9、X1、R/S/T、U/V/W、PE）；\n"
    "3) 严禁猜测或编造图中看不清的电压、电流、扭矩或参数设定值。"
)

VLM_CHAT_PHOTO_PROMPT = (
    "你是工业电气设备现场排障识图助手。请严格客观地描述图片中肉眼明确可见的内容（不超过 120 字）：\n"
    "1) 识别图中的设备型号、章节/图号、屏幕状态码、故障码、参数名称或可见文字；\n"
    "2) 若为接线图或实物，再客观描述可见接口与连线；不要把屏幕状态码（如 S5）或普通编号臆断为物理接线端子；\n"
    "3) 严禁猜测或编造图中未出现的数值或结论。"
)


@dataclass(frozen=True)
class OcrResult:
    text: str
    confidence: float
    engine: str
    chunk_type: ChunkProvenanceType


@dataclass(frozen=True)
class DiagramCaptionResult:
    doc_id: str
    pdf_page_index: int
    diagram_index: int
    caption_text: str
    vlm_model: str
    chunk_type: ChunkProvenanceType = "diagram_caption"
    retrieval_only: bool = True


def should_trigger_ocr(native_text: str, min_native_chars: int = 30) -> bool:
    """Only fall back to OCR on scanned/image-only pages where native extraction yields < min_native_chars."""
    compact = "".join((native_text or "").split())
    return len(compact) < max(1, int(min_native_chars))


def classify_ocr_chunk_type(
    confidence: float,
    threshold: float = 0.80,
) -> ChunkProvenanceType:
    """Low-confidence OCR chunks are isolated as `ocr_low_conf` (retrieval-only, never generation)."""
    return "text" if float(confidence) >= float(threshold) else "ocr_low_conf"


def partition_chunks_for_rag(
    chunks: Iterable[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Enforce hard anti-hallucination boundary before LLM generation & numeric verification.

    Returns:
      - `generation_chunks`: safe `chunk_type == 'text'` chunks allowed into LLM prompt & verifier.
      - `locate_only_chunks`: `diagram_caption` / `ocr_low_conf` chunks used ONLY to point UI to
        original 300 DPI PDF pages/diagrams, NEVER fed into parameter generation.
    """
    generation_chunks: List[Dict[str, Any]] = []
    locate_only_chunks: List[Dict[str, Any]] = []
    for ch in chunks:
        modality = str(ch.get("source_modality") or ch.get("chunk_type") or "native")
        if modality in ("native", "text", "ocr_high_conf"):
            generation_chunks.append(ch)
        else:
            tagged = dict(ch)
            tagged["retrieval_only"] = True
            locate_only_chunks.append(tagged)
    return generation_chunks, locate_only_chunks


# ==================== Layer 2: Pluggable CPU OCR Interface ====================


class OcrProvider(abc.ABC):
    """Abstract OCR provider (recommended CPU ONNX / PaddleOCR so 0 MB GPU VRAM is consumed)."""

    @abc.abstractmethod
    async def recognize_page(
        self,
        image_bytes: bytes,
        confidence_threshold: float = 0.80,
    ) -> OcrResult:
        """Recognize text from a rendered scanned page image and classify its provenance."""


class NoopOcrProvider(OcrProvider):
    """Default safe placeholder when OCR fallback is disabled or no OCR engine is installed."""

    async def recognize_page(
        self,
        image_bytes: bytes,
        confidence_threshold: float = 0.80,
    ) -> OcrResult:
        _ = (image_bytes, confidence_threshold)
        return OcrResult(text="", confidence=0.0, engine="noop", chunk_type="ocr_low_conf")


class LocalRapidOcrProvider(OcrProvider):
    """In-process CPU RapidOCR provider (0 MB GPU VRAM, zero network hop, Apache-2.0)."""

    _shared_engine: Optional[Any] = None

    @classmethod
    def _get_engine(cls) -> Any:
        if cls._shared_engine is None:
            from rapidocr_onnxruntime import RapidOCR

            cls._shared_engine = RapidOCR()
        return cls._shared_engine # 常驻内存 存进类变量 共用

    async def recognize_page(
        self,
        image_bytes: bytes,
        confidence_threshold: float = 0.80,
        
    ) -> OcrResult:
        def _run_sync() -> OcrResult:
            import io
            import numpy as np
            from PIL import Image

            engine = self._get_engine()
            arr = np.asarray(Image.open(io.BytesIO(image_bytes)).convert("RGB"))
            result, _ = engine(arr)
            lines: List[str] = []
            confs: List[float] = []
            for item in result or []:
                if len(item) >= 3: # 坐标 文本 置信度
                    txt = str(item[1] or "").strip()
                    sc = float(item[2] or 0.0)
                    if txt:
                        lines.append(txt)
                        confs.append(sc)
            avg_conf = round(sum(confs) / len(confs), 4) if confs else 0.0 # OCR扫描一行一行 但是判断要判断一整页
            return OcrResult(
                text="\n".join(lines),
                confidence=avg_conf,
                engine="rapidocr_local_cpu",
                chunk_type=classify_ocr_chunk_type(avg_conf, threshold=confidence_threshold),
            )

        return await asyncio.to_thread(_run_sync)


class HttpOcrProvider(OcrProvider):
    """Calls a private intranet OCR container (e.g. CPU RapidOCR/PaddleOCR) guarded by OutboundGuard."""

    def __init__(
        self,
        base_url: str,
        guard: OutboundGuard,
        timeout_sec: float = DEFAULT_OCR_PAGE_TIMEOUT_SEC,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        guard.validate_url(self.base_url)
        self.timeout_sec = timeout_sec

    async def recognize_page(
        self,
        image_bytes: bytes,
        confidence_threshold: float = 0.80,
    ) -> OcrResult:
        import httpx

        b64 = base64.b64encode(image_bytes).decode("ascii")
        async with httpx.AsyncClient(timeout=self.timeout_sec, trust_env=False) as client:
            resp = await client.post(f"{self.base_url}/ocr", json={"image_base64": b64})
            resp.raise_for_status()
            data = resp.json()
        text = str(data.get("text") or "").strip()
        conf = float(data.get("confidence") or 0.0)
        engine = str(data.get("engine") or "http_ocr")
        return OcrResult(
            text=text,
            confidence=conf,
            engine=engine,
            chunk_type=classify_ocr_chunk_type(conf, threshold=confidence_threshold),
        )


def compute_page_image_sha256(image_bytes: bytes) -> str:
    """计算哈希值 用于缓存"""
    return hashlib.sha256(image_bytes).hexdigest()


async def recognize_page_with_timeout_and_cache(
    provider: OcrProvider,
    image_bytes: bytes,
    cache: Optional[Dict[str, OcrResult]] = None,
    confidence_threshold: float = 0.80,
    timeout_sec: float = DEFAULT_OCR_PAGE_TIMEOUT_SEC,
) -> OcrResult:
    """对各页面执行OCR 采用跨版本缓存和超时回退"""
    # 如果同一张图命中缓存 就直接返回缓存结果
    digest = compute_page_image_sha256(image_bytes)
    if cache is not None and digest in cache:
        return cache[digest]
    try:
        # 调用OCR识别
        res = await asyncio.wait_for(
            provider.recognize_page(image_bytes, confidence_threshold=confidence_threshold),
            timeout=timeout_sec,
        )
    #超时不报错 优雅返回空文本
    except (asyncio.TimeoutError, TimeoutError):
        logger.warning("Single-page OCR timed out after %.1fs; falling back to diagram-only.", timeout_sec)
        res = OcrResult(text="", confidence=0.0, engine="ocr_timeout_fallback", chunk_type="ocr_low_conf")
    # 只有没有超时的才写进缓存
    if cache is not None and res.engine != "ocr_timeout_fallback":
        cache[digest] = res
    return res


# ==================== Layer 3: Pluggable Offline VLM + Cold-Load Lifecycle ====================


class VlmCaptionProvider(abc.ABC):
    """Abstract offline VLM diagram captioner with explicit 6 GB VRAM cold-load/unload hooks."""

    model_name: str = "disabled"

    async def ensure_loaded(self) -> None:
        """Optional hook to warm up VLM or evict competing online LLM before offline batching."""

    async def unload(self) -> None:
        """Mandatory hook invoked in `finally` to release GPU VRAM after offline batching."""

    @abc.abstractmethod
    async def caption_diagram(
        self,
        image_bytes: bytes,
        doc_id: str,
        pdf_page_index: int,
        diagram_index: int,
        context_hint: str = "",
        prompt_override: Optional[str] = None,
    ) -> DiagramCaptionResult:
        """"""

    @asynccontextmanager
    async def cold_load_session(self) -> AsyncIterator["VlmCaptionProvider"]:
        """Guarantees VRAM cleanup via `unload()` even when batch processing raises an exception."""
        await self.ensure_loaded()
        try:
            yield self
        finally:
            try:
                await self.unload()
            except Exception as exc:  # pragma: no cover
                logger.warning("Failed to unload VLM after cold-load session: %s", exc)


class DisabledVlmProvider(VlmCaptionProvider):
    """Default zero-VRAM placeholder when `ENABLE_OFFLINE_VLM_CAPTION=false`."""

    model_name = "disabled"

    async def caption_diagram(
        self,
        image_bytes: bytes,
        doc_id: str,
        pdf_page_index: int,
        diagram_index: int,
        context_hint: str = "",
        prompt_override: Optional[str] = None,
    ) -> DiagramCaptionResult:
        _ = (image_bytes, context_hint)
        raise RuntimeError(
            "Offline VLM captioning is disabled (ENABLE_OFFLINE_VLM_CAPTION=false). "
            "Configure a local Apache-2.0 VLM (e.g. qwen2.5vl:7b) before running batch captioning."
        )


class LocalVlmCaptionProvider(VlmCaptionProvider):
    """Intranet-only VLM client supporting Ollama (with keep_alive=0 cold unload) & OpenAI-compat/LM Studio."""

    def __init__(
        self,
        settings: Settings,
        guard: OutboundGuard,
        evict_online_llm_first: bool = True,
        *,
        provider: Optional[str] = None,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
    ) -> None:
        self.provider = (provider or settings.vlm_provider).lower().strip()
        self.base_url = (base_url or settings.vlm_base_url).rstrip("/")
        guard.validate_url(self.base_url)
        self.api_key = api_key if api_key is not None else settings.vlm_api_key
        self.model_name = model_name or settings.vlm_model_name
        self.unload_after_batch = settings.vlm_unload_after_batch
        self.timeout_sec = settings.vlm_request_timeout_sec
        self.evict_online_llm_first = evict_online_llm_first
        self.online_llm_model = settings.llm_model_name
        self.online_llm_base = settings.llm_base_url.rstrip("/")
        self._guard = guard

    async def _ollama_set_keep_alive(self, base_url: str, model: str, keep_alive: Any) -> None:
        import httpx

        self._guard.validate_url(base_url)
        async with httpx.AsyncClient(timeout=20.0, trust_env=False) as client:
            resp = await client.post(
                f"{base_url}/api/generate",
                json={"model": model, "prompt": "", "keep_alive": keep_alive, "stream": False},
            )
            if resp.status_code >= 400:
                logger.warning("Ollama keep_alive=%s for %s returned HTTP %s", keep_alive, model, resp.status_code)

    async def ensure_loaded(self) -> None:
        """On 6 GB VRAM (RTX 3060), evict competing online LLM before cold-loading VLM."""
        if self.provider == "ollama" and self.evict_online_llm_first and self.online_llm_model:
            try:
                await self._ollama_set_keep_alive(self.online_llm_base, self.online_llm_model, 0)
                logger.info("Evicted online LLM (%s) to free 6 GB VRAM before VLM cold-load.", self.online_llm_model)
            except Exception as exc:
                logger.warning("Skipping online LLM eviction (%s): %s", self.online_llm_model, exc)

    async def unload(self) -> None:
        """Explicitly release VLM from GPU VRAM when batch finishes (`keep_alive: 0` on Ollama)."""
        if not self.unload_after_batch:
            return
        if self.provider == "ollama":
            await self._ollama_set_keep_alive(self.base_url, self.model_name, 0)
            logger.info("Unloaded VLM (%s) from VRAM via Ollama keep_alive=0.", self.model_name)

    async def caption_diagram(
        self,
        image_bytes: bytes,
        doc_id: str,
        pdf_page_index: int,
        diagram_index: int,
        context_hint: str = "",
        prompt_override: Optional[str] = None,
    ) -> DiagramCaptionResult:
        import io
        import httpx

        # Normalize & downscale (max side <= 768px) to JPEG for LM Studio compatibility and 3x faster vision encoding
        mime = "image/jpeg"
        send_bytes = image_bytes # 二进制内容
        try:
            from PIL import Image

            pil = Image.open(io.BytesIO(image_bytes)).convert("RGB")
            max_side = 768
            if max(pil.width, pil.height) > max_side:
                pil.thumbnail((max_side, max_side), Image.Resampling.LANCZOS)# 重采样算法
            buf = io.BytesIO()
            pil.save(buf, format="JPEG", quality=85, optimize=True)
            send_bytes = buf.getvalue() 
            mime = "image/jpeg"
        except Exception:
            if image_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
                mime = "image/png"
            else:
                mime = "image/jpeg"

        b64 = base64.b64encode(send_bytes).decode("ascii")
        user_prompt = prompt_override or VLM_ELECTRICAL_CAPTION_PROMPT
        if context_hint:
            user_prompt = f"{user_prompt}\n页面上下文参考：{context_hint[:200]}"

        async with httpx.AsyncClient(timeout=self.timeout_sec, trust_env=False) as client:
            if self.provider == "ollama": # 主要为了开销 参数 返回格式 请求地址都不一样
                resp = await client.post(
                    f"{self.base_url}/api/chat",
                    json={
                        "model": self.model_name,
                        "stream": False,
                        "keep_alive": "2m",# 常驻时间
                        "options": {"temperature": 0.0, "num_predict": 220},
                        "messages": [
                            {"role": "user", "content": user_prompt, "images": [b64]},
                        ],
                    },
                )
                resp.raise_for_status()
                raw_text = str(resp.json().get("message", {}).get("content") or "").strip()
            else:
                headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
                endpoint = (
                    f"{self.base_url}/chat/completions"
                    if self.base_url.endswith("/v1")
                    else f"{self.base_url}/v1/chat/completions"
                )
                resp = await client.post(
                    endpoint,
                    headers=headers,
                    json={
                        "model": self.model_name,
                        "temperature": 0.0,
                        "max_tokens": 220,
                        "reasoning_effort": "none",
                        "messages": [
                            {
                                "role": "user",
                                "content": [
                                    {"type": "text", "text": user_prompt},
                                    {
                                        "type": "image_url",
                                        "image_url": {"url": f"data:{mime};base64,{b64}"},
                                    },
                                ],
                            }
                        ],
                    },
                )
                resp.raise_for_status()
                choices = resp.json().get("choices") or []
                raw_text = str(choices[0]["message"]["content"]).strip() if choices else ""

        prefixed = f"[AI 生成图注·仅用于定位原图] {raw_text}" if raw_text else "[AI 生成图注·仅用于定位原图] 电气示意图"
        return DiagramCaptionResult(
            doc_id=doc_id,
            pdf_page_index=pdf_page_index, # 第几页
            diagram_index=diagram_index, # 第几张图
            caption_text=prefixed,
            vlm_model=self.model_name,
            chunk_type="diagram_caption",
            retrieval_only=True, # 仅用于定位
        )


def build_ocr_provider(settings: Settings, guard: OutboundGuard) -> OcrProvider:
    if not settings.enable_ocr_fallback:
        return NoopOcrProvider()
    url = settings.ocr_service_url.strip()
    if not url:
        return NoopOcrProvider()
    if url.lower() == "local":
        return LocalRapidOcrProvider()
    return HttpOcrProvider(url, guard)


def build_vlm_provider(settings: Settings, guard: OutboundGuard) -> VlmCaptionProvider:
    if not settings.enable_offline_vlm_caption:
        return DisabledVlmProvider()
    return LocalVlmCaptionProvider(settings, guard)


def build_backup_vlm_provider(settings: Settings, guard: OutboundGuard) -> Optional[VlmCaptionProvider]:
    if not settings.enable_offline_vlm_caption:
        return None
    if not (settings.vlm_backup_base_url or "").strip() or not (settings.vlm_backup_model_name or "").strip():
        return None
    return LocalVlmCaptionProvider(
        settings,
        guard,
        evict_online_llm_first=False,
        provider=settings.vlm_backup_provider,
        base_url=settings.vlm_backup_base_url,
        api_key=settings.vlm_backup_api_key,
        model_name=settings.vlm_backup_model_name,
    )


# ==================== Three-Tier Fallback: PDF Native -> CPU OCR -> VLM ====================


@dataclass(frozen=True)
class ThreeTierPageResult:
    page_num: int
    text: str
    source_modality: str  # native | ocr_high_conf | ocr_low_conf | diagram_caption
    tier_used: str        # pdf_native | ocr | ocr_low_conf | vlm | ocr_vlm_hybrid | empty
    ocr_confidence: Optional[float] = None


async def resolve_page_three_tier(
    page_num: int,
    native_text: str,
    render_image_fn: Any,
    ocr_provider: OcrProvider,
    vlm_provider: VlmCaptionProvider,
    doc_id: str,
    min_native_chars: int = 30,
    ocr_confidence_threshold: float = 0.80,
    ocr_cache: Optional[Dict[str, OcrResult]] = None,
    ocr_timeout_sec: float = DEFAULT_OCR_PAGE_TIMEOUT_SEC,
) -> ThreeTierPageResult:
    """Strict 3-tier industrial fallback: PDF native -> CPU RapidOCR (150 DPI) -> VLM (OCR-guided).

    - Tier 1 (PDF native): if native text >= `min_native_chars`, returns immediately (0 OCR, 0 VLM).
    - Tier 2 (CPU OCR): runs with 15s timeout & SHA-256 cache; high confidence (>= 0.80) returns `ocr_high_conf`.
    - Tier 3 (VLM fallback): when OCR yields empty/low-confidence text (e.g. pure wiring schematic),
      passes image + any OCR snippets as `context_hint` into VLM (`diagram_caption`, retrieval-only).
    """
    if not should_trigger_ocr(native_text, min_native_chars=min_native_chars): #原生文本够多（返回不稀疏） 直接返回原文本
        return ThreeTierPageResult(
            page_num=page_num,
            text=native_text.strip(),
            source_modality="native",
            tier_used="pdf_native",
        )

    img_bytes: Optional[bytes] = None
    ocr_res: Optional[OcrResult] = None

    if not isinstance(ocr_provider, NoopOcrProvider): #有OCR能力 才渲染调用OCR
        img_bytes = render_image_fn(page_num, OCR_RENDER_DPI)
        ocr_res = await recognize_page_with_timeout_and_cache(
            ocr_provider,
            img_bytes,
            cache=ocr_cache,
            confidence_threshold=ocr_confidence_threshold,
            timeout_sec=ocr_timeout_sec,
        )
        if ocr_res.text and ocr_res.chunk_type == "text": #当OCR_res.text非空 识别的类型是文本不是其他类型
            return ThreeTierPageResult( #返回 如果不满足 就留着给后面VLM提示或兜底
                page_num=page_num,
                text=ocr_res.text,
                source_modality="ocr_high_conf",
                tier_used="ocr",
                ocr_confidence=ocr_res.confidence,
            )

    if not isinstance(vlm_provider, DisabledVlmProvider): # 当VLM没有被禁用
        if img_bytes is None: #如果前面没有渲染过 这里渲染一次 避免重复渲染
            img_bytes = render_image_fn(page_num, OCR_RENDER_DPI)
        ocr_hint = f"OCR识别参考文字：{ocr_res.text[:200]}" if (ocr_res and ocr_res.text) else ""
        try:
            cap = await vlm_provider.caption_diagram(
                image_bytes=img_bytes,
                doc_id=doc_id,
                pdf_page_index=page_num,
                diagram_index=0,
                context_hint=ocr_hint,
            )# 接收返回值
            combined = (
                f"{cap.caption_text}\n[OCR辅助编号] {ocr_res.text[:200]}"
                if (ocr_res and ocr_res.text)
                else cap.caption_text
            ) #成功拼接
            return ThreeTierPageResult(
                page_num=page_num,
                text=combined,
                source_modality="diagram_caption",
                tier_used="ocr_vlm_hybrid" if (ocr_res and ocr_res.text) else "vlm",
                ocr_confidence=ocr_res.confidence if ocr_res else None,
            )
        except Exception as exc:
            logger.warning("Tier-3 VLM fallback failed on page %s: %s", page_num, exc) #抛出异常 继续执行

    if ocr_res and ocr_res.text: #返回低值信度OCR
        return ThreeTierPageResult(
            page_num=page_num,
            text=ocr_res.text,
            source_modality="ocr_low_conf",
            tier_used="ocr_low_conf",
            ocr_confidence=ocr_res.confidence,
        )

    return ThreeTierPageResult( #全失败 返回原生文本
        page_num=page_num,
        text=(native_text or "").strip(),
        source_modality="native",
        tier_used="empty",
    )
