"""Dual watermark engine: visible diagonal text watermark + block DCT-QIM blind watermark.

Blind watermark payload:
  - 64-bit opaque `watermark_id` (16 lowercase hex chars, zero PII encoded in image).
  - Embedded periodically across 8x8 luminance DCT blocks so any 512x512 tile holds multiple
    redundant copies and survives WebP/JPEG compression via majority voting.
"""

from __future__ import annotations

import io
import math
from typing import Optional, Protocol

try:
    import numpy as np
except ImportError:  # pragma: no cover
    np = None  # type: ignore[assignment]

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:  # pragma: no cover
    Image = None  # type: ignore[assignment]
    ImageDraw = None  # type: ignore[assignment]
    ImageFont = None  # type: ignore[assignment]


class BlindWatermarkEngine(Protocol):
    def embed(self, image_rgb: "np.ndarray", watermark_id_hex: str) -> "np.ndarray": ...
    def extract(self, image_rgb: "np.ndarray") -> Optional[str]: ...


def _hex_to_bits(hex_id: str) -> list[int]:
    cleaned = hex_id.strip().lower()
    if len(cleaned) != 16:
        raise ValueError("watermark_id_hex must be exactly 16 hex characters (64-bit).")
    val = int(cleaned, 16)
    return [(val >> (63 - i)) & 1 for i in range(64)]


def _bits_to_hex(bits: list[int]) -> str:
    if len(bits) != 64:
        raise ValueError("Expected 64 bits.")
    val = 0
    for b in bits:
        val = (val << 1) | (1 if b else 0)
    return f"{val:016x}"


def _build_dct_matrix(n: int = 8) -> "np.ndarray":
    assert np is not None
    mat = np.zeros((n, n), dtype=np.float32)
    for k in range(n):
        alpha = math.sqrt(1.0 / n) if k == 0 else math.sqrt(2.0 / n)
        for i in range(n):
            mat[k, i] = alpha * math.cos(math.pi * (2 * i + 1) * k / (2 * n))
    return mat


class BlockDctQimWatermarkEngine:
    """Zero-extra-dependency 8x8 DCT-QIM blind watermark engine with periodic tiling."""

    # Mid-frequency coefficient pair (robust against WebP/JPEG quantization & visually imperceptible)
    COEFF_A = (3, 4)
    COEFF_B = (4, 3)

    def __init__(self, strength: float = 18.0) -> None:
        if np is None:
            raise RuntimeError("numpy is required for BlockDctQimWatermarkEngine.")
        self.strength = float(strength)
        self._dct = _build_dct_matrix(8)
        self._idct = self._dct.T

    def embed(self, image_rgb: "np.ndarray", watermark_id_hex: str) -> "np.ndarray":
        assert np is not None
        bits = _hex_to_bits(watermark_id_hex)
        arr = image_rgb.astype(np.float32, copy=True)
        h, w = arr.shape[:2]
        bh, bw = h // 8, w // 8
        if bh * bw < 64:
            return image_rgb

        # Work on Rec.601 luminance channel Y, then apply delta back to RGB
        y_orig = 0.299 * arr[:, :, 0] + 0.587 * arr[:, :, 1] + 0.114 * arr[:, :, 2]
        y_mod = y_orig.copy()

        r1, c1 = self.COEFF_A
        r2, c2 = self.COEFF_B
        delta_s = self.strength
        idx = 0

        for by in range(bh):
            y0 = by * 8
            for bx in range(bw):
                x0 = bx * 8
                bit = bits[idx % 64]
                idx += 1
                block = y_orig[y0 : y0 + 8, x0 : x0 + 8]
                coeff = self._dct @ block @ self._idct
                a = float(coeff[r1, c1])
                b = float(coeff[r2, c2])
                diff = a - b
                if bit == 1 and diff < delta_s:
                    shift = (delta_s - diff) * 0.5
                    coeff[r1, c1] = a + shift
                    coeff[r2, c2] = b - shift
                elif bit == 0 and diff > -delta_s:
                    shift = (delta_s + diff) * 0.5
                    coeff[r1, c1] = a - shift
                    coeff[r2, c2] = b + shift
                y_mod[y0 : y0 + 8, x0 : x0 + 8] = self._idct @ coeff @ self._dct

        y_diff = y_mod - y_orig
        for ch in range(3):
            arr[:, :, ch] = np.clip(arr[:, :, ch] + y_diff, 0.0, 255.0)
        return arr.astype(np.uint8)

    def extract(self, image_rgb: "np.ndarray") -> Optional[str]:
        assert np is not None
        arr = image_rgb.astype(np.float32, copy=False)
        h, w = arr.shape[:2]
        bh, bw = h // 8, w // 8
        if bh * bw < 64:
            return None

        y = 0.299 * arr[:, :, 0] + 0.587 * arr[:, :, 1] + 0.114 * arr[:, :, 2]
        r1, c1 = self.COEFF_A
        r2, c2 = self.COEFF_B

        votes_one = [0] * 64
        votes_zero = [0] * 64
        idx = 0
        for by in range(bh):
            y0 = by * 8
            for bx in range(bw):
                x0 = bx * 8
                block = y[y0 : y0 + 8, x0 : x0 + 8]
                coeff = self._dct @ block @ self._idct
                if float(coeff[r1, c1]) >= float(coeff[r2, c2]):
                    votes_one[idx % 64] += 1
                else:
                    votes_zero[idx % 64] += 1
                idx += 1

        bits = [1 if votes_one[i] >= votes_zero[i] else 0 for i in range(64)]
        return _bits_to_hex(bits)


def apply_visible_watermark(
    image: "Image.Image",
    watermark_text: str,
    high_density: bool = False,
) -> "Image.Image":
    """Overlay tiled 30-degree diagonal semi-transparent visible watermark.

    PRD_v2.md (rev 2.6) §3.3 high-density spec (when blind watermark degraded):
      - grid spacing <= 240 px, 30 deg diagonal, font >= 16 pt, opacity 18%-22%.
    """
    if Image is None or ImageDraw is None:
        raise RuntimeError("Pillow is required for visible watermarking.")
    if not watermark_text.strip():
        return image

    base = image.convert("RGBA")
    w, h = base.size
    overlay = Image.new("RGBA", (w, h), (0, 0, 0, 0))

    font_size = 18 if high_density else 16
    try:
        font = ImageFont.truetype("DejaVuSans.ttf", font_size)
    except Exception:
        font = ImageFont.load_default()

    alpha = 52 if high_density else 36  # ~20% opacity for high_density, ~14% for standard
    step_x = 220 if high_density else 320
    step_y = 180 if high_density else 240

    # Render single text stamp rotated 30 degrees, then tile cleanly
    stamp_w = max(240, len(watermark_text) * (font_size // 2 + 4) + 40)
    stamp_h = font_size * 3
    stamp = Image.new("RGBA", (stamp_w, stamp_h), (0, 0, 0, 0))
    draw = ImageDraw.Draw(stamp)
    draw.text((12, font_size // 2), watermark_text, fill=(180, 40, 40, alpha), font=font)
    rotated = stamp.rotate(30, expand=True)

    for y in range(-rotated.height // 2, h + rotated.height, step_y):
        offset = (y // step_y) % 2 * (step_x // 2)
        for x in range(-rotated.width // 2 + offset, w + rotated.width, step_x):
            overlay.alpha_composite(rotated, (x, y))

    merged = Image.alpha_composite(base, overlay)
    return merged.convert("RGB")


def encode_image_bytes(image: "Image.Image", fmt: str = "webp", quality: int = 94) -> bytes:
    """Encode PIL Image into WebP, JPEG, or lossless PNG bytes."""
    buf = io.BytesIO()
    f = fmt.lower()
    if f == "webp":
        image.save(buf, format="WEBP", quality=quality, method=4)
    elif f in ("jpeg", "jpg"):
        image.convert("RGB").save(buf, format="JPEG", quality=quality, optimize=True)
    elif f == "png":
        image.save(buf, format="PNG", optimize=True)
    else:
        raise ValueError(f"Unsupported image format: {fmt}")
    return buf.getvalue()
