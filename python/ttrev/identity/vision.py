"""Pure-Python / NumPy+Pillow solvers for hashcash, slide, and whirl captchas."""

from __future__ import annotations

import io
import math
import random
import time
import zlib
from typing import Any

from ..exceptions import ConfigurationError

_B36 = "0123456789abcdefghijklmnopqrstuvwxyz"
_POW_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
VIEW_W = 348
VIEW_H = 217


def load_vision() -> tuple[Any, Any, Any]:
    try:
        import numpy as np
        from PIL import Image, ImageFilter
    except ModuleNotFoundError as exc:
        raise ConfigurationError(
            "numpy and pillow are required for local captcha solving; "
            "install with `pip install 'ttrev[captcha]'`"
        ) from exc
    return np, Image, ImageFilter


def sobel_grads(gray: Any, np: Any) -> tuple[Any, Any]:
    p = np.pad(gray.astype(np.float32), 1, mode="edge")
    gx = (p[:-2, 2:] + 2 * p[1:-1, 2:] + p[2:, 2:]) - (
        p[:-2, :-2] + 2 * p[1:-1, :-2] + p[2:, :-2]
    )
    gy = (p[2:, :-2] + 2 * p[2:, 1:-1] + p[2:, 2:]) - (
        p[:-2, :-2] + 2 * p[:-2, 1:-1] + p[:-2, 2:]
    )
    return gx, gy


def make_verify_fp(now_ms: int | None = None) -> str:
    ms = now_ms if now_ms is not None else time.time_ns() // 1_000_000
    b36 = ""
    n = ms
    while n > 0:
        n, rem = divmod(n, 36)
        b36 = _B36[rem] + b36
    b36 = b36 or "0"
    chars = "0123456789" + _POW_CHARS
    segs = ["".join(random.choice(chars) for _ in range(k)) for k in (8, 4, 4, 4, 12)]
    segs[2] = "4" + segs[2][1:]
    segs[3] = chars[(chars.index(segs[3][0]) & 3) | 8] + segs[3][1:]
    return f"verify_{b36}_{'_'.join(segs)}"


def crack_hashcash(
    prefix: str,
    required_bits: int,
    stamp: int,
    *,
    suffix_len: int = 8,
    max_iters: int = 1_000_000,
) -> str:
    if required_bits <= 0 or required_bits > 32:
        raise ValueError(f"required_bits must be in 1..32, got {required_bits}")
    shift = 32 - required_bits
    target = (int(stamp) & 0xFFFFFFFF) >> shift
    alphabet = _POW_CHARS
    base = len(alphabet)
    state = [random.randrange(base) for _ in range(suffix_len)]
    for _ in range(max_iters):
        cand = prefix + "".join(alphabet[idx] for idx in state)
        if ((zlib.crc32(cand.encode("utf-8")) & 0xFFFFFFFF) >> shift) == target:
            return cand
        for pos in range(suffix_len):
            state[pos] = (state[pos] + 1) % base
            if state[pos] != 0:
                break
    raise RuntimeError(f"hashcash search exceeded {max_iters} iterations")


def match_slide(
    background: bytes,
    piece: bytes,
    *,
    tip_y: int | None = None,
) -> tuple[int, int]:
    np, Image, _ = load_vision()
    bg_rgb = np.asarray(Image.open(io.BytesIO(background)).convert("RGB"), dtype=np.float32)
    bg_gray = 0.299 * bg_rgb[:, :, 0] + 0.587 * bg_rgb[:, :, 1] + 0.114 * bg_rgb[:, :, 2]
    pc_rgba = np.asarray(Image.open(io.BytesIO(piece)).convert("RGBA"), dtype=np.float32)

    alpha = pc_rgba[:, :, 3] > 128
    ys, xs = np.where(alpha)
    if len(xs) == 0:
        raise ValueError("puzzle piece has no opaque pixels")
    y0, y1, x0, x1 = int(ys.min()), int(ys.max()) + 1, int(xs.min()), int(xs.max()) + 1
    crop_a = alpha[y0:y1, x0:x1]
    crop_rgb = pc_rgba[y0:y1, x0:x1, :3]
    crop_gray = 0.299 * crop_rgb[:, :, 0] + 0.587 * crop_rgb[:, :, 1] + 0.114 * crop_rgb[:, :, 2]

    bg_gx, bg_gy = sobel_grads(bg_gray, np)
    bg_mag = np.hypot(bg_gx, bg_gy)
    agx, agy = sobel_grads(crop_a.astype(np.float32) * 255.0, np)
    amag = np.hypot(agx, agy)

    eroded = crop_a
    for _ in range(2):
        eroded = (
            eroded
            & np.pad(eroded[:-1, :], ((1, 0), (0, 0)), constant_values=False)
            & np.pad(eroded[1:, :], ((0, 1), (0, 0)), constant_values=False)
            & np.pad(eroded[:, :-1], ((0, 0), (1, 0)), constant_values=False)
            & np.pad(eroded[:, 1:], ((0, 0), (0, 1)), constant_values=False)
        )
    inner_mask = eroded.astype(np.float32)

    ph, pw = crop_a.shape
    bh, bw = bg_gray.shape
    fh, fw = bh + ph - 1, bw + pw - 1

    def ncc(img: Any, tmpl: Any, mask: Any) -> Any:
        msum = float(mask.sum())
        if msum < 10:
            return np.zeros((bh - ph + 1, bw - pw + 1), dtype=np.float32)
        tmean = float((tmpl * mask).sum()) / msum
        t = (tmpl - tmean) * mask
        tnorm = float(np.sqrt((t * t).sum())) + 1e-6
        fi = np.fft.rfft2(img, s=(fh, fw))
        fi2 = np.fft.rfft2(img * img, s=(fh, fw))
        fm = np.fft.rfft2(mask[::-1, ::-1], s=(fh, fw))
        ft = np.fft.rfft2(t[::-1, ::-1], s=(fh, fw))
        si = np.fft.irfft2(fi * fm, s=(fh, fw))[ph - 1 : bh, pw - 1 : bw]
        si2 = np.fft.irfft2(fi2 * fm, s=(fh, fw))[ph - 1 : bh, pw - 1 : bw]
        corr = np.fft.irfft2(fi * ft, s=(fh, fw))[ph - 1 : bh, pw - 1 : bw]
        var = np.maximum(si2 - (si * si) / msum, 1e-4)
        return corr / (np.sqrt(var) * tnorm)

    pgx, pgy = sobel_grads(crop_gray, np)
    score = (
        ncc(bg_mag, amag, np.ones_like(amag, dtype=np.float32))
        + 0.6 * ncc(bg_gray, crop_gray, inner_mask)
        + 0.35 * (ncc(bg_gx, pgx, inner_mask) + ncc(bg_gy, pgy, inner_mask))
    )

    if tip_y is not None:
        exp_y = tip_y * (bh / (VIEW_H / 1.29))
        y_lo = max(0, int(round(exp_y - 35)))
        y_hi = min(score.shape[0], int(round(exp_y + 35)))
        if y_hi > y_lo:
            sub = score[y_lo:y_hi, :]
            _, sx = np.unravel_index(int(np.argmax(sub)), sub.shape)
            return int(sx) - x0, bw

    _, best_x = np.unravel_index(int(np.argmax(score)), score.shape)
    return int(best_x) - x0, bw


def match_whirl(outer: bytes, inner: bytes) -> float:
    np, Image, _ = load_vision()
    o = np.asarray(Image.open(io.BytesIO(outer)).convert("RGBA"), dtype=np.float32)
    i = np.asarray(Image.open(io.BytesIO(inner)).convert("RGBA"), dtype=np.float32)
    oh, ow, _ = o.shape
    ih, iw, _ = i.shape
    ocx, ocy = (ow - 1) / 2.0, (oh - 1) / 2.0
    icx, icy = (iw - 1) / 2.0, (ih - 1) / 2.0

    in_alpha = i[:, :, 3] > 128
    in_r = np.sqrt((np.arange(ih)[:, None] - icy) ** 2 + (np.arange(iw)[None, :] - icx) ** 2)
    r_disc = float(in_r[in_alpha].max()) if np.any(in_alpha) else iw / 2.0
    thetas = np.linspace(0, 2 * math.pi, 360, endpoint=False)

    def sample_ring(img: Any, cx: float, cy: float, offsets: tuple[float, ...]) -> Any:
        bands = []
        for off in offsets:
            r = r_disc + off
            xs = np.clip(np.round(cx + r * np.cos(thetas)).astype(int), 0, img.shape[1] - 1)
            ys = np.clip(np.round(cy + r * np.sin(thetas)).astype(int), 0, img.shape[0] - 1)
            bands.append(img[ys, xs, :3])
        return np.concatenate(bands, axis=1)

    in_band = sample_ring(i, icx, icy, (-3.0, -2.0, -1.0))
    out_band = sample_ring(o, ocx, ocy, (3.0, 2.0, 1.0))
    scores = [float(np.mean(np.abs(np.roll(in_band, deg, axis=0) - out_band))) for deg in range(360)]
    return float(int(np.argmin(scores)))


def drag_path(target_x: int, *, y: int = 0) -> list[dict[str, int]]:
    steps = random.randint(20, 28)
    t = random.randint(4, 10)
    pts: list[dict[str, int]] = []
    for k in range(1, steps + 1):
        prog = 1.0 - (1.0 - k / steps) ** 2.2
        t += random.randint(25, 60)
        pts.append({"x": round(target_x * prog), "y": y, "relative_time": t})
    pts.append({"x": target_x, "y": y, "relative_time": t + random.randint(25, 45)})
    return pts
