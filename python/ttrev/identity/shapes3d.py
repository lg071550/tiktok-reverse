"""Pure-NumPy+Pillow 3D matching-shape captcha solver."""

from __future__ import annotations

import io
import math
from collections import deque
from typing import Any

from .vision import load_vision, sobel_grads


def _hull_area(mask: Any, np: Any) -> float:
    pts: list[tuple[int, int]] = []
    for y in range(mask.shape[0]):
        cols = np.where(mask[y])[0]
        if len(cols):
            pts.append((int(cols[0]), y))
            if cols[-1] != cols[0]:
                pts.append((int(cols[-1]), y))
    pts = sorted(set(pts))
    if len(pts) < 3:
        return float(int(mask.sum()))

    def cross(o: tuple[int, int], a: tuple[int, int], b: tuple[int, int]) -> int:
        return (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])

    lower: list[tuple[int, int]] = []
    for p in pts:
        while len(lower) >= 2 and cross(lower[-2], lower[-1], p) <= 0:
            lower.pop()
        lower.append(p)
    upper: list[tuple[int, int]] = []
    for p in reversed(pts):
        while len(upper) >= 2 and cross(upper[-2], upper[-1], p) <= 0:
            upper.pop()
        upper.append(p)
    hull = lower[:-1] + upper[:-1]
    area2 = 0
    for idx in range(len(hull)):
        x1, y1 = hull[idx]
        x2, y2 = hull[(idx + 1) % len(hull)]
        area2 += x1 * y2 - x2 * y1
    return abs(area2) * 0.5 + len(pts) * 0.5


def _find_components(
    mask: Any,
    arr: Any,
    np: Any,
    *,
    min_area: int,
    max_merge_area: int = 160,
) -> list[tuple[Any, Any]]:
    h, w = mask.shape
    visited = np.zeros((h, w), dtype=bool)
    raw: list[tuple[Any, Any]] = []
    for y0 in range(h):
        for x0 in range(w):
            if not mask[y0, x0] or visited[y0, x0]:
                continue
            q = deque([(y0, x0)])
            visited[y0, x0] = True
            pts = []
            while q:
                y, x = q.popleft()
                pts.append((y, x))
                for dy, dx in ((-1, 0), (1, 0), (0, -1), (0, 1)):
                    ny, nx = y + dy, x + dx
                    if 0 <= ny < h and 0 <= nx < w and mask[ny, nx] and not visited[ny, nx]:
                        visited[ny, nx] = True
                        q.append((ny, nx))
            if len(pts) >= 25:
                raw.append((np.array([p[0] for p in pts]), np.array([p[1] for p in pts])))

    changed = True
    while changed:
        changed = False
        for i in range(len(raw)):
            for j in range(i + 1, len(raw)):
                ys1, xs1 = raw[i]
                ys2, xs2 = raw[j]
                if min(len(ys1), len(ys2)) > max_merge_area:
                    continue
                gx = max(0, max(int(xs1.min()), int(xs2.min())) - min(int(xs1.max()), int(xs2.max())))
                gy = max(0, max(int(ys1.min()), int(ys2.min())) - min(int(ys1.max()), int(ys2.max())))
                if gx <= 8 and gy <= 8:
                    rgb_d = float(np.linalg.norm(arr[ys1, xs1].mean(axis=0) - arr[ys2, xs2].mean(axis=0)))
                    if rgb_d < 32.0:
                        raw[i] = (np.concatenate([ys1, ys2]), np.concatenate([xs1, xs2]))
                        raw.pop(j)
                        changed = True
                        break
            if changed:
                break
    return [(ys, xs) for ys, xs in raw if len(ys) >= min_area]


def _hole_count(carved: Any, np: Any) -> int:
    bh_o, bw_o = carved.shape
    inv = ~carved
    seen = np.zeros_like(inv)
    holes = 0
    for hy0 in range(bh_o):
        for hx0 in range(bw_o):
            if not inv[hy0, hx0] or seen[hy0, hx0]:
                continue
            hq = deque([(hy0, hx0)])
            seen[hy0, hx0] = True
            touches = False
            cnt = 0
            while hq:
                hy, hx = hq.popleft()
                cnt += 1
                if hy == 0 or hy == bh_o - 1 or hx == 0 or hx == bw_o - 1:
                    touches = True
                for dy, dx in ((-1, 0), (1, 0), (0, -1), (0, 1)):
                    ny, nx = hy + dy, hx + dx
                    if 0 <= ny < bh_o and 0 <= nx < bw_o and inv[ny, nx] and not seen[ny, nx]:
                        seen[ny, nx] = True
                        hq.append((ny, nx))
            if not touches and cnt >= 6:
                holes += 1
    return holes


def _shape_distance(a: dict[str, Any], b: dict[str, Any], np: Any, Image: Any, ImageFilter: Any) -> float:
    be_soft = np.asarray(b["pil_edge"].filter(ImageFilter.GaussianBlur(radius=1.5)), dtype=np.float32)
    be_n = be_soft / (float(np.linalg.norm(be_soft)) + 1e-6)
    bgx_n, bgy_n = b["ng"]

    best_siou = best_tiou = best_biou = best_gcos = best_encc = 0.0
    for ang in (-24, -14, -6, 0, 6, 14, 24):
        ra = (
            np.asarray(
                a["pil_sq"]
                .rotate(ang, resample=Image.Resampling.BILINEAR)
                .filter(ImageFilter.GaussianBlur(radius=1.8)),
                dtype=np.float32,
            )
            / 255.0
        )
        s_denom = max(1e-6, float(np.sum(np.maximum(ra, b["soft_m"]))))
        best_siou = max(best_siou, float(np.sum(np.minimum(ra, b["soft_m"]))) / s_denom)
        agx, agy = sobel_grads(ra, np)
        an = float(np.sqrt(np.sum(agx * agx + agy * agy))) + 1e-6
        best_gcos = max(best_gcos, float(np.sum((agx / an) * bgx_n + (agy / an) * bgy_n)))

        rb = (
            np.asarray(
                a["bnd_pil"]
                .rotate(ang, resample=Image.Resampling.BILINEAR)
                .filter(ImageFilter.GaussianBlur(radius=1.8)),
                dtype=np.float32,
            )
            / 255.0
        )
        b_denom = max(1e-6, float(np.sum(np.maximum(rb, b["bnd_soft"]))))
        best_biou = max(best_biou, float(np.sum(np.minimum(rb, b["bnd_soft"]))) / b_denom)

        rt = (
            np.asarray(
                a["t_pil"]
                .rotate(ang, resample=Image.Resampling.BILINEAR)
                .filter(ImageFilter.GaussianBlur(radius=1.6)),
                dtype=np.float32,
            )
            / 255.0
        )
        t_denom = max(1e-6, float(np.sum(np.maximum(rt, b["t_soft"]))))
        best_tiou = max(best_tiou, float(np.sum(np.minimum(rt, b["t_soft"]))) / t_denom)

        re_ = np.asarray(
            a["pil_edge"]
            .rotate(ang, resample=Image.Resampling.BILINEAR)
            .filter(ImageFilter.GaussianBlur(radius=1.5)),
            dtype=np.float32,
        )
        re_n = re_ / (float(np.linalg.norm(re_)) + 1e-6)
        best_encc = max(best_encc, float(np.sum(re_n * be_n)))

    hole_pen = (
        0.65 if (a["holes"] > 0) != (b["holes"] > 0) else 0.25 * abs(int(a["holes"]) - int(b["holes"]))
    )
    prof_d = float(np.linalg.norm(a["w_prof"] - b["w_prof"]) + np.linalg.norm(a["h_prof"] - b["h_prof"]))
    return (
        1.5 * (1.0 - best_siou)
        + 1.5 * (1.0 - best_tiou)
        + 2.2 * (1.0 - best_biou)
        + 1.8 * (1.0 - best_gcos)
        + 2.2 * (1.0 - best_encc)
        + 1.4 * abs(float(a["convexity"]) - float(b["convexity"]))
        + 0.6 * abs(math.log(max(1e-3, float(a["elong"])) / max(1e-3, float(b["elong"]))))
        + 0.7 * abs(float(a["sol"]) - float(b["sol"]))
        + 0.6 * abs(float(a["circ"]) - float(b["circ"]))
        + 0.35 * prof_d
        + hole_pen
    )


def match_3d_shapes(
    img_bytes: bytes,
) -> tuple[tuple[float, float], tuple[float, float], tuple[int, int]]:
    np, Image, ImageFilter = load_vision()
    arr = np.asarray(Image.open(io.BytesIO(img_bytes)).convert("RGB"), dtype=np.float32)
    h, w, _ = arr.shape
    cmin = arr.min(axis=2)
    chroma = arr.max(axis=2) - cmin
    gray = 0.299 * arr[:, :, 0] + 0.587 * arr[:, :, 1] + 0.114 * arr[:, :, 2]
    floor_luma = float(
        np.median(
            np.concatenate(
                [gray[:5, :].ravel(), gray[-5:, :].ravel(), gray[:, :5].ravel(), gray[:, -5:].ravel()]
            )
        )
    )
    gx_full, gy_full = sobel_grads(gray, np)
    gmag_full = np.hypot(gx_full, gy_full)

    chrom_mask = chroma > 13.5
    chrom_ccs = []
    for ys, xs in _find_components(chrom_mask, arr, np, min_area=180):
        if len(ys) > 12500:
            sub_mask = np.zeros((h, w), dtype=bool)
            sub_mask[ys, xs] = chroma[ys, xs] > 20.0
            sub = _find_components(sub_mask, arr, np, min_area=200, max_merge_area=100)
            chrom_ccs.extend(sub if len(sub) >= 2 else [(ys, xs)])
        else:
            chrom_ccs.append((ys, xs))

    p_cm = np.pad(chrom_mask, 3, constant_values=False)
    cm_dil = np.zeros((h, w), dtype=bool)
    for dy in range(7):
        for dx in range(7):
            cm_dil |= p_cm[dy : dy + h, dx : dx + w]

    neutral_mask = (~cm_dil) & (cmin < 180.0)
    neut_ccs = []
    for ys, xs in _find_components(neutral_mask, arr, np, min_area=220):
        if float(np.percentile(cmin[ys, xs], 25)) < 168.0:
            ncx, ncy = float(xs.mean()), float(ys.mean())
            inside = any(
                int(cx.min()) - 4 <= ncx <= int(cx.max()) + 4
                and int(cy.min()) - 4 <= ncy <= int(cy.max()) + 4
                for cy, cx in chrom_ccs
            )
            if not inside:
                neut_ccs.append((ys, xs))

    objs: list[dict[str, Any]] = []
    for ys, xs in chrom_ccs + neut_ccs:
        by0, by1 = int(ys.min()), int(ys.max()) + 1
        bx0, bx1 = int(xs.min()), int(xs.max()) + 1
        bw_o, bh_o = bx1 - bx0, by1 - by0
        if bw_o > w * 0.6 or bh_o > h * 0.7:
            continue
        crop = np.zeros((bh_o, bw_o), dtype=bool)
        crop[ys - by0, xs - bx0] = True
        crop_gray = gray[by0:by1, bx0:bx1]
        crop_cmin = cmin[by0:by1, bx0:bx1]
        obj_cmin_med = float(np.median(cmin[ys, xs]))
        carved = crop & ~(
            (crop_cmin > max(186.0, obj_cmin_med + 22.0)) & (crop_gray > floor_luma - 24.0)
        )

        side = max(bw_o, bh_o)
        oy, ox = (side - bh_o) // 2, (side - bw_o) // 2
        sq_m = np.zeros((side, side), dtype=np.uint8)
        sq_m[oy : oy + bh_o, ox : ox + bw_o] = carved.astype(np.uint8) * 255
        pil_sq = Image.fromarray(sq_m, mode="L").resize((48, 48), Image.Resampling.BILINEAR)
        soft_m = np.asarray(pil_sq.filter(ImageFilter.GaussianBlur(radius=1.8)), dtype=np.float32) / 255.0

        m48 = np.asarray(pil_sq, dtype=np.float32) > 127
        pm = np.pad(m48, 1, constant_values=False)
        er = m48 & pm[:-2, 1:-1] & pm[2:, 1:-1] & pm[1:-1, :-2] & pm[1:-1, 2:]
        bnd_pil = Image.fromarray((m48 & ~er).astype(np.uint8) * 255, mode="L")
        bnd_soft = np.asarray(bnd_pil.filter(ImageFilter.GaussianBlur(radius=1.8)), dtype=np.float32) / 255.0

        t_pil = Image.fromarray(carved.astype(np.uint8) * 255, mode="L").resize(
            (38, 38), Image.Resampling.BILINEAR
        )
        c_pil = Image.new("L", (48, 48), 0)
        c_pil.paste(t_pil, (5, 5))
        t_soft = np.asarray(c_pil.filter(ImageFilter.GaussianBlur(radius=1.6)), dtype=np.float32) / 255.0

        p_c = np.pad(crop, 1, constant_values=False)
        near = p_c[:-2, 1:-1] | p_c[2:, 1:-1] | p_c[1:-1, :-2] | p_c[1:-1, 2:] | crop
        sq_e = np.zeros((side, side), dtype=np.float32)
        sq_e[oy : oy + bh_o, ox : ox + bw_o] = gmag_full[by0:by1, bx0:bx1] * near
        mx_e = float(np.percentile(sq_e[sq_e > 0], 95)) if np.any(sq_e > 0) else 1.0
        sq_e_u8 = np.clip(sq_e / max(1e-3, mx_e) * 255.0, 0, 255).astype(np.uint8)
        pil_edge = Image.fromarray(sq_e_u8, mode="L").resize((48, 48), Image.Resampling.BILINEAR)

        sgx, sgy = sobel_grads(soft_m, np)
        sn = float(np.sqrt(np.sum(sgx * sgx + sgy * sgy))) + 1e-6

        dx = (xs - float(xs.mean())).astype(np.float64)
        dy = (ys - float(ys.mean())).astype(np.float64)
        cov = np.array([[np.mean(dx * dx), np.mean(dx * dy)], [np.mean(dx * dy), np.mean(dy * dy)]])
        eigvals = np.sort(np.linalg.eigvalsh(cov))[::-1]
        elong = float(np.sqrt(max(eigvals[0], 1e-6) / max(eigvals[1], 1e-6)))

        pad_m = np.pad(carved, 1, constant_values=False)
        perim = float(
            np.sum(
                (pad_m[1:-1, 1:-1] != pad_m[:-2, 1:-1]).astype(int)
                + (pad_m[1:-1, 1:-1] != pad_m[2:, 1:-1]).astype(int)
                + (pad_m[1:-1, 1:-1] != pad_m[1:-1, :-2]).astype(int)
                + (pad_m[1:-1, 1:-1] != pad_m[1:-1, 2:]).astype(int)
            )
        )
        area_c = max(1, int(carved.sum()))
        objs.append(
            {
                "cx": float(xs.mean()),
                "cy": float(ys.mean()),
                "holes": _hole_count(carved, np),
                "convexity": float(np.sum(m48)) / max(1.0, _hull_area(m48, np)),
                "elong": elong,
                "circ": 4.0 * math.pi * area_c / max(perim * perim, 1.0),
                "sol": area_c / max(1, bw_o * bh_o),
                "w_prof": np.array([m48[i * 6 : (i + 1) * 6, :].mean() for i in range(8)], dtype=np.float32),
                "h_prof": np.array([m48[:, i * 6 : (i + 1) * 6].mean() for i in range(8)], dtype=np.float32),
                "pil_sq": pil_sq,
                "soft_m": soft_m,
                "bnd_pil": bnd_pil,
                "bnd_soft": bnd_soft,
                "t_pil": c_pil,
                "t_soft": t_soft,
                "pil_edge": pil_edge,
                "ng": (sgx / sn, sgy / sn),
            }
        )

    if len(objs) < 2:
        raise ValueError(f"3D segmentation found fewer than 2 objects ({len(objs)})")

    best_score = 1e9
    best_pair = (0, 1)
    for i in range(len(objs)):
        for j in range(i + 1, len(objs)):
            d = _shape_distance(objs[i], objs[j], np, Image, ImageFilter)
            if d < best_score:
                best_score = d
                best_pair = (i, j)

    o1, o2 = objs[best_pair[0]], objs[best_pair[1]]
    return (float(o1["cx"]), float(o1["cy"])), (float(o2["cx"]), float(o2["cy"])), (w, h)
