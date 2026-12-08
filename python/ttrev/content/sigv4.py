"""AWS SigV4 signing for ByteDance VOD/ImageX upload requests."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
from collections.abc import Mapping
from urllib.parse import quote, urlsplit


def _hmac256(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).digest()


def _derive_key(secret: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = _hmac256(("AWS4" + secret).encode("utf-8"), date_stamp)
    k_reg = _hmac256(k_date, region)
    k_svc = _hmac256(k_reg, service)
    return _hmac256(k_svc, "aws4_request")


def _sorted_query(query: str) -> str:
    if not query:
        return ""
    items: list[tuple[str, str]] = []
    for seg in query.split("&"):
        if not seg:
            continue
        k, v = seg.split("=", 1) if "=" in seg else (seg, "")
        items.append((quote(k, safe="-_.~"), quote(v, safe="-_.~")))
    items.sort()
    return "&".join(f"{k}={v}" for k, v in items)


def sign_v4(
    *,
    method: str,
    url: str,
    access_key_id: str,
    secret_access_key: str,
    session_token: str,
    region: str = "us-east-1",
    service: str = "vod",
    body: bytes = b"",
    extra_headers: Mapping[str, str] | None = None,
    amz_date: str | None = None,
) -> dict[str, str]:
    parts = urlsplit(url)
    now_utc = dt.datetime.now(dt.timezone.utc)
    stamp_dt = amz_date or now_utc.strftime("%Y%m%dT%H%M%SZ")
    day = stamp_dt[:8]
    body_sha = hashlib.sha256(body).hexdigest()

    hdrs: dict[str, str] = {
        "host": parts.netloc,
        "x-amz-date": stamp_dt,
        "x-amz-security-token": session_token,
        "x-amz-content-sha256": body_sha,
    }
    for k, v in (extra_headers or {}).items():
        hdrs[k.lower().strip()] = str(v).strip()

    keys = sorted(hdrs.keys())
    canon_hdrs = "".join(f"{k}:{hdrs[k]}\n" for k in keys)
    signed = ";".join(keys)
    canon_req = "\n".join(
        [method.upper(), parts.path or "/", _sorted_query(parts.query), canon_hdrs, signed, body_sha]
    )
    scope = f"{day}/{region}/{service}/aws4_request"
    sts = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            stamp_dt,
            scope,
            hashlib.sha256(canon_req.encode("utf-8")).hexdigest(),
        ]
    )
    sig = hmac.new(
        _derive_key(secret_access_key, day, region, service),
        sts.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {
        **hdrs,
        "authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, "
            f"SignedHeaders={signed}, Signature={sig}"
        ),
    }
