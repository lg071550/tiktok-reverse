"""Import a captured TikTok Android session (from mitmproxy/Charles/HTTP Toolkit JSON or cURL) into ttrev.

Usage:
    # From a captured cURL command copied from Charles / Proxyman / HTTP Toolkit:
    python tools/import_capture.py --curl capture.txt --account-id creator-1 \
        --api-url http://127.0.0.1:8787 --api-key $env:TTREV_API_KEY

    # Or save a JSON payload to inspect / POST to /v1/devices/import manually:
    python tools/import_capture.py --curl capture.txt --account-id creator-1 --out session_import.json
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx

from ttrev import analyze_argus


def parse_curl_text(raw: str) -> tuple[str, dict[str, str]]:
    """Extract URL and lowercase headers from a copied `curl ...` command."""
    cleaned = raw.replace("\\\r\n", " ").replace("\\\n", " ").replace("^\r\n", " ").replace("^\n", " ")
    tokens = shlex.split(cleaned)
    url = ""
    headers: dict[str, str] = {}
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in {"-H", "--header"} and i + 1 < len(tokens):
            hdr = tokens[i + 1]
            if ":" in hdr:
                k, v = hdr.split(":", 1)
                headers[k.strip().lower()] = v.strip()
            i += 2
            continue
        if tok in {"-b", "--cookie"} and i + 1 < len(tokens):
            headers["cookie"] = tokens[i + 1]
            i += 2
            continue
        if tok in {"-A", "--user-agent"} and i + 1 < len(tokens):
            headers["user-agent"] = tokens[i + 1]
            i += 2
            continue
        if tok.startswith("http://") or tok.startswith("https://"):
            url = tok
        i += 1
    if not url:
        raise ValueError("could not find http(s) URL in cURL input")
    return url, headers


def build_import_payload(
    *,
    account_id: str,
    url: str,
    headers: dict[str, str],
    build_id: str = "android-48.1.3",
    proxy_url: str | None = None,
) -> dict[str, Any]:
    parsed = urlsplit(url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    device_id = params.get("device_id", "")
    install_id = params.get("iid", "")
    if not device_id or not install_id:
        raise ValueError("captured URL must include device_id and iid query parameters")

    res_raw = params.get("resolution", "1080*2400").replace("*", "x")
    device_overrides: dict[str, Any] = {
        "model": params.get("device_type", "Pixel 8"),
        "brand": params.get("device_brand", "google"),
        "manufacturer": params.get("device_brand", "google"),
        "android_release": params.get("os_version", "14"),
        "resolution": res_raw,
        "dpi": int(params.get("dpi", "420")),
        "channel": params.get("channel", "googleplay"),
        "abi": params.get("host_abi", "arm64-v8a"),
    }
    if params.get("openudid"):
        device_overrides["openudid"] = params["openudid"]
    if params.get("cdid"):
        device_overrides["cdid"] = params["cdid"]

    ua = headers.get("user-agent", "")
    build_match = re.search(r"Build/([^;)\s]+)", ua)
    if build_match:
        device_overrides["build_id"] = build_match.group(1)

    if headers.get("x-argus"):
        try:
            report = analyze_argus(headers["x-argus"], build=build_id)
            by_tag = {t["tag"]: t for t in report["tags"]}
            if 24 in by_tag and by_tag[24].get("utf8"):
                device_overrides["challenge_seed"] = by_tag[24]["utf8"]
            if 32 in by_tag and by_tag[32].get("bytes_hex"):
                device_overrides["session_blob_hex"] = by_tag[32]["bytes_hex"]
        except Exception as exc:
            print(f"[warn] could not analyze captured X-Argus: {exc}", file=sys.stderr)

    locale_overrides: dict[str, Any] = {
        "api_host": f"{parsed.scheme}://{parsed.netloc}",
        "core_host": f"{parsed.scheme}://{parsed.netloc}",
    }
    for key in (
        "locale",
        "language",
        "app_language",
        "region",
        "sys_region",
        "current_region",
        "op_region",
        "residence",
        "carrier_region",
        "carrier_region_v2",
        "mcc_mnc",
        "timezone_name",
    ):
        if params.get(key):
            locale_overrides[key] = params[key]
    for int_key in ("os_api", "timezone_offset", "last_install_time"):
        if params.get(int_key):
            locale_overrides[int_key] = int(params[int_key])

    cookies: list[dict[str, Any]] = []
    origin = f"{parsed.scheme}://{parsed.netloc}/"
    raw_cookie = headers.get("cookie", "")
    for item in raw_cookie.split(";"):
        part = item.strip()
        if "=" in part:
            cname, cval = part.split("=", 1)
            cookies.append({"name": cname.strip(), "value": cval.strip(), "url": origin, "path": "/"})

    return {
        "account_id": account_id,
        "device_id": device_id,
        "install_id": install_id,
        "build_id": build_id,
        "session_token": headers.get("x-tt-token"),
        "proxy_url": proxy_url,
        "cookies": cookies,
        "device_overrides": device_overrides,
        "locale_overrides": locale_overrides,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Import captured TikTok cURL into ttrev server")
    parser.add_argument("--curl", required=True, help="Path to text file containing copied cURL command")
    parser.add_argument("--account-id", required=True, help="Account ID in ttrev store")
    parser.add_argument("--build", default="android-48.1.3", help="Build spec ID or TOML path")
    parser.add_argument("--proxy", default=None, help="Optional sticky proxy URL")
    parser.add_argument("--out", default=None, help="Write JSON payload to file")
    parser.add_argument("--api-url", default=None, help="POST directly to running ttrev server")
    parser.add_argument("--api-key", default=None, help="Bearer API key for --api-url")
    args = parser.parse_args()

    url, headers = parse_curl_text(Path(args.curl).read_text(encoding="utf-8"))
    payload = build_import_payload(
        account_id=args.account_id,
        url=url,
        headers=headers,
        build_id=args.build,
        proxy_url=args.proxy,
    )
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Wrote {args.out}")
    if args.api_url:
        if not args.api_key:
            raise SystemExit("--api-key is required with --api-url")
        resp = httpx.post(
            f"{args.api_url.rstrip('/')}/v1/devices/import",
            headers={"Authorization": f"Bearer {args.api_key}"},
            json=payload,
            timeout=30,
        )
        print(f"HTTP {resp.status_code}: {resp.text}")
        return 0 if resp.is_success else 1
    if not args.out:
        print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
