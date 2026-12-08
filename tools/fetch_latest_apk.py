"""Extract version metadata & native libraries from the latest TikTok APK via HTTP Range requests.

Downloads ONLY AndroidManifest.xml, libmetasec_ov.so, libEncryptor.so, and libsscronet.so (~3 MB
total instead of the full ~500 MB APK) so you can inspect new releases quickly.

Usage:
    python tools/fetch_latest_apk.py --out captures/latest_apk
"""

from __future__ import annotations

import argparse
import re
import struct
import zlib
from pathlib import Path

import wreq
from wreq.blocking import Client as BlockingClient
from wreq.redirect import Policy

APKPURE_LATEST_URL = "https://d.apkpure.com/b/APK/com.zhiliaoapp.musically?version=latest"
TARGETS = {
    "AndroidManifest.xml",
    "lib/arm64-v8a/libmetasec_ov.so",
    "lib/arm64-v8a/libEncryptor.so",
    "lib/arm64-v8a/libdelta.so",
    "lib/arm64-v8a/libsscronet.so",
}


def fetch_latest_binaries(out_dir: Path) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    client = BlockingClient(
        dns_options=wreq.DnsOptions(system_dns=True),
        redirect=Policy.limited(10),
    )
    try:
        return _download_targets(client, out_dir)
    finally:
        client.close()


def _download_targets(client: BlockingClient, out_dir: Path) -> dict[str, str]:
    hdrs = {
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        )
    }

    with client.head(APKPURE_LATEST_URL, headers=hdrs) as r:
        final_url = str(r.url)
        raw_cl = r.headers.get("content-length")

    if raw_cl is not None:
        cl = int(bytes(raw_cl).decode())
    else:
        with client.get(final_url, headers={**hdrs, "range": "bytes=0-1"}) as r:
            final_url = str(r.url)
            raw_cr = r.headers.get("content-range")
            if raw_cr is None:
                raise RuntimeError("upstream response missing both Content-Length and Content-Range")
            cl = int(bytes(raw_cr).decode().split("/")[-1])

    with client.get(final_url, headers={**hdrs, "range": f"bytes={cl - 65536}-{cl - 1}"}) as r:
        tail = bytes(r.bytes())
    eocd_pos = tail.rfind(b"PK\x05\x06")
    if eocd_pos == -1:
        raise RuntimeError("ZIP EOCD not found in APK tail")
    _, _, _, _, cd_size, cd_offset, _ = struct.unpack_from("<HHHHIIH", tail, eocd_pos + 4)

    with client.get(
        final_url,
        headers={**hdrs, "range": f"bytes={cd_offset}-{cd_offset + cd_size - 1}"},
    ) as r:
        cd = bytes(r.bytes())

    pos = 0
    saved: dict[str, Path] = {}
    while pos + 46 <= len(cd):
        if cd[pos : pos + 4] != b"PK\x01\x02":
            break
        (
            _, _, _, method, _, _, _, comp_size, uncomp_size, name_len, extra_len, comment_len,
            _, _, _, local_off,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", cd, pos + 4)
        name = cd[pos + 46 : pos + 46 + name_len].decode("utf-8", errors="replace")
        pos += 46 + name_len + extra_len + comment_len
        if name not in TARGETS:
            continue

        fetch_len = 30 + len(name.encode()) + 256 + comp_size
        end = min(cl - 1, local_off + fetch_len - 1)
        with client.get(final_url, headers={**hdrs, "range": f"bytes={local_off}-{end}"}) as r:
            chunk = bytes(r.bytes())
        lh_n, lh_e = struct.unpack_from("<HH", chunk, 26)
        raw = chunk[30 + lh_n + lh_e : 30 + lh_n + lh_e + comp_size]
        content = zlib.decompress(raw, -zlib.MAX_WBITS) if method == 8 else raw
        if len(content) != uncomp_size:
            raise RuntimeError(f"size mismatch for {name}: {len(content)} != {uncomp_size}")
        dest = out_dir / Path(name).name
        dest.write_bytes(content)
        saved[name] = dest

    info: dict[str, str] = {"final_url": final_url}
    if "lib/arm64-v8a/libmetasec_ov.so" in saved:
        ms = saved["lib/arm64-v8a/libmetasec_ov.so"].read_bytes()
        pattern = rb"v0\d\.\d+\.\d+[^\x00]{0,16}"
        vers = sorted({m.group(0).decode("ascii", "ignore") for m in re.finditer(pattern, ms)})
        info["metasec_versions"] = ", ".join(vers)
    if "AndroidManifest.xml" in saved:
        man = saved["AndroidManifest.xml"].read_bytes()
        u16 = [h.decode("utf-16-le", "ignore") for h in re.findall(rb"(?:[0-9.]\x00){5,12}", man)]
        app_vers = [s for s in u16 if re.fullmatch(r"\d{2}\.\d+\.\d+", s)]
        if app_vers:
            info["app_version"] = app_vers[0]
    return info


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch latest TikTok APK security binaries via HTTP Range")
    parser.add_argument("--out", default="captures/latest_apk", help="Output directory")
    args = parser.parse_args()
    info = fetch_latest_binaries(Path(args.out))
    for k, v in info.items():
        print(f"{k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
