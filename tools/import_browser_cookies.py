"""Import logged-in TikTok cookies directly from local Brave/Chrome DevTools (port 9222) into ttrev.

Usage:
    python tools/import_browser_cookies.py --account-id creator-1 \
        --api-url http://127.0.0.1:8787 --api-key $TTREV_API_KEY
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import struct
from pathlib import Path

import httpx

AUTH_COOKIES = {
    "sessionid",
    "sessionid_ss",
    "sid_tt",
    "sid_guard",
    "uid_tt",
    "uid_tt_ss",
    "sid_ucp_v1",
    "ssid_ucp_v1",
    "odin_tt",
    "msToken",
    "d_ticket",
    "cmpl_token",
    "multi_sids",
    "store-idc",
    "store-country-code",
    "store-country-code-src",
    "store-country-sign",
    "tt-target-idc",
    "tt-target-idc-sign",
    "tt_chain_token",
    "tt_csrf_token",
    "ttwid",
}


def _dpapi_unprotect_windows(data: bytes) -> bytes:
    import ctypes
    import ctypes.wintypes

    class _Blob(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _Blob(len(data), buf)
    blob_out = _Blob()
    if not ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    ):
        raise OSError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def read_tiktok_cookies_from_profile_db(user_data_dir: Path) -> dict[str, str]:
    """Decrypt Chromium/Brave `Cookies` SQLite DB directly on Windows via DPAPI + AES-256-GCM."""
    import shutil
    import sqlite3
    import tempfile

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    local_state = json.loads((user_data_dir / "Local State").read_text(encoding="utf-8"))
    raw_key = base64.b64decode(local_state["os_crypt"]["encrypted_key"])
    if raw_key[:5] != b"DPAPI":
        raise RuntimeError("expected Windows DPAPI encrypted browser key")
    master_key = _dpapi_unprotect_windows(raw_key[5:])
    cookies_db = user_data_dir / "Default" / "Network" / "Cookies"

    with tempfile.TemporaryDirectory() as tmp:
        dst = Path(tmp) / "Cookies"
        try:
            shutil.copy2(cookies_db, dst)
        except PermissionError as exc:
            import ctypes
            import ctypes.wintypes

            handle = ctypes.windll.kernel32.CreateFileW(
                str(cookies_db), 0x80000000, 0x7, None, 3, 0, None
            )
            if handle in (-1, 0):
                raise PermissionError(f"cannot open locked cookies DB: {cookies_db}") from exc
            try:
                chunks: list[bytes] = []
                buf = ctypes.create_string_buffer(65536)
                nread = ctypes.wintypes.DWORD(0)
                while (
                    ctypes.windll.kernel32.ReadFile(handle, buf, 65536, ctypes.byref(nread), None)
                    and nread.value > 0
                ):
                    chunks.append(buf.raw[: nread.value])
                dst.write_bytes(b"".join(chunks))
            finally:
                ctypes.windll.kernel32.CloseHandle(handle)

        conn = sqlite3.connect(dst)
        rows = conn.execute(
            "SELECT host_key, name, value, encrypted_value FROM cookies WHERE host_key LIKE '%tiktok%'"
        ).fetchall()
        conn.close()

    out: dict[str, str] = {}
    for host_key, name, value, enc_val in rows:
        if name not in AUTH_COOKIES or not str(host_key).lower().endswith("tiktok.com"):
            continue
        if value:
            out[str(name)] = str(value)
            continue
        enc = bytes(enc_val)
        if enc[:3] in (b"v10", b"v11"):
            pt = AESGCM(master_key).decrypt(enc[3:15], enc[15:], None)
            out[str(name)] = (
                pt[32:].decode("utf-8", errors="replace")
                if len(pt) >= 32
                else pt.decode("utf-8", errors="replace")
            )
        else:
            out[str(name)] = _dpapi_unprotect_windows(enc).decode("utf-8", errors="replace")
    if "sessionid" not in out:
        raise RuntimeError("no logged-in TikTok `sessionid` cookie found in browser profile DB")
    return out


async def _cdp_get_cookies(ws_path: str, port: int) -> list[dict[str, object]]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET {ws_path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        writer.write(req.encode())
        await writer.drain()
        hdr = await reader.readuntil(b"\r\n\r\n")
        if b"101" not in hdr.splitlines()[0]:
            raise RuntimeError("CDP WebSocket handshake failed")

        payload = json.dumps({"id": 1, "method": "Storage.getCookies", "params": {}}).encode()
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        frame = (
            bytes([0x81, 0x80 | len(payload)]) + mask + masked
            if len(payload) < 126
            else bytes([0x81, 0x80 | 126]) + struct.pack("!H", len(payload)) + mask + masked
        )
        writer.write(frame)
        await writer.drain()

        while True:
            b0, b1 = await reader.readexactly(2)
            opcode = b0 & 0x0F
            is_masked = bool(b1 & 0x80)
            length = b1 & 0x7F
            if length == 126:
                length = struct.unpack("!H", await reader.readexactly(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", await reader.readexactly(8))[0]
            m = await reader.readexactly(4) if is_masked else b""
            data = await reader.readexactly(length)
            if is_masked:
                data = bytes(b ^ m[i % 4] for i, b in enumerate(data))
            if opcode == 8:
                raise RuntimeError("CDP WebSocket closed before returning cookies")
            if opcode == 1:
                msg = json.loads(data.decode("utf-8"))
                if msg.get("id") == 1:
                    result = msg.get("result") or {}
                    return list(result.get("cookies") or [])
    finally:
        writer.close()


def read_tiktok_cookies_from_devtools(devtools_port_file: Path) -> dict[str, str]:
    lines = devtools_port_file.read_text(encoding="utf-8").strip().splitlines()
    port = int(lines[0])
    ws_path = lines[1].strip()
    all_cookies = asyncio.run(_cdp_get_cookies(ws_path, port))
    out: dict[str, str] = {}
    for c in all_cookies:
        domain = str(c.get("domain", "")).lower()
        name = str(c.get("name", ""))
        if domain.endswith("tiktok.com") and name in AUTH_COOKIES:
            out[name] = str(c.get("value", ""))
    if "sessionid" not in out:
        raise RuntimeError("no logged-in TikTok `sessionid` cookie found in browser")
    return out


def main() -> int:
    default_user_data = (
        Path(os.environ.get("LOCALAPPDATA", ""))
        / "BraveSoftware"
        / "Brave-Browser"
        / "User Data"
    )
    default_brave = default_user_data / "DevToolsActivePort"
    parser = argparse.ArgumentParser(
        description="Bootstrap a ttrev mobile account from Brave/Chrome TikTok cookies"
    )
    parser.add_argument("--account-id", required=True)
    parser.add_argument("--user-data-dir", default=str(default_user_data))
    parser.add_argument("--devtools-file", default=str(default_brave))
    parser.add_argument("--api-url", default="http://127.0.0.1:8787")
    parser.add_argument("--api-key", required=True)
    parser.add_argument("--proxy", default=None)
    args = parser.parse_args()

    devtools_path = Path(args.devtools_file)
    if devtools_path.exists():
        cookies = read_tiktok_cookies_from_devtools(devtools_path)
    else:
        cookies = read_tiktok_cookies_from_profile_db(Path(args.user_data_dir))
    resp = httpx.post(
        f"{args.api_url.rstrip('/')}/v1/devices/import-cookies",
        headers={"Authorization": f"Bearer {args.api_key}"},
        json={"account_id": args.account_id, "cookies": cookies, "proxy_url": args.proxy},
        timeout=60,
    )
    print(f"HTTP {resp.status_code}: {resp.text}")
    return 0 if resp.is_success else 1


if __name__ == "__main__":
    raise SystemExit(main())
