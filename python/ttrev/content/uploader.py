"""ByteDance VideoX/ImageX single and multipart upload pipeline."""

from __future__ import annotations

import json
import zlib
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlencode

from ..client import MobileClient
from ..exceptions import MediaUploadError
from ..types import UploadedAsset, VodCredentials
from .sigv4 import sign_v4

CHUNK_BYTES = 5 * 1024 * 1024


def _crc32_str(data: bytes) -> str:
    return f"{zlib.crc32(data) & 0xFFFFFFFF:08x}"


def _parse_vod_creds(payload: Mapping[str, Any], section: str = "video_config") -> VodCredentials:
    cfg = payload.get(section)
    if not isinstance(cfg, dict):
        raise MediaUploadError(f"upload auth response missing {section!r}")
    auth = cfg.get("authorization2") or cfg.get("authorization") or cfg
    if not isinstance(auth, dict):
        raise MediaUploadError(f"upload auth {section!r} missing credentials block")
    ak = auth.get("access_key_id") or auth.get("AccessKeyId") or cfg.get("access_key_id")
    sk = auth.get("secret_access_key") or auth.get("SecretAccessKey") or cfg.get("secret_access_key")
    st = auth.get("session_token") or auth.get("SessionToken") or cfg.get("session_token")
    space = auth.get("space_name") or cfg.get("spaceName") or cfg.get("space_name")
    host = (
        cfg.get("videoHostName")
        or cfg.get("imageHostName")
        or cfg.get("upload_host")
        or "vod-us-east-1.tiktokv.com"
    )
    if not all([ak, sk, st, space]):
        raise MediaUploadError("incomplete STS upload credentials")
    return VodCredentials(
        access_key_id=str(ak),
        secret_access_key=str(sk),
        session_token=str(st),
        space_name=str(space),
        upload_host=str(host),
        region=str(auth.get("region") or cfg.get("region") or "us-east-1"),
        service="vod" if section == "video_config" else "imagex",
    )


class VodUploader:
    def __init__(
        self,
        client: MobileClient,
        *,
        auth_path: str = "/aweme/v1/upload/authkey/",
        vod_scheme: str = "https",
        chunk_size: int = CHUNK_BYTES,
    ) -> None:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        self.client = client
        self.auth_path = auth_path
        self.vod_scheme = vod_scheme
        self.chunk_size = chunk_size

    def fetch_credentials(self, *, section: str = "video_config") -> VodCredentials:
        res = self.client.call(self.auth_path, method="POST", form={"scene": "1"})
        return _parse_vod_creds(res, section=section)

    def _signed_vod_call(
        self,
        *,
        method: str,
        url: str,
        creds: VodCredentials,
        body: bytes = b"",
        content_type: str | None = None,
    ) -> dict[str, Any]:
        extra = {"content-type": content_type} if content_type else None
        hdrs = sign_v4(
            method=method,
            url=url,
            access_key_id=creds.access_key_id,
            secret_access_key=creds.secret_access_key,
            session_token=creds.session_token,
            region=creds.region,
            service=creds.service,
            body=body,
            extra_headers=extra,
        )
        resp = self.client.transport.send(method, url, headers=hdrs, body=body, sign=False)
        if not resp.ok:
            raise MediaUploadError(f"VOD {method} {url} HTTP {resp.status}: {resp.text[:300]}")
        try:
            data = resp.json()
        except ValueError as exc:
            raise MediaUploadError("VOD returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise MediaUploadError("VOD response must be an object")
        meta = data.get("ResponseMetadata")
        if isinstance(meta, dict) and meta.get("Error"):
            raise MediaUploadError(f"VOD error: {meta['Error']}")
        return data

    def apply(self, creds: VodCredentials, file_size: int) -> dict[str, Any]:
        qs = urlencode(
            {
                "Action": "ApplyUploadInner",
                "Version": "2020-11-19",
                "SpaceName": creds.space_name,
                "FileType": "video" if creds.service == "vod" else "image",
                "IsInner": "1",
                "FileSize": str(file_size),
            }
        )
        data = self._signed_vod_call(
            method="GET",
            url=f"{self.vod_scheme}://{creds.upload_host}/top/v1?{qs}",
            creds=creds,
        )
        res = data.get("Result")
        if not isinstance(res, dict):
            raise MediaUploadError("ApplyUploadInner missing Result")
        nodes = res.get("InnerUploadAddress", {}).get("UploadNodes")
        if not isinstance(nodes, list) or not nodes:
            raise MediaUploadError("ApplyUploadInner missing UploadNodes")
        node = nodes[0]
        infos = node.get("StoreInfos") or []
        if not infos:
            raise MediaUploadError("ApplyUploadInner missing StoreInfos")
        return {
            "session_key": str(node["SessionKey"]),
            "upload_host": str(node["UploadHost"]),
            "store_uri": str(infos[0]["StoreUri"]),
            "auth": str(infos[0]["Auth"]),
        }

    def _put_single(self, *, host: str, uri: str, auth: str, data: bytes) -> None:
        resp = self.client.transport.send(
            "POST",
            f"{self.vod_scheme}://{host}/upload/v1/{uri}",
            headers={
                "authorization": auth,
                "content-crc32": _crc32_str(data),
                "content-type": "application/octet-stream",
            },
            body=data,
            sign=False,
        )
        if not resp.ok:
            raise MediaUploadError(f"single upload HTTP {resp.status}: {resp.text[:300]}")
        payload = resp.json()
        if payload.get("code") not in (None, 2000, 0):
            raise MediaUploadError(f"single upload rejected: {payload}")

    def _put_multipart(self, *, host: str, uri: str, auth: str, data: bytes) -> None:
        base = f"{self.vod_scheme}://{host}/upload/v1/{uri}"
        init = self.client.transport.send(
            "POST", f"{base}?uploads", headers={"authorization": auth}, sign=False
        )
        if not init.ok:
            raise MediaUploadError(f"multipart init HTTP {init.status}")
        init_json = init.json()
        up_id = (init_json.get("data") or {}).get("uploadid") or init_json.get("uploadid")
        if not up_id:
            raise MediaUploadError("multipart init missing uploadid")

        parts: list[str] = []
        idx = 1
        for offset in range(0, len(data), self.chunk_size):
            chunk = data[offset : offset + self.chunk_size]
            crc = _crc32_str(chunk)
            resp = self.client.transport.send(
                "POST",
                f"{base}?partNumber={idx}&uploadID={up_id}",
                headers={
                    "authorization": auth,
                    "content-crc32": crc,
                    "content-type": "application/octet-stream",
                },
                body=chunk,
                sign=False,
            )
            if not resp.ok:
                raise MediaUploadError(f"chunk {idx} HTTP {resp.status}")
            parts.append(f"{idx}:{crc}")
            idx += 1

        fin = self.client.transport.send(
            "POST",
            f"{base}?uploadID={up_id}",
            headers={"authorization": auth, "content-type": "text/plain; charset=utf-8"},
            body=",".join(parts).encode("utf-8"),
            sign=False,
        )
        if not fin.ok:
            raise MediaUploadError(f"multipart finish HTTP {fin.status}")

    def commit(
        self,
        creds: VodCredentials,
        session_key: str,
        *,
        functions: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        qs = urlencode(
            {
                "Action": "CommitUploadInner",
                "Version": "2020-11-19",
                "SpaceName": creds.space_name,
            }
        )
        body = json.dumps(
            {"SessionKey": session_key, "Functions": functions or [{"name": "GetMeta"}]},
            separators=(",", ":"),
        ).encode("utf-8")
        data = self._signed_vod_call(
            method="POST",
            url=f"{self.vod_scheme}://{creds.upload_host}/top/v1?{qs}",
            creds=creds,
            body=body,
            content_type="application/json; charset=utf-8",
        )
        res = data.get("Result")
        if not isinstance(res, dict):
            raise MediaUploadError("CommitUploadInner missing Result")
        items = res.get("Results") or []
        if not items:
            raise MediaUploadError("CommitUploadInner missing Results")
        return dict(items[0])

    def upload_video(self, video_bytes: bytes) -> UploadedAsset:
        if not video_bytes:
            raise ValueError("video_bytes must not be empty")
        creds = self.fetch_credentials(section="video_config")
        slot = self.apply(creds, len(video_bytes))
        if len(video_bytes) <= self.chunk_size:
            self._put_single(
                host=slot["upload_host"],
                uri=slot["store_uri"],
                auth=slot["auth"],
                data=video_bytes,
            )
        else:
            self._put_multipart(
                host=slot["upload_host"],
                uri=slot["store_uri"],
                auth=slot["auth"],
                data=video_bytes,
            )
        committed = self.commit(creds, slot["session_key"])
        vid = committed.get("Vid") or committed.get("vid")
        if not vid:
            raise MediaUploadError("CommitUploadInner missing Vid")
        meta = committed.get("VideoMeta") or {}
        return UploadedAsset(
            vid=str(vid),
            session_key=slot["session_key"],
            store_uri=slot["store_uri"],
            poster_uri=meta.get("PosterUri") or committed.get("PosterUri"),
            width=int(meta["Width"]) if "Width" in meta else None,
            height=int(meta["Height"]) if "Height" in meta else None,
            duration_ms=int(float(meta["Duration"]) * 1000) if "Duration" in meta else None,
        )
