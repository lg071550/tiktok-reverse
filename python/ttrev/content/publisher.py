"""Video publication via TikTok's web-studio project post endpoint."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

from ..client import MobileClient
from ..exceptions import HttpTransportError, UpstreamApiError
from ..types import PostOptions, PostReceipt, UploadedAsset
from .uploader import VodUploader

_TAG_RE = re.compile(r"#([\w\u00C0-\u024F]+)")
_VISIBILITY = {"public": 0, "friends": 1, "private": 2}
_STUDIO_POST_URL = (
    "https://www.tiktok.com/tiktok/web/project/post/v1/"
    "?app_name=tiktok_web&channel=tiktok_web&device_platform=web&aid=1988"
)
_BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def _utf16_units(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def parse_hashtags(caption: str) -> list[dict[str, Any]]:
    tags: list[dict[str, Any]] = []
    for m in _TAG_RE.finditer(caption):
        tags.append(
            {
                "start": _utf16_units(caption[: m.start()]),
                "end": _utf16_units(caption[: m.end()]),
                "type": 1,
                "hashtag_name": m.group(1),
                "is_commerce": False,
            }
        )
    return tags


class VideoPublisher:
    def __init__(
        self,
        client: MobileClient,
        *,
        uploader: VodUploader | None = None,
        post_url: str | None = None,
    ) -> None:
        self.client = client
        self.uploader = uploader or VodUploader(client)
        self.post_url = post_url or _STUDIO_POST_URL

    def _mirror_web_cookies(self) -> None:
        if self.client.transport.cookies_for(self.post_url).get("sessionid"):
            return
        api_ck = self.client.transport.cookies_for(self.client.account.locale.api_host + "/")
        for k, v in api_ck.items():
            self.client.transport.put_cookie(k, v, self.post_url)

    def publish_asset(
        self,
        asset: UploadedAsset,
        options: PostOptions | None = None,
    ) -> PostReceipt:
        opts = options or PostOptions()
        extras = parse_hashtags(opts.caption)
        cid = uuid.uuid4().hex[:21]

        feature_common: dict[str, Any] = {
            "geofencing_regions": [],
            "playlist_name": "",
            "playlist_id": "",
            "tcm_params": '{"commerce_toggle_info":{}}',
            "sound_exemption": 0,
            "anchors": [],
            "vedit_common_info": {"draft": "", "video_id": asset.vid},
            "privacy_setting_info": {
                "visibility_type": _VISIBILITY[opts.visibility],
                "allow_duet": 1 if opts.allow_duet else 0,
                "allow_stitch": 1 if opts.allow_stitch else 0,
                "allow_comment": 1 if opts.allow_comment else 0,
            },
        }
        if opts.schedule_time is not None:
            feature_common["schedule_time"] = opts.schedule_time

        music_info = {"music_id": opts.music_id} if opts.music_id else {}
        payload: dict[str, Any] = {
            "post_common_info": {
                "creation_id": cid,
                "enter_post_page_from": 1,
                "post_type": 3,
            },
            "feature_common_info_list": [feature_common],
            "single_post_req_list": [
                {
                    "batch_index": 0,
                    "video_id": asset.vid,
                    "is_long_video": 0,
                    "single_post_feature_info": {
                        "text": opts.caption,
                        "text_extra": extras,
                        "markup_text": opts.caption,
                        "music_info": music_info,
                        "poster_delay": int(opts.cover_tsp * 1000),
                    },
                }
            ],
        }
        if opts.extra_fields:
            payload.update(opts.extra_fields)

        self._mirror_web_cookies()
        tz = self.client.account.locale.timezone_name
        url = (
            f"{self.post_url}&tz_name={tz}"
            if "?" in self.post_url and "tz_name=" not in self.post_url
            else self.post_url
        )
        resp = self.client.transport.send(
            "POST",
            url,
            headers={
                "content-type": "application/json",
                "origin": "https://www.tiktok.com",
                "referer": "https://www.tiktok.com/tiktokstudio/upload",
                "user-agent": _BROWSER_UA,
            },
            body=json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
            sign=False,
        )
        if not resp.ok:
            raise HttpTransportError(
                f"video publish HTTP {resp.status}",
                status_code=resp.status,
                body=resp.text[:500],
            )
        result = self.client.decode_response(resp)
        raw_list = result.get("single_post_resp_list")
        first: dict[str, Any] = (
            raw_list[0] if isinstance(raw_list, list) and raw_list and isinstance(raw_list[0], dict) else {}
        )
        if first.get("status_code") not in (None, 0):
            raise UpstreamApiError(
                str(first.get("status_msg") or "video publish rejected"),
                code=first.get("status_code"),
                data=result,
            )
        raw_aweme = result.get("aweme")
        aweme: dict[str, Any] = raw_aweme if isinstance(raw_aweme, dict) else {}
        aweme_id = first.get("item_id") or aweme.get("aweme_id") or result.get("aweme_id")
        if not aweme_id:
            raise UpstreamApiError("publish response missing item_id", data=result)
        raw_share = aweme.get("share_info")
        share: dict[str, Any] = raw_share if isinstance(raw_share, dict) else {}
        return PostReceipt(
            aweme_id=str(aweme_id),
            share_url=share.get("share_url") or aweme.get("share_url"),
            create_time=aweme.get("create_time"),
            raw=result,
        )

    def upload_and_publish(
        self,
        video_bytes: bytes,
        options: PostOptions | None = None,
    ) -> tuple[UploadedAsset, PostReceipt]:
        asset = self.uploader.upload_video(video_bytes)
        receipt = self.publish_asset(asset, options=options)
        return asset, receipt
