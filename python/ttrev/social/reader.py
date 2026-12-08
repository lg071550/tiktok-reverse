"""Read-only feed, video detail, user profile/posts, comments, and health probe."""

from __future__ import annotations

from typing import Any

from ..client import MobileClient


class FeedReader:
    def __init__(self, client: MobileClient) -> None:
        self.client = client

    def feed(self, *, count: int = 10, pull_type: int = 0) -> dict[str, Any]:
        return self.client.call(
            "/aweme/v1/feed/",
            method="GET",
            base_url=self.client.account.locale.core_host,
            query={
                "count": str(count),
                "pull_type": str(pull_type),
                "type": "0",
                "is_cold_start": "1",
            },
        )

    def video_detail(self, aweme_id: str) -> dict[str, Any]:
        return self.client.call("/aweme/v1/aweme/detail/", method="GET", query={"aweme_id": aweme_id})

    def user_posts(self, sec_user_id: str, *, count: int = 10, max_cursor: int = 0) -> dict[str, Any]:
        return self.client.call(
            "/aweme/v1/aweme/post/",
            method="GET",
            base_url=self.client.account.locale.core_host,
            query={
                "sec_user_id": sec_user_id,
                "count": str(count),
                "max_cursor": str(max_cursor),
            },
        )

    def user_profile(self, *, sec_user_id: str | None = None, user_id: str | None = None) -> dict[str, Any]:
        if not sec_user_id and not user_id:
            raise ValueError("sec_user_id or user_id is required")
        q: dict[str, str] = {}
        if sec_user_id:
            q["sec_user_id"] = sec_user_id
        if user_id:
            q["user_id"] = user_id
        return self.client.call("/aweme/v1/user/profile/other/", method="GET", query=q)

    def comments(self, aweme_id: str, *, cursor: int = 0, count: int = 20) -> dict[str, Any]:
        return self.client.call(
            "/aweme/v2/comment/list/",
            method="GET",
            query={"aweme_id": aweme_id, "cursor": str(cursor), "count": str(count)},
        )

    def probe(self, *, sample_aweme_id: str | None = None) -> dict[str, Any]:
        report: dict[str, Any] = {
            "account_id": self.client.account.account_id,
            "build_id": self.client.account.build_id,
            "device_id": self.client.account.device.device_id,
            "has_session_token": bool(self.client.account.session_token),
            "checks": {},
        }
        try:
            res = self.feed(count=3)
            raw = res.get("aweme_list")
            items: list[Any] = raw if isinstance(raw, list) else []
            report["checks"]["feed"] = {"ok": True, "item_count": len(items)}
        except Exception as exc:
            report["checks"]["feed"] = {"ok": False, "error": str(exc)}

        if sample_aweme_id:
            try:
                det = self.video_detail(sample_aweme_id)
                report["checks"]["detail"] = {
                    "ok": isinstance(det.get("aweme_detail"), dict),
                    "aweme_id": sample_aweme_id,
                }
            except Exception as exc:
                report["checks"]["detail"] = {"ok": False, "error": str(exc)}
        return report
