"""Authenticated engagement actions: like, comment, follow, bookmark, share."""

from __future__ import annotations

from typing import Any

from ..client import MobileClient
from ..types import ActionReceipt


class SocialActions:
    def __init__(self, client: MobileClient) -> None:
        self.client = client

    def like(self, aweme_id: str, *, channel_id: int = 0) -> ActionReceipt:
        res = self.client.call(
            "/aweme/v1/commit/item/digg/",
            method="GET",
            query={"aweme_id": aweme_id, "type": "1", "channel_id": str(channel_id)},
        )
        return ActionReceipt(
            ok=True, action="like", target_id=aweme_id, status_code=int(res.get("status_code", 0)), raw=res
        )

    def unlike(self, aweme_id: str, *, channel_id: int = 0) -> ActionReceipt:
        res = self.client.call(
            "/aweme/v1/commit/item/digg/",
            method="GET",
            query={"aweme_id": aweme_id, "type": "0", "channel_id": str(channel_id)},
        )
        return ActionReceipt(
            ok=True, action="unlike", target_id=aweme_id, status_code=int(res.get("status_code", 0)), raw=res
        )

    def comment(
        self,
        aweme_id: str,
        text: str,
        *,
        reply_id: str | None = None,
        reply_to_reply_id: str | None = None,
    ) -> ActionReceipt:
        if not text.strip():
            raise ValueError("comment text must not be empty")
        form: dict[str, Any] = {
            "aweme_id": aweme_id,
            "text": text,
            "text_extra": "[]",
            "is_self_see": "0",
            "channel_id": "0",
        }
        if reply_id:
            form["reply_id"] = reply_id
        if reply_to_reply_id:
            form["reply_to_reply_id"] = reply_to_reply_id
        res = self.client.call("/aweme/v1/comment/publish/", form=form)
        raw_c = res.get("comment")
        cobj: dict[str, Any] = raw_c if isinstance(raw_c, dict) else {}
        cid = cobj.get("cid")
        return ActionReceipt(
            ok=True,
            action="comment",
            target_id=aweme_id,
            comment_id=str(cid) if cid is not None else None,
            status_code=int(res.get("status_code", 0)),
            raw=res,
        )

    def like_comment(self, aweme_id: str, comment_id: str, *, like: bool = True) -> ActionReceipt:
        res = self.client.call(
            "/aweme/v1/comment/digg/",
            method="GET",
            query={
                "aweme_id": aweme_id,
                "cid": comment_id,
                "digg_type": "1" if like else "2",
                "channel_id": "0",
            },
        )
        return ActionReceipt(
            ok=True,
            action="like_comment" if like else "unlike_comment",
            target_id=aweme_id,
            comment_id=comment_id,
            status_code=int(res.get("status_code", 0)),
            raw=res,
        )

    def delete_comment(self, comment_id: str) -> ActionReceipt:
        res = self.client.call("/aweme/v1/comment/delete/", method="GET", query={"cid": comment_id})
        return ActionReceipt(
            ok=True,
            action="delete_comment",
            target_id=comment_id,
            comment_id=comment_id,
            status_code=int(res.get("status_code", 0)),
            raw=res,
        )

    def follow(
        self,
        *,
        user_id: str | None = None,
        sec_user_id: str | None = None,
        from_source: int = 19,
    ) -> ActionReceipt:
        return self._toggle_follow(
            follow=True, user_id=user_id, sec_user_id=sec_user_id, from_source=from_source
        )

    def unfollow(
        self,
        *,
        user_id: str | None = None,
        sec_user_id: str | None = None,
        from_source: int = 19,
    ) -> ActionReceipt:
        return self._toggle_follow(
            follow=False, user_id=user_id, sec_user_id=sec_user_id, from_source=from_source
        )

    def _toggle_follow(
        self,
        *,
        follow: bool,
        user_id: str | None,
        sec_user_id: str | None,
        from_source: int,
    ) -> ActionReceipt:
        if not user_id and not sec_user_id:
            raise ValueError("user_id or sec_user_id is required")
        q: dict[str, str] = {"type": "1" if follow else "0", "from": str(from_source), "channel_id": "0"}
        if user_id:
            q["user_id"] = user_id
        if sec_user_id:
            q["sec_user_id"] = sec_user_id
        res = self.client.call("/aweme/v1/commit/follow/user/", method="GET", query=q)
        return ActionReceipt(
            ok=True,
            action="follow" if follow else "unfollow",
            target_id=user_id or sec_user_id or "",
            status_code=int(res.get("status_code", 0)),
            raw=res,
        )

    def bookmark(self, aweme_id: str, *, active: bool = True) -> ActionReceipt:
        res = self.client.call(
            "/aweme/v1/aweme/collect/",
            method="GET",
            query={"aweme_id": aweme_id, "action": "1" if active else "0", "type": "0"},
        )
        return ActionReceipt(
            ok=True,
            action="bookmark" if active else "unbookmark",
            target_id=aweme_id,
            status_code=int(res.get("status_code", 0)),
            raw=res,
        )

    def share(self, aweme_id: str) -> ActionReceipt:
        res = self.client.call(
            "/aweme/v1/aweme/stats/",
            form={"item_id": aweme_id, "share_delta": "1", "aweme_type": "0"},
        )
        return ActionReceipt(
            ok=True, action="share", target_id=aweme_id, status_code=int(res.get("status_code", 0)), raw=res
        )
