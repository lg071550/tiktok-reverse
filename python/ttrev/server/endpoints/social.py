"""Social actions and feed discovery endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from ...social.actions import SocialActions
from ...social.reader import FeedReader
from ..payloads import BookmarkPayload, CommentPayload, FollowPayload, LikePayload
from ..runtime import ClientPool, get_clients

router = APIRouter(prefix="/v1/accounts", tags=["social"])


@router.post("/{account_id}/social/like")
def like_item(
    account_id: str,
    body: LikePayload,
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    client = clients.get(account_id)
    actions = SocialActions(client)
    res = actions.unlike(body.aweme_id) if body.unlike else actions.like(body.aweme_id)
    clients.persist(client)
    return res.model_dump(exclude={"raw"})


@router.post("/{account_id}/social/comment")
def comment_item(
    account_id: str,
    body: CommentPayload,
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    client = clients.get(account_id)
    res = SocialActions(client).comment(body.aweme_id, body.text, reply_id=body.reply_id)
    clients.persist(client)
    return res.model_dump(exclude={"raw"})


@router.post("/{account_id}/social/follow")
def follow_account(
    account_id: str,
    body: FollowPayload,
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    client = clients.get(account_id)
    actions = SocialActions(client)
    res = (
        actions.unfollow(user_id=body.user_id, sec_user_id=body.sec_user_id)
        if body.unfollow
        else actions.follow(user_id=body.user_id, sec_user_id=body.sec_user_id)
    )
    clients.persist(client)
    return res.model_dump(exclude={"raw"})


@router.post("/{account_id}/social/bookmark")
def bookmark_item(
    account_id: str,
    body: BookmarkPayload,
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    client = clients.get(account_id)
    res = SocialActions(client).bookmark(body.aweme_id, active=body.active)
    clients.persist(client)
    return res.model_dump(exclude={"raw"})


@router.get("/{account_id}/feed")
def get_feed(account_id: str, count: int = 10, clients: ClientPool = Depends(get_clients)) -> dict[str, Any]:
    return FeedReader(clients.get(account_id)).feed(count=count)


@router.get("/{account_id}/detail/{aweme_id}")
def get_detail(
    account_id: str,
    aweme_id: str,
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    return FeedReader(clients.get(account_id)).video_detail(aweme_id)


@router.get("/{account_id}/posts/{sec_user_id}")
def get_posts(
    account_id: str,
    sec_user_id: str,
    count: int = 10,
    max_cursor: int = 0,
    clients: ClientPool = Depends(get_clients),
) -> dict[str, Any]:
    return FeedReader(clients.get(account_id)).user_posts(sec_user_id, count=count, max_cursor=max_cursor)
