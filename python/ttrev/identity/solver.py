"""Pure-HTTP local captcha resolver for TikTok bdturing (`slide`, `whirl`, `3d`, `hashcash`)."""

from __future__ import annotations

import json
import random
import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any
from urllib.parse import urlencode

from ..exceptions import CaptchaChallengeError
from ..proxies import parse_proxy_url
from .captcha import ChallengeAnswer, ChallengeInput
from .shapes3d import match_3d_shapes
from .vision import (
    VIEW_H,
    VIEW_W,
    crack_hashcash,
    drag_path,
    make_verify_fp,
    match_slide,
    match_whirl,
)

_DEFAULT_HOST = "https://rc-verification-i18n.tiktokv.com"

_REGIONAL_HOSTS: dict[str, str] = {
    "va": "https://verification-va.tiktokv.com",
    "sg": "https://verification-sg.tiktok.com",
    "in": "https://verification-i18n.tiktok.com",
    "ie": "https://verification.tiktokw.eu",
    "ttp": "https://verification.tiktokw.us",
    "ttp2": "https://verification-ttp2.tiktokw.us",
    "no1a": "https://verification16-normal-no1a.tiktokw.eu",
    "useastred": "https://verification16-normal-useastred.tiktokw.eu",
}

_MODE_CODES: dict[str, str] = {
    "3d": "99997",
    "whirl": "99996",
    "icon": "99995",
    "voice": "99994",
    "hashcash": "99993",
    "slide": "99999",
}


def _parse_conf(raw: Any) -> dict[str, Any]:
    if isinstance(raw, str):
        try:
            loaded = json.loads(raw)
            return dict(loaded) if isinstance(loaded, dict) else {}
        except json.JSONDecodeError:
            return {}
    return dict(raw) if isinstance(raw, dict) else {}


class CaptchaEngine:
    """Pure-HTTP + NumPy/Pillow implementation of `ChallengeResolver`."""

    def __init__(
        self,
        *,
        host: str | None = None,
        aid: str = "1233",
        app_name: str = "musical_ly",
        channel: str = "googleplay",
        device_id: str = "0",
        install_id: str = "0",
        proxy: str | None = None,
        max_attempts: int = 3,
        pc_mode: bool = False,
        fallback: Callable[[ChallengeInput], ChallengeAnswer] | None = None,
    ) -> None:
        self.host = host
        self.aid = aid
        self.app_name = app_name
        self.channel = channel
        self.device_id = device_id
        self.install_id = install_id
        self.proxy: str | None = parse_proxy_url(proxy) if proxy else None
        self.max_attempts = max_attempts
        self.pc_mode = pc_mode
        self.fallback = fallback

    def attach_session(
        self,
        *,
        device_id: str,
        install_id: str,
        aid: str | None = None,
        channel: str | None = None,
        proxy: str | None = None,
    ) -> None:
        self.device_id = device_id or "0"
        self.install_id = install_id or "0"
        if aid:
            self.aid = aid
        if channel:
            self.channel = channel
        if proxy is not None:
            self.proxy = parse_proxy_url(proxy) if proxy else None

    def _build_item(
        self,
        ch: dict[str, Any],
        fetch: Callable[[str], bytes],
    ) -> tuple[dict[str, Any] | None, float]:
        ev = '{"userMode":0}'
        mode = str(ch.get("mode", ""))
        q = ch.get("question") or {}
        if mode == "slide":
            px, bw = match_slide(fetch(str(q["url1"])), fetch(str(q["url2"])), tip_y=q.get("tip_y"))
            traj = drag_path(round(px * VIEW_W / bw))
            wait_s = traj[-1]["relative_time"] / 1000.0 + 0.15
            return {
                "id": ch["id"],
                "modified_img_width": VIEW_W,
                "drag_width": VIEW_W,
                "mode": "slide",
                "reply": traj,
                "models": {},
                "reply2": [],
                "models2": {},
                "events": ev,
            }, wait_s

        if mode == "whirl":
            deg = match_whirl(fetch(str(q["url1"])), fetch(str(q["url2"])))
            traj = drag_path(round((deg / 360.0) * VIEW_W))
            wait_s = traj[-1]["relative_time"] / 1000.0 + 0.15
            return {
                "id": ch["id"],
                "modified_img_width": VIEW_W,
                "drag_width": VIEW_W,
                "mode": "whirl",
                "reply": traj,
                "models": {},
                "reply2": [],
                "models2": {},
                "events": ev,
            }, wait_s

        if mode == "3d":
            c1, c2, (iw, ih) = match_3d_shapes(fetch(str(q["url1"])))
            t1 = random.randint(850, 1200)
            t2 = t1 + random.randint(550, 850)
            reply = [
                {"x": round(c1[0] * VIEW_W / iw), "y": round(c1[1] * VIEW_H / ih), "time": t1},
                {"x": round(c2[0] * VIEW_W / iw), "y": round(c2[1] * VIEW_H / ih), "time": t2},
            ]
            return {
                "id": ch["id"],
                "modified_img_width": VIEW_W,
                "mode": "3d",
                "reply": reply,
                "models": {},
                "reply2": [],
                "models2": {},
                "events": ev,
            }, t2 / 1000.0 + 0.15

        if mode == "hashcash":
            ans = crack_hashcash(str(q["prefix"]), int(q["required_bits"]), int(q["stamp"]))
            return {
                "id": ch["id"],
                "mode": "hashcash",
                "reply": [],
                "models": {},
                "reply2": [],
                "models2": {},
                "answer": ans,
                "events": ev,
            }, 0.0

        return None, 0.0

    def resolve_with_io(
        self,
        challenge: ChallengeInput,
        *,
        fetch: Callable[[str], bytes] | None = None,
        post_json: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    ) -> ChallengeAnswer:
        conf = _parse_conf(challenge.decision_conf)
        region = str(conf.get("region") or "").lower()
        base = (self.host or _REGIONAL_HOSTS.get(region) or _DEFAULT_HOST).rstrip("/")
        subtype = str(conf.get("subtype") or "whirl")
        ch_code = str(conf.get("challenge_code") or _MODE_CODES.get(subtype, "99996"))
        fp = str(conf.get("fp") or make_verify_fp())
        detail = str(conf.get("detail") or "")

        owned_client: Any = None
        if fetch is None or post_json is None:
            from wreq import DnsOptions, Emulation, Proxy
            from wreq.blocking import Client

            wopts: dict[str, Any] = {
                "dns_options": DnsOptions(system_dns=True),
                "emulation": Emulation.Chrome131,
                "timeout": timedelta(seconds=30),
                "connect_timeout": timedelta(seconds=15),
            }
            if self.proxy:
                wopts["proxies"] = [Proxy.all(self.proxy)]
            wc = Client(**wopts)
            owned_client = wc

            def _get(u: str) -> bytes:
                with wc.get(u) as resp:
                    return bytes(resp.bytes())

            def _post(u: str, body: dict[str, Any]) -> dict[str, Any]:
                with wc.post(
                    u,
                    headers={"content-type": "application/json;charset=UTF-8"},
                    body=json.dumps(body, separators=(",", ":")).encode("utf-8"),
                ) as resp:
                    data: dict[str, Any] = json.loads(bytes(resp.bytes()).decode("utf-8"))
                    return data

            fetch = fetch or _get
            post_json = post_json or _post

        try:
            app_mode = not self.pc_mode and self.device_id not in ("", "0")
            qs: dict[str, str] = {
                "lang": "en",
                "app_name": self.app_name if app_mode else "tiktok_web",
                "h5_sdk_version": "2.33.11",
                "h5_sdk_use_type": "cdn",
                "sdk_version": "",
                "iid": self.install_id if app_mode else "0",
                "did": self.device_id if app_mode else "0",
                "device_id": self.device_id if app_mode else "0",
                "ch": self.channel if app_mode else "web_text",
                "aid": self.aid if app_mode else "1988",
                "os_type": "0" if app_mode else "2",
                "mode": subtype,
                "tmp": str(time.time_ns() // 1_000_000),
                "platform": "app" if app_mode else "pc",
                "webdriver": "false",
                "fp": fp,
                "imagex_domain": "",
                "subtype": subtype,
                "challenge_code": ch_code,
                "os_name": "android" if app_mode else "windows",
            }
            if detail:
                qs["detail"] = detail
            if conf.get("server_sdk_env"):
                env_val = conf["server_sdk_env"]
                qs["server_sdk_env"] = (
                    env_val if isinstance(env_val, str) else json.dumps(env_val, separators=(",", ":"))
                )
            if conf.get("type"):
                qs["type"] = str(conf["type"])

            for _ in range(max(1, self.max_attempts)):
                qs["tmp"] = str(time.time_ns() // 1_000_000)
                try:
                    get_resp = json.loads(fetch(f"{base}/captcha/get?{urlencode(qs)}").decode("utf-8"))
                except Exception:
                    continue
                data = get_resp.get("data") or {}
                challenges = data.get("challenges") or []
                verify_id = data.get("verify_id")
                if not challenges or not verify_id:
                    continue

                vreqs: list[dict[str, Any]] = []
                wait_s = 1.1
                unsupported = False
                for ch in challenges:
                    try:
                        item, step_wait = self._build_item(ch, fetch)
                    except Exception:
                        item = None
                        step_wait = 0.0
                    if item is None:
                        unsupported = True
                        break
                    wait_s = max(wait_s, step_wait)
                    vreqs.append(item)
                if unsupported or not vreqs:
                    break

                time.sleep(wait_s)
                last_ch = challenges[-1]
                last_req = vreqs[-1]
                body: dict[str, Any] = {
                    **{k: v for k, v in last_req.items() if k != "events"},
                    "log_params": {},
                    "version": 2,
                    "verify_id": verify_id,
                    "verify_requests": vreqs,
                    "events": '{"userMode":0}',
                }
                vqs = {
                    **qs,
                    "mode": str(last_ch["mode"]),
                    "subtype": str(last_ch["mode"]),
                    "challenge_code": str(last_ch["challenge_code"]),
                    "tmp": str(time.time_ns() // 1_000_000),
                }
                try:
                    ver = post_json(f"{base}/captcha/verify?{urlencode(vqs)}", body)
                except Exception:
                    continue
                if ver.get("code") == 200 or str(ver.get("msg_sub_code")) == "success":
                    vdata_raw = ver.get("data")
                    vdata: dict[str, Any] = vdata_raw if isinstance(vdata_raw, dict) else {}
                    ticket = vdata.get("verify_ticket") or conf.get("verify_ticket") or challenge.shark_ticket
                    return ChallengeAnswer(
                        verify_ticket=str(ticket) if ticket else None,
                        extra_fields={"verify_fp": fp} if conf else {},
                    )
        finally:
            if owned_client is not None:
                owned_client.close()

        if self.fallback is not None:
            return self.fallback(challenge)
        raise CaptchaChallengeError(
            "local captcha solver exhausted attempts or encountered unsupported mode",
            code=challenge.code,
            decision_conf=challenge.decision_conf,
            shark_ticket=challenge.shark_ticket,
            data=challenge.raw_data,
        )

    def resolve(self, challenge: ChallengeInput) -> ChallengeAnswer:
        return self.resolve_with_io(challenge)
