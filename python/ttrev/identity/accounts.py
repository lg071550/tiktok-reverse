"""TikTok Passport authentication: signup, login, OTP, age verification, profile, and beat."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from ..crypto import xor_encode
from ..exceptions import UpstreamApiError

if TYPE_CHECKING:
    from ..client import MobileClient


class AccountAuth:
    """Resumable TikTok Passport authentication client."""

    def __init__(
        self,
        client: MobileClient,
        *,
        flow_state: Mapping[str, Any] | None = None,
    ) -> None:
        self.client = client
        self.state: dict[str, Any] = dict(flow_state or {"status": "new", "next_step": "start"})

    @staticmethod
    def _extract_data(res: Mapping[str, Any]) -> dict[str, Any]:
        d = res.get("data")
        return d if isinstance(d, dict) else {}

    def public_state(self) -> dict[str, Any]:
        visible = (
            "status",
            "next_step",
            "method",
            "email",
            "mobile",
            "has_account",
            "retry_time",
            "age",
            "appeal_url",
            "verification_reason",
            "is_prompt",
            "login_name",
            "login_name_available",
            "recommended_login_names",
            "nickname",
            "signature",
            "avatar_uri",
            "handle",
            "user_id",
            "screen_name",
            "beat_scene",
        )
        return {k: self.state[k] for k in visible if k in self.state}

    def _finish_auth(self, result: Mapping[str, Any]) -> None:
        resp = self.client.last_response
        token = resp.headers.get("x-tt-token") if resp else None
        if not token:
            raise UpstreamApiError("passport response missing x-tt-token", data=result)
        data = self._extract_data(result)
        if not data:
            raise UpstreamApiError("passport response missing data object", data=result)

        uid = data.get("user_id_str") or (str(data["user_id"]) if data.get("user_id") else None)
        sec_uid = data.get("sec_user_id")
        sname = data.get("screen_name") or data.get("username")

        self.client.account.session_token = token
        self.client.account.status = "authenticated"
        if uid:
            self.client.account.user_id = str(uid)
            self.state["user_id"] = str(uid)
        if sec_uid:
            self.client.account.sec_user_id = str(sec_uid)
        if sname:
            self.client.account.handle = str(sname)
            self.state["screen_name"] = str(sname)

        self.client.sync_cookies()
        self.state.update({"status": "completed", "next_step": "completed"})

    def start_email_signup(
        self,
        email: str,
        code_type: int = 16,
        *,
        password: str | None = None,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        chk = self.client.call(
            "/passport/user/check_email_registered",
            form={"email": xor_encode(email), "mix_mode": "1"},
        )
        chk_data = self._extract_data(chk)
        if chk_data.get("is_registered", 0):
            raise UpstreamApiError("email is already registered", code="already_registered", data=chk_data)

        fields: dict[str, Any] = {
            "email": xor_encode(email),
            "type": xor_encode(str(code_type)),
            "mix_mode": "1",
            "fixed_mix_mode": "1",
            **dict(extra_fields or {}),
        }
        if password is not None:
            fields["password"] = xor_encode(password)
        sent = self.client.call("/passport/email/send_code/", form=fields)
        sent_data = self._extract_data(sent)
        if sent_data.get("has_account"):
            raise UpstreamApiError("email already has an account", code="already_registered", data=sent_data)

        self.client.account.status = "needs_otp"
        self.client.sync_cookies()
        self.state.update(
            {
                "status": "needs_otp",
                "next_step": "submit_otp",
                "method": "email",
                "email": email,
                "code_type": code_type,
                "has_account": sent_data.get("has_account"),
                "retry_time": sent_data.get("retry_time", 30),
            }
        )
        if password is not None:
            self.state["password"] = password
        return self.public_state()

    def start_mobile_signup(
        self,
        mobile: str,
        code_type: int,
        *,
        auto_read: int = 0,
        check_register: int = 0,
        tickets: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        sent = self.client.call(
            "/passport/mobile/send_code/v1/",
            form={
                "mobile": xor_encode(mobile),
                "type": xor_encode(str(code_type)),
                "unbind_exist": xor_encode("0"),
                "mix_mode": "1",
                "check_register": str(check_register),
                "is6Digits": "1",
                "auto_read": str(auto_read),
                **dict(tickets or {}),
            },
        )
        data = self._extract_data(sent)
        if data.get("has_account"):
            raise UpstreamApiError("mobile already has an account", code="already_registered", data=data)

        self.client.account.status = "needs_otp"
        self.client.sync_cookies()
        self.state.update(
            {
                "status": "needs_otp",
                "next_step": "submit_otp",
                "method": "mobile",
                "mobile": mobile,
                "code_type": code_type,
                "has_account": data.get("has_account"),
                "retry_time": data.get("retry_time", 30),
            }
        )
        if data.get("mobile_ticket"):
            self.state["mobile_ticket"] = str(data["mobile_ticket"])
        return self.public_state()

    def submit_otp(self, code: str) -> dict[str, Any]:
        if self.state.get("status") != "needs_otp":
            raise UpstreamApiError(
                "OTP is not expected in this state",
                next_step=str(self.state.get("next_step", "failed")),
            )
        method = self.state.get("method")
        if method == "email":
            res = self.client.call(
                "/passport/email/check_code/",
                form={
                    "email": xor_encode(str(self.state["email"])),
                    "code": xor_encode(code),
                    "type": xor_encode(str(self.state["code_type"])),
                    "mix_mode": "1",
                    "fixed_mix_mode": "1",
                },
            )
        elif method == "mobile":
            res = self.client.call(
                "/passport/mobile/check_code/",
                form={
                    "mobile": xor_encode(str(self.state["mobile"])),
                    "code": xor_encode(code),
                    "type": xor_encode(str(self.state["code_type"])),
                    "mix_mode": "1",
                    "fixed_mix_mode": "1",
                },
            )
        else:
            raise UpstreamApiError("signup method not initialized")

        ticket = self._extract_data(res).get("ticket")
        if not ticket:
            raise UpstreamApiError("check_code response missing ticket", data=res)

        self.client.account.status = "verified"
        self.client.sync_cookies()
        self.state.update(
            {
                "status": "verified",
                "next_step": "complete",
                "ticket": str(ticket),
                "otp": code,
            }
        )
        return self.public_state()

    def complete_email_signup(
        self,
        *,
        password: str | None = None,
        recaptcha_token: str | None = None,
    ) -> dict[str, Any]:
        if self.state.get("status") != "verified" or self.state.get("method") != "email":
            raise UpstreamApiError("email OTP verification required first")
        pw = password or self.state.get("password")
        if not pw:
            raise UpstreamApiError("password is required", next_step="needs_password")

        form: dict[str, Any] = {
            "email": xor_encode(str(self.state["email"])),
            "password": xor_encode(str(pw)),
            "mix_mode": "1",
            "fixed_mix_mode": "1",
        }
        if self.state.get("otp"):
            form["code"] = xor_encode(str(self.state["otp"]))
        if recaptcha_token:
            form["recaptcha_token"] = recaptcha_token
        res = self.client.call("/passport/email/register/v2/", form=form)
        self._finish_auth(res)
        return self.public_state()

    def complete_mobile_signup(
        self,
        code: str | None = None,
        *,
        birthday: str | None = None,
        carrier_region: str | None = None,
        verify_reused_mobile: bool = True,
        captcha: str | None = None,
    ) -> dict[str, Any]:
        otp = code or self.state.get("otp")
        if (
            self.state.get("method") != "mobile"
            or self.state.get("status") not in {"needs_otp", "verified"}
            or not otp
        ):
            raise UpstreamApiError("mobile OTP verification required first")
        self.state["otp"] = str(otp)

        form: dict[str, Any] = {
            "mobile": xor_encode(str(self.state["mobile"])),
            "code": xor_encode(str(otp)),
            "mix_mode": "1",
            "enable_account_selection": "1",
            "scene": "0",
        }
        if verify_reused_mobile:
            form["verify_reused_mobile"] = "true"
        if captcha:
            form["captcha"] = captcha
        res = self.client.call("/passport/mobile/sms_login_only/", form=form)

        sck = self._extract_data(res).get("sms_code_key")
        if sck:
            self.state["sms_code_key"] = str(sck)
            cont: dict[str, Any] = {
                "mobile": xor_encode(str(self.state["mobile"])),
                "sms_code_key": xor_encode(str(sck)),
                "mix_mode": "1",
            }
            if birthday:
                cont["birthday"] = birthday
            if carrier_region:
                cont["carrier_region"] = carrier_region
            res = self.client.call("/passport/mobile/sms_login_continue/", form=cont)

        self._finish_auth(res)
        return self.public_state()

    def register_username(
        self,
        username: str,
        password: str,
        *,
        birthday: str | None = None,
        update_login_name: bool = False,
    ) -> dict[str, Any]:
        res = self.client.call(
            "/passport/username/register/",
            form={
                "username": xor_encode(username),
                "password": xor_encode(password),
                "mix_mode": "1",
                "fixed_mix_mode": "1",
            },
        )
        self._finish_auth(res)
        if birthday:
            self.verify_age(birthday, session_registered=1, is_guest=False)
        if update_login_name:
            self.update_login_name(username)
        return self.public_state()

    def login_password(
        self,
        *,
        email: str | None = None,
        username: str | None = None,
        mobile: str | None = None,
        password: str,
    ) -> dict[str, Any]:
        form: dict[str, Any] = {
            "password": xor_encode(password),
            "mix_mode": "1",
            "fixed_mix_mode": "1",
        }
        if email:
            form["email"] = xor_encode(email)
        elif username:
            form["username"] = xor_encode(username)
        elif mobile:
            form["mobile"] = xor_encode(mobile)
        else:
            raise ValueError("one of email, username, or mobile is required")

        res = self.client.call("/passport/user/login/", form=form)
        self._finish_auth(res)
        return self.public_state()

    def check_age(
        self,
        birthday: str,
        *,
        update_birthdate_type: int = 1,
        session_register_type: int = 2,
        is_guest: bool = True,
    ) -> dict[str, Any]:
        res = self.client.call(
            "/tiktok/v1/calculate/age/",
            method="GET",
            query={
                "birthday": birthday,
                "update_birthdate_type": str(update_birthdate_type),
                "session_register_type": str(session_register_type),
                "is_guest": "true" if is_guest else "false",
            },
        )
        d = self._extract_data(res)
        self.state.update(
            {
                "age": d.get("age"),
                "appeal_url": d.get("appeal_url"),
                "verification_reason": d.get("verification_reason"),
            }
        )
        return self.public_state()

    def verify_age(
        self,
        birthday: str,
        *,
        update_birthdate_type: int = 1,
        session_registered: int = 0,
        birthday_confidence: int = 100,
        is_guest: bool = True,
    ) -> dict[str, Any]:
        res = self.client.call(
            "/aweme/v3/verification/age/",
            form={
                "birthday": birthday,
                "update_birthdate_type": str(update_birthdate_type),
                "session_registered": str(session_registered),
                "birthday_confidence": str(birthday_confidence),
                "is_guest": "true" if is_guest else "false",
            },
        )
        d = self._extract_data(res)
        self.state.update({"is_prompt": d.get("is_prompt", False)})
        return self.public_state()

    def set_password(self, password: str, *, rules_version: str = "v2") -> dict[str, Any]:
        self.client.call(
            "/passport/password/set/",
            form={
                "password": xor_encode(password),
                "mix_mode": "1",
                "rules_version": rules_version,
            },
        )
        self.state.update({"status": "completed", "next_step": "completed"})
        return self.public_state()

    def check_login_name(self, login_name: str) -> dict[str, Any]:
        res = self.client.call("/passport/login_name/check/", form={"login_name": login_name})
        d = self._extract_data(res)
        rec = d.get("recommended_login_names")
        self.state.update(
            {
                "login_name": d.get("login_name", login_name),
                "login_name_available": True,
                **({"recommended_login_names": list(rec)} if isinstance(rec, list) else {}),
            }
        )
        return self.public_state()

    def update_login_name(self, login_name: str) -> dict[str, Any]:
        res = self.client.call("/passport/login_name/update/", form={"login_name": login_name})
        final_name = str(self._extract_data(res).get("login_name") or login_name)
        self.client.account.handle = final_name
        self.state.update({"login_name": final_name, "handle": final_name})
        return self.public_state()

    def update_profile(
        self,
        *,
        nickname: str | None = None,
        signature: str | None = None,
        avatar_uri: str | None = None,
        handle: str | None = None,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        fields: dict[str, Any] = dict(extra_fields or {})
        if nickname is not None:
            fields["nickname"] = nickname
        if signature is not None:
            fields["signature"] = signature
        if avatar_uri is not None:
            fields["avatar_uri"] = avatar_uri
        if handle is not None:
            fields["unique_id"] = handle
        if not fields:
            raise ValueError("at least one profile field is required")
        res = self.client.call("/aweme/v1/commit/user/", form=fields)
        raw_user = res.get("user")
        user: dict[str, Any] = raw_user if isinstance(raw_user, dict) else {}
        if nickname is not None or "nickname" in user:
            nick = str(user.get("nickname", nickname))
            self.client.account.nickname = nick
            self.state["nickname"] = nick
        if signature is not None or "signature" in user:
            self.state["signature"] = str(user.get("signature", signature))
        if avatar_uri is not None:
            self.state["avatar_uri"] = avatar_uri
        if handle is not None or "unique_id" in user:
            resolved = str(user.get("unique_id", handle))
            self.client.account.handle = resolved
            self.state["handle"] = resolved
        return self.public_state()

    def token_beat(self, *, scene: str = "boot", first_beat: bool = True) -> dict[str, Any]:
        self.client.call(
            "/passport/token/beat/v2/",
            method="GET",
            query={"scene": scene, "first_beat": "true" if first_beat else "false"},
        )
        self.client.sync_cookies()
        self.state["beat_scene"] = scene
        return self.public_state()

    def fetch_account_info(
        self,
        *,
        scene: str = "login",
        device_migrate_time: int = 0,
        get_info_type: int | None = 1,
    ) -> dict[str, Any]:
        form: dict[str, Any] = {
            "scene": scene,
            "device_migrate_time": str(device_migrate_time),
        }
        if get_info_type is not None:
            form["get_info_type"] = str(get_info_type)
        res = self.client.call("/passport/account/info/v2/", form=form)
        d = self._extract_data(res)
        uid = d.get("user_id_str") or (str(d["user_id"]) if d.get("user_id") else None)
        sname = d.get("screen_name") or d.get("username")
        if uid:
            self.client.account.user_id = str(uid)
            self.state["user_id"] = str(uid)
        if sname:
            self.client.account.handle = str(sname)
            self.state["screen_name"] = str(sname)
        return self.public_state()
