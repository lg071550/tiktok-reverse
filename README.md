# Tiktok Reverse

TikTok Android `48.1.3+` private mobile API client and native MetaSec request signer (`X-Argus`, `X-Gorgon`, `X-Ladon`, `X-Khronos`, TicketGuard P-256) written in Rust (`ttrev-core`) with PyO3 Python bindings (`ttrev._native`), a CLI (`ttrev-cli`), and a FastAPI HTTP server.

## Features

- **Native MetaSec signing (`crates/ttrev-core`)** — `X-Argus` seal/open/analyze (SM3, Simon-128/256, challenge task digests v1–v6, 48.x nonce synthesis), `X-Gorgon`, `X-Ladon`, `tt-data=a` log encryption/decryption, Passport XOR field encoding, and ECDSA P-256 TicketGuard.
- **Declarative build specs (`builds/android-48.1.3.toml`)** — version constants, keys, and protobuf envelope schema loaded from TOML/JSON without recompiling.
- **Local bdturing captcha solver (`python/ttrev/identity/solver.py`, `vision.py`, `shapes3d.py`)** — pure-HTTP + NumPy/Pillow solver with no browser or third-party solving APIs; handles `slide`, `whirl` (rotate), `3d` (same-shape matching), and `hashcash` PoW automatically when `MobileClient` hits a challenge (or standalone via `CaptchaEngine`).
- **Device & account automation (`python/ttrev`)** — `wreq` TLS/HTTP2 transport, randomized Android handset/ID generator (`handsets.py`), rotating/sticky HTTP & SOCKS5 proxy pool (`proxies.py`), concurrent batch provisioner (`provisioner.py`), `ttencrypt` & JSON device registration, Passport signup/login, VOD video upload/publish (`content/`), social reads & actions (`social/`), and an AES-256-GCM encrypted SQLite state store (`store/`).
- **CLI & tooling (`crates/ttrev-cli`, `tools/`)** — envelope inspector/differ, offline request signer, APK metadata/library extractor (`fetch_latest_apk.py`), cURL capture importer (`import_capture.py`), and browser cookie bootstrapper (`import_browser_cookies.py`).

## Build

Requires Rust `>= 1.85` and Python `>= 3.10`.

```bash
python -m venv .venv
# .venv\Scripts\Activate.ps1  (Windows) | source .venv/bin/activate (Linux/macOS)

pip install -e ".[server,captcha]"
```

Optional extras: `http` (`wreq`), `captcha` (`numpy`, `pillow`, `wreq`), `store` (`cryptography`), `server` (`fastapi`, `uvicorn`, `httpx`, `wreq`, `cryptography`), `dev` (`maturin`, `ruff`, `mypy`).

## Usage

### Request Signing (`X-Argus`, `X-Gorgon`, `X-Ladon`, `X-Khronos`)

```python
from ttrev import DeviceProfile, RequestSigner

signer = RequestSigner(DeviceProfile(device_id="7501234567890123456", install_id="7509876543210987654"))
out = signer.sign(
    "https://api16-core-useast5.tiktokv.us/aweme/v1/feed/"
    "?aid=1233&device_id=7501234567890123456&iid=7509876543210987654"
)
print(out.headers)
```

### Batch Provisioning (Randomized Devices + Proxy Pool)

```python
import os
from ttrev import AccountProvisioner, ProxyManager
from ttrev.store import StateStore

proxies = ProxyManager.from_file("proxies.txt")  # http/https/socks5/socks5h or host:port[:user:pass]
store = StateStore("state.sqlite", key=os.urandom(32))  # persist this 32-byte key to reopen

prov = AccountProvisioner(proxies=proxies, store=store, country="US")
for res in prov.provision_many(count=10, concurrency=4, create_username=True):
    if res.ok and res.account:
        print(res.account.device.device_id, res.account.device.model, res.username, res.password, res.proxy_masked)
```

### Local Captcha Solver (`slide`, `whirl`, `3d`, `hashcash`)

Enabled by default in `AccountProvisioner` and the HTTP server (`TTREV_SOLVE_CAPTCHAS=true`). To attach it to `MobileClient` directly:

```python
from ttrev import random_account
from ttrev.client import MobileClient
from ttrev.identity import CaptchaEngine

acct = random_account(country="US", proxy="socks5://user:pass@host:port")
solver = CaptchaEngine(proxy=acct.proxy_url, max_attempts=3)

with MobileClient(acct, resolver=solver) as client:
    # challenges (e.g. code 1105 / verify_decision_conf) are solved and retried automatically
    ...
```

The underlying CV/PoW primitives (`match_slide`, `match_whirl`, `match_3d_shapes`, `crack_hashcash`) can also be imported directly from `ttrev.identity.vision` and `ttrev.identity.shapes3d`.

### HTTP Server

```bash
export TTREV_API_KEY="your-bearer-token"
export TTREV_STORE_KEY="$(python -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode())')"
export TTREV_PROXY_FILE="./proxies.txt"  # or TTREV_PROXIES="socks5://u:p@host:port,..."
ttrev-server
```

Optional env vars: `TTREV_STORE_PATH` (default `~/.ttrev/state.sqlite`), `TTREV_BIND_HOST` (`127.0.0.1`), `TTREV_BIND_PORT` (`8787`), `TTREV_PROXY_POLICY` (`round_robin` | `random`), `TTREV_ENABLE_DOCS=1` (enables `/docs` and `/openapi.json`).

All routes require `Authorization: Bearer $TTREV_API_KEY`. Mutating routes marked `*` also require `X-Idempotency-Key`.

- `GET /health`, `GET /v1/builds`
- `POST /v1/sign`, `POST /v1/envelope/inspect`, `POST /v1/logcrypto`
- `POST /v1/devices/register`*, `/batch`, `/import`, `/import-cookies`, `/{id}/proxy/rotate`, `/{id}/probe`, `GET /v1/devices`
- `POST /v1/signups`*, `GET /v1/signups/{id}`, `POST /v1/signups/{id}/{otp,complete,cancel}`, `DELETE /v1/signups/{id}`
- `POST /v1/accounts/register-username`, `POST /v1/accounts/login`
- `POST /v1/accounts/{id}/videos/publish`*
- `POST /v1/accounts/{id}/social/{like,comment,follow,bookmark}`
- `GET /v1/accounts/{id}/feed`, `GET /v1/accounts/{id}/detail/{aweme_id}`, `GET /v1/accounts/{id}/posts/{sec_user_id}`

### CLI

```bash
cargo run -p ttrev-cli -- builds
cargo run -p ttrev-cli -- envelope inspect "<X-Argus>" --url "<url>"
cargo run -p ttrev-cli -- envelope diff "<X-Argus-A>" "<X-Argus-B>"
cargo run -p ttrev-cli -- sign "<url>" --device-id "<did>" --install-id "<iid>"
cargo run -p ttrev-cli -- logcrypto seal < payload.json
cargo run -p ttrev-cli -- logcrypto open < frame.b64
```

### Custom Build Spec

Copy `builds/android-48.1.3.toml`, update the version fields plus `envelope_prefix_hex` / `envelope_suffix_hex` (via `tools/fetch_latest_apk.py` and `ttrev-cli envelope inspect`), and pass `build="path/to/build.toml"`.
