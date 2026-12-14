import asyncio
import json
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from .config import Settings
from .db import Database, utcnow
from .security import SecretBox


class HHError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None, payload: Any = None):
        super().__init__(message)
        self.status_code = status_code
        self.payload = payload


class HHClient:
    def __init__(self, settings: Settings, db: Database, box: SecretBox):
        self.settings = settings
        self.db = db
        self.box = box
        self._client = httpx.AsyncClient(
            base_url=settings.hh_api_base,
            timeout=httpx.Timeout(30.0, connect=10.0),
            follow_redirects=False,
            limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
        )
        self._rate_lock = asyncio.Lock()
        self._token_lock = asyncio.Lock()
        self._last_request = 0.0

    async def close(self) -> None:
        await self._client.aclose()

    def _headers(self, token: str | None = None) -> dict[str, str]:
        headers = {
            "HH-User-Agent": self.settings.hh_user_agent,
            "User-Agent": self.settings.hh_user_agent,
            "Accept": "application/json",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    async def _throttle(self) -> None:
        async with self._rate_lock:
            delay = self.settings.hh_request_interval_seconds - (time.monotonic() - self._last_request)
            if delay > 0:
                await asyncio.sleep(delay)
            self._last_request = time.monotonic()

    def _save_token(
        self,
        token_id: str,
        data: dict[str, Any],
        old_refresh_token: str | None = None,
        profile: dict[str, Any] | None = None,
    ) -> None:
        expires_in = data.get("expires_in")
        expires_at = time.time() + float(expires_in) - 60 if expires_in else None
        refresh = data.get("refresh_token") or old_refresh_token
        self.db.execute(
            """INSERT INTO hh_tokens(id,access_token_enc,refresh_token_enc,expires_at,profile_json,updated_at)
               VALUES(?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET access_token_enc=excluded.access_token_enc,
                 refresh_token_enc=excluded.refresh_token_enc,expires_at=excluded.expires_at,
                 profile_json=COALESCE(excluded.profile_json,hh_tokens.profile_json),updated_at=excluded.updated_at""",
            (
                token_id,
                self.box.encrypt(data["access_token"]),
                self.box.encrypt(refresh),
                expires_at,
                json.dumps(profile, ensure_ascii=False) if profile is not None else None,
                utcnow(),
            ),
        )

    def _token_row(self, token_id: str) -> dict[str, Any] | None:
        return self.db.one("SELECT * FROM hh_tokens WHERE id=?", (token_id,))

    async def get_app_token(self, force: bool = False) -> str:
        async with self._token_lock:
            row = self._token_row("app")
            if row and not force:
                token = self.box.decrypt(row["access_token_enc"])
                if token:
                    return token
            response = await self._raw_request(
                "POST",
                "/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": self.settings.hh_client_id,
                    "client_secret": self.settings.hh_client_secret,
                },
            )
            data = self._decode(response)
            self._save_token("app", data)
            return data["access_token"]

    async def exchange_user_code(self, code: str) -> None:
        response = await self._raw_request(
            "POST",
            "/token",
            data={
                "grant_type": "authorization_code",
                "client_id": self.settings.hh_client_id,
                "client_secret": self.settings.hh_client_secret,
                "redirect_uri": self.settings.hh_redirect_uri,
                "code": code,
            },
        )
        data = self._decode(response)
        self._save_token("user", data)
        profile = await self.request("GET", "/me", auth="user", retry_auth=False)
        self._save_token("user", data, old_refresh_token=data.get("refresh_token"), profile=profile)

    async def _refresh_user_token(self, row: dict[str, Any]) -> str:
        refresh_token = self.box.decrypt(row["refresh_token_enc"])
        if not refresh_token:
            raise HHError("Нужна повторная OAuth-авторизация работодателя: /auth/hh/login", 401)
        response = await self._raw_request(
            "POST", "/token", data={"grant_type": "refresh_token", "refresh_token": refresh_token}
        )
        data = self._decode(response)
        self._save_token("user", data)
        return data["access_token"]

    async def get_user_token(self, force_refresh: bool = False) -> str:
        async with self._token_lock:
            row = self._token_row("user")
            if not row:
                raise HHError("Работодатель не авторизован. Откройте /auth/hh/login", 401)
            token = self.box.decrypt(row["access_token_enc"])
            expires_at = row["expires_at"]
            if force_refresh or (expires_at and expires_at <= time.time()):
                return await self._refresh_user_token(row)
            if not token:
                raise HHError("Токен работодателя повреждён; выполните авторизацию повторно", 401)
            return token

    def user_profile(self) -> dict[str, Any] | None:
        row = self._token_row("user")
        if not row or not row["profile_json"]:
            return None
        return json.loads(row["profile_json"])

    def user_status(self) -> dict[str, Any]:
        row = self._token_row("user")
        if not row:
            return {"authorized": False}
        return {
            "authorized": True,
            "expires_at": datetime.fromtimestamp(row["expires_at"], UTC).isoformat()
            if row["expires_at"]
            else None,
            "updated_at": row["updated_at"],
            "profile": self.user_profile(),
        }

    async def _raw_request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        await self._throttle()
        headers = dict(kwargs.pop("headers", {}) or {})
        headers = {**self._headers(), **headers}
        response = await self._client.request(method, path, headers=headers, **kwargs)
        if response.status_code >= 400:
            payload: Any
            try:
                payload = response.json()
            except ValueError:
                payload = response.text[:1000]
            raise HHError(
                f"hh.ru API вернул HTTP {response.status_code}: {self._error_text(payload)}",
                response.status_code,
                payload,
            )
        return response

    @staticmethod
    def _error_text(payload: Any) -> str:
        if isinstance(payload, dict):
            return str(
                payload.get("error_description")
                or payload.get("description")
                or payload.get("error")
                or payload.get("errors")
                or "ошибка запроса"
            )[:1000]
        return str(payload)[:1000]

    @staticmethod
    def _decode(response: httpx.Response) -> dict[str, Any]:
        if response.status_code == 204:
            return {}
        try:
            data = response.json()
        except ValueError as exc:
            raise HHError("hh.ru вернул не-JSON ответ", response.status_code) from exc
        if not isinstance(data, dict):
            raise HHError("Неожиданный формат ответа hh.ru", response.status_code)
        return data

    async def request(
        self,
        method: str,
        path: str,
        *,
        auth: str = "app",
        params: Any = None,
        json_body: Any = None,
        retry_auth: bool = True,
    ) -> dict[str, Any]:
        token = None
        if auth == "app":
            token = await self.get_app_token()
        elif auth == "user":
            token = await self.get_user_token()
        elif auth != "none":
            raise ValueError("auth должен быть app, user или none")
        attempts = 0
        while True:
            attempts += 1
            try:
                await self._throttle()
                response = await self._client.request(
                    method,
                    path,
                    headers=self._headers(token),
                    params=params,
                    json=json_body,
                )
                if response.status_code == 401 and retry_auth and auth in {"app", "user"}:
                    if auth == "app":
                        token = await self.get_app_token(force=True)
                    else:
                        token = await self.get_user_token(force_refresh=True)
                    retry_auth = False
                    continue
                if response.status_code == 429 and attempts <= 3 and method == "GET":
                    retry_after = response.headers.get("Retry-After")
                    await asyncio.sleep(min(float(retry_after or attempts * 2), 30))
                    continue
                if response.status_code >= 400:
                    try:
                        payload = response.json()
                    except ValueError:
                        payload = response.text[:1000]
                    raise HHError(
                        f"hh.ru API вернул HTTP {response.status_code}: {self._error_text(payload)}",
                        response.status_code,
                        payload,
                    )
                return self._decode(response)
            except (httpx.TimeoutException, httpx.NetworkError) as exc:
                if attempts >= 3 or method != "GET":
                    raise HHError(f"Сетевая ошибка hh.ru: {type(exc).__name__}") from exc
                await asyncio.sleep(attempts * 2)
