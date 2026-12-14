import hashlib
import hmac
import html
import json
import time
from typing import Any
from urllib.parse import urlencode, urlsplit

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl

from .config import Settings
from .db import Database, utcnow
from .security import SecretBox, random_token, token_hash, verify_password


class PersistentOAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    """OAuth 2.1 authorization code + PKCE provider backed by SQLite.

    This protects the MCP endpoint. It is independent from the hh.ru OAuth flow.
    """

    def __init__(self, settings: Settings, db: Database, box: SecretBox):
        self.settings = settings
        self.db = db
        self.box = box

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        row = self.db.one("SELECT client_json_enc FROM oauth_clients WHERE client_id=?", (client_id,))
        if not row:
            return None
        encrypted = row["client_json_enc"]
        # Fernet tokens are strings; SecretBox decrypt accepts them directly.
        plain = self.box.decrypt(encrypted)
        return OAuthClientInformationFull.model_validate_json(plain)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not client_info.client_id:
            raise ValueError("client_id отсутствует")
        for uri in client_info.redirect_uris or []:
            parsed = urlsplit(str(uri))
            loopback = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            if parsed.fragment or (parsed.scheme != "https" and not (parsed.scheme == "http" and loopback)):
                raise ValueError("Для hosted MCP redirect_uri должен быть HTTPS (loopback HTTP разрешён)")
        self.db.execute(
            """INSERT INTO oauth_clients(client_id,client_json_enc,created_at) VALUES(?,?,?)
               ON CONFLICT(client_id) DO UPDATE SET client_json_enc=excluded.client_json_enc""",
            (client_info.client_id, self.box.encrypt(client_info.model_dump_json()), utcnow()),
        )

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        state = random_token("state_")
        data = {
            "client_id": client.client_id,
            "redirect_uri": str(params.redirect_uri),
            "redirect_uri_provided_explicitly": params.redirect_uri_provided_explicitly,
            "code_challenge": params.code_challenge,
            "scopes": params.scopes or ["mcp"],
            "resource": params.resource,
            "client_state": params.state,
        }
        self.db.execute(
            "INSERT INTO oauth_states(state,data_json,expires_at) VALUES(?,?,?)",
            (state, json.dumps(data), time.time() + 600),
        )
        return f"{self.settings.base_url}/login?{urlencode({'state': state})}"

    def login_page(self, state: str) -> str:
        row = self.db.one("SELECT expires_at FROM oauth_states WHERE state=?", (state,))
        if not row or row["expires_at"] < time.time():
            raise ValueError("Сессия авторизации истекла; начните подключение заново")
        safe_state = html.escape(state, quote=True)
        return f"""<!doctype html><html lang=ru><meta charset=utf-8><meta name=viewport content='width=device-width'>
<title>HH Talent Intelligence — вход</title><style>body{{font:16px system-ui;max-width:440px;margin:8vh auto;padding:24px;background:#f5f6f8;color:#17202a}}form{{background:white;padding:28px;border-radius:16px;box-shadow:0 8px 30px #0001}}label{{display:block;margin:14px 0 6px}}input{{box-sizing:border-box;width:100%;padding:12px;border:1px solid #bbc2cc;border-radius:8px}}button{{margin-top:22px;width:100%;padding:12px;background:#d6001c;color:white;border:0;border-radius:8px;font-weight:600}}small{{color:#59636e}}</style>
<form method=post action='/login/callback'><h1>HH Talent Intelligence</h1><p>Вход для авторизации MCP‑клиента</p>
<input type=hidden name=state value='{safe_state}'><label>Логин</label><input name=username autocomplete=username required autofocus>
<label>Пароль</label><input name=password type=password autocomplete=current-password required>
<button type=submit>Войти и разрешить доступ</button><p><small>Сервис не запрашивает здесь пароль от hh.ru.</small></p></form></html>"""

    def complete_login(self, state: str, username: str, password: str) -> str:
        row = self.db.one("SELECT data_json,expires_at FROM oauth_states WHERE state=?", (state,))
        if not row or row["expires_at"] < time.time():
            raise PermissionError("Сессия авторизации истекла")
        valid_user = hmac.compare_digest(
            hashlib.sha256(username.encode()).digest(), hashlib.sha256(self.settings.mcp_username.encode()).digest()
        )
        if not valid_user or not verify_password(password, self.settings.mcp_password_hash):
            raise PermissionError("Неверный логин или пароль")
        data = json.loads(row["data_json"])
        code = random_token("code_")
        auth_code = AuthorizationCode(
            code=code,
            client_id=data["client_id"],
            redirect_uri=AnyHttpUrl(data["redirect_uri"]),
            redirect_uri_provided_explicitly=data["redirect_uri_provided_explicitly"],
            code_challenge=data["code_challenge"],
            expires_at=time.time() + 300,
            scopes=data["scopes"],
            resource=data.get("resource"),
            subject=username,
        )
        code_data = auth_code.model_dump(mode="json")
        code_data.pop("token", None)
        code_data.pop("code", None)
        self.db.execute(
            "INSERT INTO oauth_codes(code_hash,data_json,expires_at) VALUES(?,?,?)",
            (token_hash(code), json.dumps(code_data), auth_code.expires_at),
        )
        self.db.execute("DELETE FROM oauth_states WHERE state=?", (state,))
        return construct_redirect_uri(data["redirect_uri"], code=code, state=data.get("client_state"))

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        row = self.db.one(
            "SELECT data_json,expires_at FROM oauth_codes WHERE code_hash=?", (token_hash(authorization_code),)
        )
        if not row or row["expires_at"] < time.time():
            return None
        code = AuthorizationCode.model_validate({**json.loads(row["data_json"]), "code": authorization_code})
        return code if code.client_id == client.client_id else None

    def _store_token(self, kind: str, model: AccessToken | RefreshToken) -> None:
        data = model.model_dump(mode="json")
        data.pop("token", None)
        self.db.execute(
            "INSERT INTO oauth_tokens(token_hash,kind,data_json,expires_at,revoked) VALUES(?,?,?,?,0)",
            (token_hash(model.token), kind, json.dumps(data), model.expires_at or time.time() + 86400),
        )

    def _issue(self, client_id: str, scopes: list[str], resource: str | None, subject: str | None) -> OAuthToken:
        access_value, refresh_value = random_token("mcp_"), random_token("refresh_")
        access = AccessToken(
            token=access_value, client_id=client_id, scopes=scopes,
            expires_at=int(time.time() + self.settings.mcp_access_token_minutes * 60),
            resource=resource, subject=subject,
        )
        refresh = RefreshToken(
            token=refresh_value, client_id=client_id, scopes=scopes,
            expires_at=int(time.time() + self.settings.mcp_refresh_token_days * 86400),
            resource=resource, subject=subject,
        )
        self._store_token("access", access)
        self._store_token("refresh", refresh)
        return OAuthToken(
            access_token=access_value, refresh_token=refresh_value, token_type="Bearer",
            expires_in=self.settings.mcp_access_token_minutes * 60, scope=" ".join(scopes),
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        key = token_hash(authorization_code.code)
        deleted = self.db.execute("DELETE FROM oauth_codes WHERE code_hash=?", (key,))
        if not deleted:
            raise TokenError(error="invalid_grant", error_description="Код авторизации уже использован или недействителен")
        return self._issue(
            client.client_id, authorization_code.scopes, authorization_code.resource, authorization_code.subject
        )

    def _load_token(self, token: str, kind: str) -> dict[str, Any] | None:
        row = self.db.one(
            "SELECT data_json,expires_at,revoked FROM oauth_tokens WHERE token_hash=? AND kind=?",
            (token_hash(token), kind),
        )
        if not row or row["revoked"] or row["expires_at"] < time.time():
            return None
        return row

    async def load_access_token(self, token: str) -> AccessToken | None:
        row = self._load_token(token, "access")
        return AccessToken.model_validate({**json.loads(row["data_json"]), "token": token}) if row else None

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        row = self._load_token(refresh_token, "refresh")
        if not row:
            return None
        model = RefreshToken.model_validate({**json.loads(row["data_json"]), "token": refresh_token})
        return model if model.client_id == client.client_id else None

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        if scopes and not set(scopes).issubset(refresh_token.scopes):
            raise TokenError(error="invalid_scope", error_description="Нельзя расширить scope при обновлении")
        self.db.execute("UPDATE oauth_tokens SET revoked=1 WHERE token_hash=?", (token_hash(refresh_token.token),))
        return self._issue(client.client_id, scopes or refresh_token.scopes, refresh_token.resource, refresh_token.subject)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        self.db.execute("UPDATE oauth_tokens SET revoked=1 WHERE token_hash=?", (token_hash(token.token),))

    def cleanup(self) -> None:
        self.db.cleanup_oauth(time.time())
