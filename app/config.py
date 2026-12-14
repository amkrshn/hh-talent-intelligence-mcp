from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    public_base_url: str = "http://127.0.0.1:8000"
    host: str = "127.0.0.1"
    port: int = 8000
    database_path: str = "./data/hh_talent.db"
    log_level: str = "INFO"

    hh_client_id: str = ""
    hh_client_secret: str = ""
    hh_user_agent: str = ""
    hh_api_base: str = "https://api.hh.ru"
    hh_authorize_url: str = "https://hh.ru/oauth/authorize"
    hh_host: str = "hh.ru"
    hh_initial_lookback_hours: int = Field(default=24, ge=1, le=168)
    hh_request_interval_seconds: float = Field(default=0.25, ge=0.05, le=10)
    hh_enrich_details: bool = True
    hh_max_details_per_run: int = Field(default=100, ge=0, le=500)
    hh_lifecycle_interval_minutes: int = Field(default=360, ge=15, le=10080)
    hh_lifecycle_check_limit: int = Field(default=50, ge=1, le=200)

    token_encryption_key: str = ""
    webhook_secret: str = ""
    mcp_auth_mode: str = "oauth"
    mcp_username: str = ""
    mcp_password_hash: str = ""
    mcp_access_token_minutes: int = Field(default=60, ge=5, le=1440)
    mcp_refresh_token_days: int = Field(default=30, ge=1, le=365)
    scheduler_enabled: bool = True
    scheduler_tick_seconds: int = Field(default=30, ge=10, le=300)

    @property
    def base_url(self) -> str:
        return self.public_base_url.rstrip("/")

    @property
    def mcp_url(self) -> str:
        return f"{self.base_url}/mcp"

    @property
    def hh_redirect_uri(self) -> str:
        return f"{self.base_url}/auth/hh/callback"

    @property
    def webhook_url(self) -> str:
        return f"{self.base_url}/webhooks/hh/{self.webhook_secret}"

    def ensure_runtime_config(self) -> None:
        errors: list[str] = []
        if not self.hh_client_id:
            errors.append("HH_CLIENT_ID")
        if not self.hh_client_secret:
            errors.append("HH_CLIENT_SECRET")
        if not self.hh_user_agent or "@" not in self.hh_user_agent:
            errors.append("HH_USER_AGENT (название приложения и реальный email)")
        if not self.token_encryption_key:
            errors.append("TOKEN_ENCRYPTION_KEY")
        if not self.webhook_secret or len(self.webhook_secret) < 24:
            errors.append("WEBHOOK_SECRET (минимум 24 символа)")
        if self.mcp_auth_mode not in {"oauth", "none"}:
            errors.append("MCP_AUTH_MODE=oauth|none")
        if self.mcp_auth_mode == "oauth":
            if not self.mcp_username:
                errors.append("MCP_USERNAME")
            if not self.mcp_password_hash.startswith("scrypt$"):
                errors.append("MCP_PASSWORD_HASH (создайте scripts/hash_password.py)")
        if self.mcp_auth_mode == "none":
            if not self.base_url.startswith(("http://127.0.0.1", "http://localhost")):
                errors.append("MCP_AUTH_MODE=none разрешён только на loopback URL")
            if self.host not in {"127.0.0.1", "localhost", "::1"}:
                errors.append("MCP_AUTH_MODE=none требует HOST=127.0.0.1")
        if errors:
            raise RuntimeError("Проверьте конфигурацию: " + "; ".join(errors))
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()
