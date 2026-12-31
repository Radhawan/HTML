"""Settings from FWA_* environment variables or *_FILE secrets. Nothing secret has a default."""
from __future__ import annotations

import base64
import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import quote, urlsplit

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="FWA_", extra="ignore")
    env: Literal["production", "development", "test"] = "production"
    product_name: str = "Soor"
    product_name_ar: str = "سور"
    database_url: str = "sqlite:///data/fwaudit.sqlite3"
    database_password_file: str = ""
    redis_url: str = ""                       # empty: in-process jobs and rate limits (one web process only)
    redis_password_file: str = ""
    data_dir: Path = Path("data")
    master_key: str = ""                      # base64, 32 bytes. The file may hold more keys, one per line: the first is current, the others are read only
    master_key_file: str = ""
    old_master_keys: str = ""                 # comma separated, for key rotation
    cookie_secure: bool = True
    allowed_hosts: str = "localhost,127.0.0.1"
    trusted_proxies: int = 0                  # number of reverse proxies that append X-Forwarded-For
    static_dir: str = ""                      # built frontend
    session_hours: int = Field(10, ge=1, le=72)
    session_idle_minutes: int = Field(30, ge=5, le=720)
    login_max_failures: int = Field(5, ge=3, le=20)
    login_lock_minutes: int = Field(15, ge=1)
    require_mfa_for_admins: bool = False
    max_upload_mb: int = Field(25, ge=1, le=200)
    analysis_timeout_s: int = Field(300, ge=10)
    analysis_memory_mb: int = Field(1536, ge=256)
    max_parallel_jobs: int = Field(2, ge=1, le=32)
    report_retention_days: int = Field(90, ge=1)
    clamav_host: str = ""
    clamav_port: int = 3310
    clamav_required: bool = True              # refuse uploads when the scanner cannot be reached
    # optional AI explanations: off unless a URL is set AND an administrator enables them
    ai_url: str = ""
    ai_model: str = ""
    ai_key_file: str = ""
    ai_allow_external: bool = False           # false: only loopback and private addresses

    @property
    def hosts(self) -> list[str]:
        return [h.strip() for h in self.allowed_hosts.split(",") if h.strip()]

    def db_url(self) -> str:
        if self.database_password_file:
            from sqlalchemy.engine import make_url
            return make_url(self.database_url).set(password=Path(self.database_password_file).read_text().strip()).render_as_string(hide_password=False)
        return self.database_url

    def redis(self) -> str:
        if self.redis_url and self.redis_password_file:
            u = urlsplit(self.redis_url)
            return u._replace(netloc=f":{quote(Path(self.redis_password_file).read_text().strip(), safe='')}@{u.netloc.rpartition('@')[2]}").geturl()
        return self.redis_url

    def keys(self) -> list[bytes]:
        """Current key first, then old keys that are still accepted for reading."""
        raw = Path(self.master_key_file).read_text().strip() if self.master_key_file else self.master_key
        if not raw:
            if self.env == "production":
                raise RuntimeError("FWA_MASTER_KEY or FWA_MASTER_KEY_FILE is required in production")
            f = self.data_dir / "master.key"
            if not f.exists():
                self.data_dir.mkdir(parents=True, exist_ok=True)
                fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as h:
                    h.write(base64.b64encode(secrets.token_bytes(32)).decode())
            raw = f.read_text().strip()
        out = [base64.b64decode(k) for k in [*raw.split(), *[x for x in self.old_master_keys.split(",") if x.strip()]]]
        if any(len(k) != 32 for k in out):
            raise RuntimeError("the master key must be 32 bytes, base64 encoded")
        return out


@lru_cache
def settings() -> Settings:
    return Settings()
