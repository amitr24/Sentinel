from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_ignore_empty=True)

    model_id_supervisor: str | None = None
    model_id_code_analysis: str | None = None
    model_id_review: str | None = None
    default_scan_profile: Literal["fast", "balanced", "deep"] = "balanced"
    # API only. The API scans GitHub URLs; folders on this computer need this setting, and must be
    # inside the folder it names.
    api_local_root: Path | None = None
    # Names this API answers to. Other Host headers are refused.
    api_allowed_hosts: str = "localhost,127.0.0.1,[::1]"


def env_file_encoding(path: Path) -> str:
    """`>` in Windows PowerShell 5.1 writes UTF-16, and other Windows tools add a UTF-8 mark."""
    try:
        with path.open("rb") as file:
            start = file.read(2)
    except OSError:
        return "utf-8"
    return "utf-16" if start in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"


@lru_cache
def get_settings() -> Settings:
    encoding = env_file_encoding(Path(".env"))
    return Settings(_env_file_encoding=encoding)  # type: ignore[call-arg]
