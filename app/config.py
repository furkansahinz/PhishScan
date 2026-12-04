"""Uygulama yapılandırması — tüm gizli anahtarlar .env üzerinden okunur."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DEFAULT_DB_URL = f"sqlite:///{DATA_DIR / 'phishscan.db'}"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Uygulama
    app_name: str = "PhishFind"
    debug: bool = False
    database_url: str = DEFAULT_DB_URL
    host: str = "127.0.0.1"
    port: int = 8000

    # Harici API anahtarları (ücretsiz kotlar; Gemini tek ücretli istisna)
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    urlscan_api_key: str = ""
    gemini_api_key: str = ""

    # Gemini model adı
    gemini_model: str = "gemini-3.6-flash"

    # Tarama varsayılanları (UI/DB üzerinden override edilebilir)
    default_scan_interval_hours: int = 12

    # Unused: scan submission is disabled (passive search/result GET only).
    urlscan_visibility: str = "private"

    # Uyarılar (Slack/Teams/Discord uyumlu webhook)
    alert_webhook_url: str = ""
    # critical | high | medium — bu seviye ve üstü bildirilir
    alert_min_level: str = "high"


@lru_cache
def get_settings() -> Settings:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    (DATA_DIR / "screenshots").mkdir(parents=True, exist_ok=True)
    return Settings()
