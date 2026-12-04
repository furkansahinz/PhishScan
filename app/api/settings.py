"""Uygulama ayarları, sağlık ve API anahtarı yönetimi."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import BASE_DIR, get_settings
from app.db import get_db
from app.models import Target
from app.schemas import AppSettingsOut, HealthOut

router = APIRouter(prefix="/api", tags=["settings"])

ENV_PATH = BASE_DIR / ".env"
_KEY_MAP = {
    "virustotal_api_key": "VIRUSTOTAL_API_KEY",
    "abuseipdb_api_key": "ABUSEIPDB_API_KEY",
    "urlscan_api_key": "URLSCAN_API_KEY",
    "gemini_api_key": "GEMINI_API_KEY",
    "gemini_model": "GEMINI_MODEL",
    "alert_webhook_url": "ALERT_WEBHOOK_URL",
    "alert_min_level": "ALERT_MIN_LEVEL",
}


class AppSettingsUpdate(BaseModel):
    virustotal_api_key: str | None = Field(default=None, description="Boş bırakılırsa değişmez; 'CLEAR' siler")
    abuseipdb_api_key: str | None = None
    urlscan_api_key: str | None = None
    gemini_api_key: str | None = None
    gemini_model: str | None = None
    alert_webhook_url: str | None = None
    alert_min_level: str | None = None


class AppSettingsKeysOut(AppSettingsOut):
    virustotal_api_key_masked: str = ""
    abuseipdb_api_key_masked: str = ""
    urlscan_api_key_masked: str = ""
    gemini_api_key_masked: str = ""


def _mask(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 8:
        return "••••" + value[-2:]
    return value[:4] + "••••" + value[-4:]


def _upsert_env(updates: dict[str, str]) -> None:
    """ .env dosyasında anahtarları günceller / ekler."""
    lines: list[str] = []
    if ENV_PATH.exists():
        lines = ENV_PATH.read_text(encoding="utf-8").splitlines()
    else:
        example = BASE_DIR / ".env.example"
        if example.exists():
            lines = example.read_text(encoding="utf-8").splitlines()

    found: set[str] = set()
    new_lines: list[str] = []
    for line in lines:
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line)
        if m and m.group(1) in updates:
            key = m.group(1)
            new_lines.append(f"{key}={updates[key]}")
            found.add(key)
        else:
            new_lines.append(line)

    for key, val in updates.items():
        if key not in found:
            new_lines.append(f"{key}={val}")

    ENV_PATH.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    get_settings.cache_clear()


@router.get("/health", response_model=HealthOut)
def health() -> HealthOut:
    settings = get_settings()
    return HealthOut(status="ok", app=settings.app_name)


@router.get("/settings", response_model=AppSettingsKeysOut)
def app_settings(db: Session = Depends(get_db)) -> AppSettingsKeysOut:
    settings = get_settings()
    target = db.query(Target).order_by(Target.id.asc()).first()
    interval = (
        target.scan_interval_hours
        if target
        else settings.default_scan_interval_hours
    )
    return AppSettingsKeysOut(
        scan_interval_hours=interval,
        has_virustotal_key=bool(settings.virustotal_api_key),
        has_abuseipdb_key=bool(settings.abuseipdb_api_key),
        has_urlscan_key=bool(settings.urlscan_api_key),
        has_gemini_key=bool(settings.gemini_api_key),
        gemini_model=settings.gemini_model,
        has_alert_webhook=bool(settings.alert_webhook_url),
        alert_min_level=settings.alert_min_level or "high",
        virustotal_api_key_masked=_mask(settings.virustotal_api_key),
        abuseipdb_api_key_masked=_mask(settings.abuseipdb_api_key),
        urlscan_api_key_masked=_mask(settings.urlscan_api_key),
        gemini_api_key_masked=_mask(settings.gemini_api_key),
    )


@router.put("/settings/keys", response_model=AppSettingsKeysOut)
def update_api_keys(
    payload: AppSettingsUpdate,
    db: Session = Depends(get_db),
) -> AppSettingsKeysOut:
    updates: dict[str, str] = {}
    mapping = {
        "virustotal_api_key": payload.virustotal_api_key,
        "abuseipdb_api_key": payload.abuseipdb_api_key,
        "urlscan_api_key": payload.urlscan_api_key,
        "gemini_api_key": payload.gemini_api_key,
        "gemini_model": payload.gemini_model,
        "alert_webhook_url": payload.alert_webhook_url,
        "alert_min_level": payload.alert_min_level,
    }
    for field, value in mapping.items():
        if value is None:
            continue
        env_key = _KEY_MAP[field]
        if value.strip().upper() == "CLEAR":
            updates[env_key] = ""
        elif value.strip() == "":
            continue  # dokunma
        else:
            updates[env_key] = value.strip()

    if updates:
        _upsert_env(updates)

    return app_settings(db)
