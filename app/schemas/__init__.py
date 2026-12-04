"""Pydantic şemaları — API request/response."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


# --- Target ---


class TargetCreate(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)
    keywords: list[str] = Field(default_factory=list)
    brand_texts: list[str] = Field(default_factory=list)
    logo_reference_path: str | None = None
    scan_interval_hours: int = Field(default=12, ge=1, le=168)
    notes: str | None = None


class TargetUpdate(BaseModel):
    domain: str | None = Field(default=None, min_length=1, max_length=255)
    keywords: list[str] | None = None
    brand_texts: list[str] | None = None
    logo_reference_path: str | None = None
    scan_interval_hours: int | None = Field(default=None, ge=1, le=168)
    notes: str | None = None


class TargetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    domain: str
    keywords: list[str]
    brand_texts: list[str]
    logo_reference_path: str | None
    scan_interval_hours: int
    notes: str | None
    created_at: datetime
    updated_at: datetime


# --- Candidate ---


class CandidateListItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    domain: str
    source: str
    sources: list[str] = Field(default_factory=list)
    source_count: int = 0
    first_seen_at: datetime
    last_seen_at: datetime | None = None
    last_checked_at: datetime | None
    dns_status: str
    ip_address: str | None
    whois_created_at: datetime | None
    pipeline_status: str
    risk_level: str | None = None
    total_score: float | None = None
    malice_score: float | None = None
    relevance_score: float | None = None
    relevance_band: str | None = None
    brand_match: bool | None = None
    screenshot_url: str | None = None


class CandidateDetail(BaseModel):
    id: int
    domain: str
    source: str
    source_detail: str | None
    sources: list[dict[str, Any]] = Field(default_factory=list)
    source_count: int = 0
    first_seen_at: datetime
    last_seen_at: datetime | None = None
    last_checked_at: datetime | None
    dns_status: str
    ip_address: str | None
    whois_created_at: datetime | None
    whois_raw: dict[str, Any] | None = None
    pipeline_status: str
    enrichment: dict[str, Any] | None = None
    urlscan: dict[str, Any] | None = None
    gemini: dict[str, Any] | None = None
    risk: dict[str, Any] | None = None
    relevance: dict[str, Any] | None = None


# --- Whitelist ---


class WhitelistCreate(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)
    reason: str | None = None
    added_by: str | None = None


class WhitelistOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    domain: str
    reason: str | None
    added_by: str | None
    created_at: datetime


# --- Scan ---


class ScanStartResponse(BaseModel):
    scan_run_id: int
    status: str
    message: str


class ScanRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    target_id: int | None
    trigger: str
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    duration_seconds: float | None
    new_candidates_count: int
    enriched_count: int
    scanned_count: int
    analyzed_count: int
    current_stage: str | None
    progress_pct: int
    message: str | None
    error_message: str | None
    logs: list[dict[str, Any]] = Field(default_factory=list)
    created_at: datetime


# --- Settings / health ---


class HealthOut(BaseModel):
    status: str
    app: str


class AppSettingsOut(BaseModel):
    scan_interval_hours: int
    has_virustotal_key: bool
    has_abuseipdb_key: bool
    has_urlscan_key: bool
    has_gemini_key: bool
    gemini_model: str
    has_alert_webhook: bool = False
    alert_min_level: str = "high"
