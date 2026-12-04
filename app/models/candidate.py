"""Keşif sonucu aday domain'ler."""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


class Candidate(Base):
    __tablename__ = "candidates"
    __table_args__ = (UniqueConstraint("target_id", "domain", name="uq_target_domain"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    # ct_log | dnstwist
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    # Kaynak detayı (crt.sh entry id, dnstwist permutation tipi vb.)
    source_detail: Mapped[str | None] = mapped_column(String(255), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # JSON list of source evidence records (multi-source; scoring model input)
    sources_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # resolving | nxdomain | timeout | unknown
    dns_status: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    whois_created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    whois_raw_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # pending | enriched | scanned | analyzed | skipped_whitelist | error
    pipeline_status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    target = relationship("Target", back_populates="candidates")
    enrichment = relationship(
        "EnrichmentResult",
        back_populates="candidate",
        uselist=False,
        cascade="all, delete-orphan",
    )
    urlscan = relationship(
        "UrlscanResult",
        back_populates="candidate",
        uselist=False,
        cascade="all, delete-orphan",
    )
    gemini = relationship(
        "GeminiAnalysis",
        back_populates="candidate",
        uselist=False,
        cascade="all, delete-orphan",
    )
    risk_score = relationship(
        "RiskScore",
        back_populates="candidate",
        uselist=False,
        cascade="all, delete-orphan",
    )
    relevance = relationship(
        "RelevanceScore",
        back_populates="candidate",
        uselist=False,
        cascade="all, delete-orphan",
    )
