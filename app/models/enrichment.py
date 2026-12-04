"""VirusTotal / AbuseIPDB ve benzeri reputasyon sonuçları."""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


class EnrichmentResult(Base):
    __tablename__ = "enrichment_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    candidate_id: Mapped[int] = mapped_column(
        ForeignKey("candidates.id"), unique=True, nullable=False, index=True
    )
    # VirusTotal
    vt_malicious: Mapped[int | None] = mapped_column(Integer, nullable=True)
    vt_suspicious: Mapped[int | None] = mapped_column(Integer, nullable=True)
    vt_harmless: Mapped[int | None] = mapped_column(Integer, nullable=True)
    vt_undetected: Mapped[int | None] = mapped_column(Integer, nullable=True)
    vt_raw_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # AbuseIPDB (IP bazlı)
    abuse_score: Mapped[int | None] = mapped_column(Integer, nullable=True)  # 0-100
    abuse_total_reports: Mapped[int | None] = mapped_column(Integer, nullable=True)
    abuse_country_code: Mapped[str | None] = mapped_column(String(8), nullable=True)
    abuse_raw_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # IP coğrafya (AbuseIPDB veya DNS sonrası)
    geo_country: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Genel
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    enriched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    candidate = relationship("Candidate", back_populates="enrichment")
