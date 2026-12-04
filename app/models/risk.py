"""Risk skoru ve bileşen kırılımı."""

from datetime import datetime

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


class RiskScore(Base):
    __tablename__ = "risk_scores"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    candidate_id: Mapped[int] = mapped_column(
        ForeignKey("candidates.id"), unique=True, nullable=False, index=True
    )
    # 0-100 toplam skor
    total_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    # critical | high | medium | low | info
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False, default="info")
    # Bileşenler (şeffaflık / dashboard açıklaması)
    age_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    match_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    reputation_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    gemini_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    # İnsan okunabilir gerekçe listesi (JSON dizi)
    explanation_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    scored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    candidate = relationship("Candidate", back_populates="risk_score")
