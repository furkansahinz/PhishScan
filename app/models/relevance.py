"""Relevance score — brand relatedness, independent of malice."""

from datetime import datetime

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


class RelevanceScore(Base):
    __tablename__ = "relevance_scores"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    candidate_id: Mapped[int] = mapped_column(
        ForeignKey("candidates.id"), unique=True, nullable=False, index=True
    )
    total_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    # P0 | P1 | P2 | P3
    band: Mapped[str] = mapped_column(String(8), nullable=False, default="P2", index=True)
    # Structured feature vector — scoring model can evolve without dropping rows
    features_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    explanation_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    scored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    candidate = relationship("Candidate", back_populates="relevance")
