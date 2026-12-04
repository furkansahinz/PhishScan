"""Stored urlscan.io results (passive retrieval only; no scan submission)."""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


class UrlscanResult(Base):
    __tablename__ = "urlscan_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    candidate_id: Mapped[int] = mapped_column(
        ForeignKey("candidates.id"), unique=True, nullable=False, index=True
    )
    uuid: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    result_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    screenshot_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # Yerel kopya yolu (opsiyonel; API'den indirilip saklanırsa)
    screenshot_local_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    final_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    redirect_chain_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    page_title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    page_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    scanned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    candidate = relationship("Candidate", back_populates="urlscan")
