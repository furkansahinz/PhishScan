"""Hedef marka/site, keyword listesi ve marka profili."""

from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    # JSON dizi olarak saklanır: ["ex", "examplebrand", ...]
    keywords_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    # Marka metinleri: ["Example Brand", ...]
    brand_texts_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    # Opsiyonel referans logo yolu (yerel dosya veya URL)
    logo_reference_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # Saat cinsinden tarama sıklığı (OS zamanlayıcıya rehber; uygulama kendi zamanlamaz)
    scan_interval_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=12)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    candidates = relationship("Candidate", back_populates="target", cascade="all, delete-orphan")
    scan_runs = relationship("ScanRun", back_populates="target", cascade="all, delete-orphan")
