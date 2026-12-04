"""SQLAlchemy engine, session ve tablo oluşturma."""

from collections.abc import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    pass


def _make_engine():
    settings = get_settings()
    connect_args = {}
    if settings.database_url.startswith("sqlite"):
        # SQLite + çoklu process/thread
        connect_args["check_same_thread"] = False
        connect_args["timeout"] = 30

    engine = create_engine(
        settings.database_url,
        connect_args=connect_args,
        future=True,
    )

    if settings.database_url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.close()

    return engine


engine = _make_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Tüm modelleri import edip tabloları oluşturur; eksik kolonları ekler."""
    from sqlalchemy import text

    from app import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _migrate_sqlite_columns()


def _migrate_sqlite_columns() -> None:
    """SQLite create_all yeni kolon eklemez — basit ALTER."""
    settings = get_settings()
    if not settings.database_url.startswith("sqlite"):
        return
    from sqlalchemy import text

    with engine.begin() as conn:
        rows = conn.execute(text("PRAGMA table_info(scan_runs)")).fetchall()
        names = {r[1] for r in rows}
        if "log_json" not in names:
            conn.execute(text("ALTER TABLE scan_runs ADD COLUMN log_json TEXT"))
        if "pid" not in names:
            conn.execute(text("ALTER TABLE scan_runs ADD COLUMN pid INTEGER"))

        cand_cols = {r[1] for r in conn.execute(text("PRAGMA table_info(candidates)")).fetchall()}
        if cand_cols:
            if "last_seen_at" not in cand_cols:
                conn.execute(text("ALTER TABLE candidates ADD COLUMN last_seen_at DATETIME"))
                conn.execute(text("UPDATE candidates SET last_seen_at = first_seen_at WHERE last_seen_at IS NULL"))
            if "sources_json" not in cand_cols:
                conn.execute(text("ALTER TABLE candidates ADD COLUMN sources_json TEXT"))

    _backfill_sources_json()


def _backfill_sources_json() -> None:
    """Fill sources_json from legacy source/source_detail for rows that lack it."""
    import json

    from sqlalchemy import text

    with engine.begin() as conn:
        rows = conn.execute(
            text(
                "SELECT id, source, source_detail FROM candidates "
                "WHERE sources_json IS NULL AND source IS NOT NULL"
            )
        ).fetchall()
        for cid, source, detail in rows:
            rec: dict = {"source": source}
            if detail:
                rec["source_detail"] = detail
            conn.execute(
                text("UPDATE candidates SET sources_json = :raw WHERE id = :id"),
                {"raw": json.dumps([rec], ensure_ascii=False), "id": cid},
            )
