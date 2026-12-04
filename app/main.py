"""FastAPI giriş noktası — dashboard API + statik SPA."""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api import candidates, scans, settings, targets, whitelist
from app.config import get_settings
from app.db import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


def create_app() -> FastAPI:
    cfg = get_settings()
    application = FastAPI(
        title=cfg.app_name,
        description="Oltalama (phishing) domain tespit aracı",
        version="0.1.0",
        lifespan=lifespan,
    )

    application.include_router(targets.router)
    application.include_router(candidates.router)
    application.include_router(whitelist.router)
    application.include_router(scans.router)
    application.include_router(settings.router)

    static_dir = Path(__file__).resolve().parent / "static"
    if static_dir.exists():
        application.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

        @application.get("/")
        def serve_spa():
            index = static_dir / "index.html"
            if index.exists():
                return FileResponse(index)
            return {"message": "Dashboard henüz eklenmedi. API: /docs"}

    return application


app = create_app()
