"""FastAPI app factory + lifespan (v3 Bölüm 3 ve 10).

- CORS: React dev sunucusu (5173) ve nginx'li frontend (3000) için açık.
- Middleware: her cevaba X-Process-Time başlığı (basit operasyonel görünürlük).
- Lifespan: Splunk yapılandırılmışsa APScheduler ile nightly schema discovery
  job'ı kurulur (Bölüm 5.3); kapanışta scheduler ve HTTP istemcisi kapatılır.
"""
import logging
import time
from contextlib import asynccontextmanager

# Audit log'ları (soc_assistant.audit) uvicorn'un default config'inde stdout'a
# düşmüyor. Basit basicConfig — dev/debug için yeterli, prod'da JSON logger.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.auth import router as auth_router
from app.api.v1.chat import router as chat_router
from app.api.v1.connect import router as connect_router
from app.api.v1.hunt import router as hunt_router
from app.config import settings

CORS_ORIGINS = [
    "http://localhost:3000",   # docker frontend (nginx)
    "http://localhost:5173",   # vite dev sunucusu
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    # DB'yi hazırla — tablolar yoksa oluştur (Alembic Faz sonrası)
    from app.storage.db import init_db
    await init_db()

    scheduler: AsyncIOScheduler | None = None
    # Splunk bağlantısı (env veya DB) varsa nightly discovery job'ını kur.
    # /api/v1/connect ilk kez çağrıldığında da anlık discovery devreye girer,
    # cron sonrasında da tazeler.
    from app.api.deps import get_siem
    try:
        adapter = await get_siem()
    except Exception:
        adapter = None
    if adapter is not None:
        from app.hunting.baseline import schedule_baseline_job
        from app.siem.schema_discovery import schedule_discovery
        scheduler = AsyncIOScheduler()
        schedule_discovery(scheduler, adapter)
        # Baseline job schema keşfinden 15 dk sonra — taze cache'i kullansın
        schedule_baseline_job(scheduler, adapter,
                               hour=settings.discovery_cron_hour, minute=15)
        scheduler.start()
    yield
    if scheduler:
        scheduler.shutdown(wait=False)
    from app.api import deps
    if deps._siem is not None:
        await deps._siem.aclose()
    if deps._llm is not None and hasattr(deps._llm, "aclose"):
        await deps._llm.aclose()


def create_app() -> FastAPI:
    app = FastAPI(title="AI SOC Assistant", version="0.1.0", lifespan=lifespan)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def add_process_time(request: Request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Process-Time"] = f"{time.perf_counter() - start:.3f}"
        return response

    app.include_router(auth_router, prefix="/api/v1")
    app.include_router(connect_router, prefix="/api/v1")
    app.include_router(chat_router, prefix="/api/v1")
    app.include_router(hunt_router, prefix="/api/v1")

    @app.get("/health")
    async def health() -> dict:
        return {
            "status": "ok",
            "llm_provider": settings.llm_provider,
            "masking_mode": settings.masking_mode,
            "require_query_approval": settings.require_query_approval,
            "siem_configured": bool(settings.splunk_base_url and settings.splunk_token),
        }

    return app


app = create_app()
