"""SQLAlchemy async engine + session yönetimi (v3 Bölüm 11).

Postgres (prod/compose) ve SQLite (dev/test) URL'leriyle çalışır. `get_db`
FastAPI dependency olarak endpoint'lere `AsyncSession` verir; `init_db`
lifespan'de bir kez çalışıp tabloları oluşturur (dev için yeterli — üretimde
Alembic migration'ı gelecek).
"""
from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.config import settings


class Base(DeclarativeBase):
    """Tüm ORM modellerinin base'i."""


engine = create_async_engine(settings.database_url, future=True, echo=False)
async_session_maker = async_sessionmaker(engine, class_=AsyncSession,
                                          expire_on_commit=False)


async def init_db() -> None:
    """Tüm modelleri Base.metadata'ya import ettikten sonra tabloları oluşturur."""
    # Modellerin Base.metadata'ya kaydolması için import gerekli
    from app.storage import models  # noqa: F401

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency — endpoint başına bir session."""
    async with async_session_maker() as session:
        yield session
