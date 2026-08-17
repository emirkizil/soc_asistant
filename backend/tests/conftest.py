"""Ortak pytest fixture'ları — testlerin izole DB'de koşması için.

Tüm testler in-memory SQLite paylaşımlı-cache DB'sinde koşar. Böylece:
- Testler paralelize edilebilir hâlde izole (her test dosyası ayrı DB dosyasız)
- Gerçek Postgres'e ihtiyaç yok
- Her test SESSION'ında tablolar sıfırdan oluşur
"""
import os

# Testler `.env`'i okumadan önce DB URL'sini sabitle
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"
# Fernet testleri için deterministik bir anahtar
os.environ.setdefault(
    "SECRET_ENCRYPTION_KEY",
    "wDkP0J2y3g8vL1nQ0rT7wU4zY6aC5eB8dX1fY2zA3bC=",
)
os.environ.setdefault(
    "JWT_SECRET_KEY",
    "test-jwt-secret-key-for-unit-tests-only-do-not-use-in-prod",
)

import pytest

from app.core.query_cache import get_cache
from app.core.rate_limit import get_limiter
from app.storage.db import Base, engine
from app.storage.models import User as UserModel


@pytest.fixture(autouse=True)
def _disable_smart_synthesis(monkeypatch):
    """Default: smart re-synthesis kapalı. Router'a özel testler açıkça açar."""
    from app.config import settings
    monkeypatch.setattr(settings, "enable_smart_synthesis", False)


@pytest.fixture(autouse=True)
async def _fresh_db():
    """Her test için tabloları sıfırla — testler birbirini etkilemesin."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    # Process-local cache/limit singleton'larını da sıfırla
    get_cache().clear()
    get_limiter().reset()
    yield
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
