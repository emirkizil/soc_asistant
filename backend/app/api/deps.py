"""Ortak dependency'ler: llm/siem sağlayıcıları, (şimdilik) placeholder auth.

Auth Faz 2'de JWT'ye geçecek — imza (`get_current_user`) sabit kalır,
endpoint kodu değişmez. SIEM ve LLM sağlayıcıları process başına singleton'dır;
testler FastAPI `dependency_overrides` ile sahtelerini enjekte eder.
"""
from dataclasses import dataclass

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.llm.base import LLMProvider
from app.llm.claude import ClaudeProvider
from app.llm.ollama_provider import OllamaProvider
from app.security.auth import decode_access_token
from app.siem.base import SIEMAdapter
from app.siem.splunk import SplunkAdapter
from app.storage.db import async_session_maker, get_db
from app.storage.models import SIEMConnection, User as UserModel
from app.storage.secrets import decrypt_secret


@dataclass
class User:
    id: str
    username: str = ""


# tokenUrl sadece OpenAPI Swagger UI için — gerçek login endpoint'i /api/v1/auth/login
_oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)


async def get_current_user(
    token: str | None = Depends(_oauth2_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    """JWT (Bearer) doğrular; geçersiz veya eksikse 401."""
    unauth = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Kimlik doğrulanamadı",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if not token:
        raise unauth
    try:
        user_id = decode_access_token(token)
    except JWTError:
        raise unauth
    row = await db.get(UserModel, user_id)
    if row is None:
        raise unauth
    return User(id=row.id, username=row.username)


_siem: SIEMAdapter | None = None
_llm: LLMProvider | None = None


async def get_siem() -> SIEMAdapter:
    """Process-cached SIEM adapter. Öncelik sırası:
    1. `_siem` cache'te varsa (bir önceki çağrı veya `/api/v1/connect` sonrası)
    2. DB'deki en son `SIEMConnection` — Fernet ile açılıp adapter kurulur
    3. `.env`'deki `SPLUNK_*` (geri uyum — auth öncesi kurulum senaryosu)
    4. Hiçbiri yoksa 503 (`/api/v1/connect` çağır)
    """
    global _siem
    if _siem is not None:
        return _siem

    # 2) DB — en son bağlantı (kullanıcı ayrımı Faz 3'te per-user singleton'a çıkacak)
    async with async_session_maker() as s:
        row = (await s.execute(
            select(SIEMConnection).order_by(SIEMConnection.created_at.desc()).limit(1)
        )).scalar_one_or_none()
    if row is not None:
        _siem = SplunkAdapter(
            base_url=row.base_url,
            token=decrypt_secret(row.encrypted_token),
            verify_ssl=row.verify_ssl,
        )
        return _siem

    # 3) .env fallback — SIEM_ADAPTER=splunk|elastic → registry factory
    from app.siem.registry import build_adapter
    try:
        _siem = build_adapter(settings.siem_adapter, settings)
        return _siem
    except ValueError as e:
        raise HTTPException(
            status_code=503,
            detail=(f"SIEM bağlantısı yapılandırılmamış: {e} "
                    "POST /api/v1/connect ile bağlantı ekleyin veya .env'de gerekli değişkenleri tanımlayın."),
        )


def get_llm() -> LLMProvider:
    global _llm
    if _llm is not None:
        return _llm

    provider = (settings.llm_provider or "").lower()
    if provider == "ollama":
        if not settings.ollama_base_url or not settings.ollama_model:
            raise HTTPException(
                status_code=503,
                detail="Ollama yapılandırılmamış. OLLAMA_BASE_URL ve OLLAMA_MODEL tanımlayın.",
            )
        _llm = OllamaProvider()
    elif provider == "anthropic":
        if not settings.anthropic_api_key:
            raise HTTPException(
                status_code=503,
                detail="LLM yapılandırılmamış. .env dosyasında ANTHROPIC_API_KEY tanımlayın.",
            )
        _llm = ClaudeProvider()
    else:
        raise HTTPException(
            status_code=503,
            detail=f"Bilinmeyen LLM_PROVIDER: '{settings.llm_provider}'. "
                   "Geçerli değerler: anthropic | ollama",
        )
    return _llm
