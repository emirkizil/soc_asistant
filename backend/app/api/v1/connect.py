"""/api/v1/connect — SIEM bağlantı testi + kayıt (v3 Bölüm 5.3).

Akış:
1. `POST /connect` — kullanıcı token+URL verir
2. Bağlantı sahte adapter üzerinden test edilir (`test_connection()`)
3. Başarılıysa token Fernet ile şifrelenip `SIEMConnection` tablosuna yazılır
   (aynı kullanıcının önceki bağlantıları silinir — tek aktif bağlantı)
4. Bağlantı başarılıysa **arka planda ilk schema discovery** tetiklenir
   (`refresh_schema_cache`) — böylece kullanıcının ilk sorgusu boş schema
   cache ile başlamaz; model gerçek index/host listesini prompt'ta görür.

Bu, RCA'daki `dc01` → `index=dc01` yanılgısının kalıcı çözümüdür.
"""
import asyncio

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import User, get_current_user
from app.schemas.connect import ConnectRequest, ConnectResponse
from app.siem.schema_discovery import get_cached_schema, refresh_schema_cache
from app.siem.splunk import SplunkAdapter
from app.storage.db import get_db
from app.storage.models import SIEMConnection
from app.storage.secrets import encrypt_secret


class ConnectionInfo(BaseModel):
    connected: bool
    adapter: str | None = None
    base_url: str | None = None
    verify_ssl: bool | None = None
    default_index: str | None = None
    schema_indexes: list[str] = []
    schema_hosts: list[str] = []

router = APIRouter(prefix="/connect", tags=["connect"])


@router.post("", response_model=ConnectResponse)
async def connect(
    req: ConnectRequest,
    background: BackgroundTasks,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if req.adapter != "splunk":
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            detail=f"Şu an sadece 'splunk' destekleniyor, "
                                   f"aldığım: {req.adapter}")

    # 1) Geçici adapter ile bağlantı testi — token DB'ye yazılmadan doğrula
    adapter = SplunkAdapter(
        base_url=req.base_url, token=req.token, verify_ssl=req.verify_ssl,
    )
    try:
        ok = await adapter.test_connection()
    except Exception as e:
        await adapter.aclose()
        raise HTTPException(status.HTTP_502_BAD_GATEWAY,
                            detail=f"Splunk'a ulaşılamadı: {e}")

    if not ok:
        await adapter.aclose()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED,
                            detail="Splunk bağlantı testi başarısız — token/URL doğru mu?")

    # 2) Eski bağlantıları temizle, yenisini şifreli yaz (tek aktif bağlantı per user)
    await db.execute(delete(SIEMConnection).where(SIEMConnection.user_id == user.id))
    conn = SIEMConnection(
        user_id=user.id, adapter=req.adapter,
        base_url=req.base_url,
        encrypted_token=encrypt_secret(req.token),
        verify_ssl=req.verify_ssl,
        default_index=req.default_index,
    )
    db.add(conn)
    await db.commit()

    # 3) Yeni adapter'ı process cache'ine yerleştir + arka planda schema discovery
    from app.api import deps
    if deps._siem is not None:
        await deps._siem.aclose()
    deps._siem = adapter
    background.add_task(_run_first_discovery, adapter)

    return ConnectResponse(ok=True, adapter=req.adapter,
                           message="Bağlantı kaydedildi. Schema keşfi arka planda başladı.")


@router.get("", response_model=ConnectionInfo)
async def get_connection(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Aktif SIEM bağlantısını + son schema keşfini döndürür.
    Frontend Settings.jsx bunu kullanır. Token DÖNMEZ (sadece metadata)."""
    row = (await db.execute(
        select(SIEMConnection).where(SIEMConnection.user_id == user.id)
        .order_by(SIEMConnection.created_at.desc()).limit(1)
    )).scalar_one_or_none()
    if row is None:
        return ConnectionInfo(connected=False)

    schema = get_cached_schema()
    return ConnectionInfo(
        connected=True,
        adapter=row.adapter,
        base_url=row.base_url,
        verify_ssl=row.verify_ssl,
        default_index=row.default_index,
        schema_indexes=(schema.indexes if schema else []),
        schema_hosts=(schema.hosts[:20] if schema else []),
    )


async def _run_first_discovery(adapter) -> None:
    """İlk bağlantıda schema discovery'yi arka planda tetikle.
    Hata olursa sessizce logla — bağlantı kaydı buna bağımlı değil."""
    import logging
    try:
        # Discovery pahalı sorgular içerir; kullanıcı beklemesin diye await ETMİYORUZ.
        # BackgroundTasks zaten bu coroutine'i background'da koşuyor.
        await asyncio.wait_for(refresh_schema_cache(adapter), timeout=180)
    except Exception as e:
        logging.getLogger("soc_assistant.discovery").warning(
            "İlk schema discovery başarısız: %s", e
        )
