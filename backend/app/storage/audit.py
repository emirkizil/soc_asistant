"""Audit log yazıcı (v3 Bölüm 11.1).

Hem stdout'a hem DB'ye yazar:
- **stdout** (`logging`): dev/debug için hızlı görünürlük (`docker compose logs`).
- **DB** (`AuditLog`): kalıcı denetim izi; `docker compose down -v` yapmazsan
  restart'ta korunur.

DB yazımı sessizce hata vermez ama akışı da bloke etmez — DB düşse bile
orchestrator koşmaya devam etsin diye `try/except` ile logger'a düşürüyoruz.
"""
import json
import logging

from app.storage.db import async_session_maker
from app.storage.models import AuditLog

logger = logging.getLogger("soc_assistant.audit")


async def audit(user_id: str, conversation_id: str, action: str, detail: dict) -> None:
    logger.info(
        "user=%s conversation=%s action=%s detail=%s",
        user_id, conversation_id, action,
        json.dumps(detail, ensure_ascii=False, default=str),
    )
    try:
        async with async_session_maker() as s:
            s.add(AuditLog(
                user_id=user_id,
                conversation_id=conversation_id,
                action=action,
                detail=detail,
            ))
            await s.commit()
    except Exception as e:      # DB düşse bile ana akış devam etmeli
        logger.warning("audit DB yazımı başarısız: %s", e)
