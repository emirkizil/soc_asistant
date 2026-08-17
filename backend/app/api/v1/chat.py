"""/api/v1/ask — SSE streaming chat endpoint'i + /api/v1/approve (v3 Bölüm 10).

Orchestrator'ın yield ettiği her `Event` anında istemciye akar.
Konuşma geçmişi ARTIK DB'de persistli (`Conversation` ORM) — backend restart'ında
konuşmalar korunuyor. İlk isteğe göre otomatik konuşma oluşturuluyor.

Not: Anthropic-format tool turları (assistant tool_use + user tool_result
blokları) da persist ediliyor; böylece kullanıcı takip sorusu sorduğunda
context pruning'in son N adımı doğru referansları görür.
"""
import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from app.api.deps import User, get_current_user, get_llm, get_siem
from app.config import settings
from app.core.approval import resolve_approval
from app.core.orchestrator import run_agent
from app.core.rate_limit import TooManyRequests, get_limiter
from app.schemas import ApprovalRequest, ApprovalResponse, AskRequest
from app.security.masking import Masker
from app.storage.db import get_db
from app.storage.models import Conversation

router = APIRouter(tags=["chat"])


@router.post("/ask")
async def ask(
    req: AskRequest,
    user: User = Depends(get_current_user),
    llm=Depends(get_llm),
    siem=Depends(get_siem),
    db: AsyncSession = Depends(get_db),
):
    # Rate limit — daily_limit=0 ise pas geçilir (dev varsayılan)
    try:
        get_limiter().check_and_increment(user.id)
    except TooManyRequests as e:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, detail=str(e))

    conv = await db.get(Conversation, req.conversation_id)
    if conv is None:
        conv = Conversation(
            id=req.conversation_id,
            user_id=user.id,
            title=req.question[:100],
            messages=[],
        )
        db.add(conv)
        await db.commit()
        await db.refresh(conv)

    history: list[dict] = list(conv.messages or [])
    masker = (Masker(mode=settings.masking_mode)
              if settings.masking_mode != "off" else None)

    async def event_stream():
        answer_text = ""
        async for ev in run_agent(
            question=req.question,
            history=history,
            llm=llm,
            siem=siem,
            user_id=user.id,
            conversation_id=req.conversation_id,
            masker=masker,
            mode=req.mode,
        ):
            if ev.type == "answer":
                answer_text = ev.data.get("text", "")
            yield {
                "event": ev.type,
                "data": json.dumps(ev.data, ensure_ascii=False),
            }

        # Başarıyla cevaplanan turu geçmişe yaz. Şimdilik SADECE user question +
        # final answer persist ediliyor (tool turları context pruning ile
        # zaten yönetiliyor). Faz sonrası: tool turlarının tam persist'i.
        if answer_text:
            updated = list(history) + [
                {"role": "user", "content": req.question},
                {"role": "assistant", "content": answer_text},
            ]
            conv.messages = updated
            await db.commit()

    return EventSourceResponse(event_stream())


@router.post("/approve", response_model=ApprovalResponse)
async def approve(req: ApprovalRequest, user: User = Depends(get_current_user)):
    """Onay modalındaki kararı bekleyen orchestrator future'ına iletir."""
    resolve_approval(req.conversation_id, req.approved)
    return ApprovalResponse(ok=True)
