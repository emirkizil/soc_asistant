"""/api/v1/hunt — otomatik tarama modu SSE endpoint'i (v3 Faz 4).

Kullanıcı "Splunk'ımı tara" der; motor 7 hunting playbook'unu sırayla koşar,
her adımda SSE event'i yayar, sonunda LLM konsolide bir SOC brifingi yazar.

Rate limit ve konuşma persist aynen /ask'taki gibi geçerli.
"""
import json

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from app.api.deps import User, get_current_user, get_llm, get_siem
from app.config import settings
from app.core.rate_limit import TooManyRequests, get_limiter
from app.hunting.playbooks import PLAYBOOKS
from app.hunting.scanner import run_hunt
from app.security.masking import Masker
from app.storage.db import get_db
from app.storage.models import Conversation, HuntReport

router = APIRouter(tags=["hunt"])


class HuntRequest(BaseModel):
    conversation_id: str
    # None → tüm playbook'lar; ör: ["kerberoasting_4769_rc4"] → alt küme
    playbook_ids: list[str] | None = None


class PlaybookInfo(BaseModel):
    id: str
    name: str
    description: str
    mitre_techniques: list[str]
    default_severity: str


class PlaybookCatalog(BaseModel):
    playbooks: list[PlaybookInfo]


class BaselineRefreshResponse(BaseModel):
    refreshed: dict[str, int]           # {playbook_id: row_count}
    total: int


@router.post("/hunt/baseline/refresh", response_model=BaselineRefreshResponse)
async def refresh_baselines(
    user: User = Depends(get_current_user),
    siem=Depends(get_siem),
):
    """Manuel baseline yenileme (dev + ilk kurulum için).
    Normalde APScheduler nightly (03:15) koşar — bu endpoint kaç kez koşulursa
    o gün için o kadar örneklem eklenir (sistem robust: >=3 örneklem ile ortalar)."""
    from app.hunting.baseline import refresh_all_baselines
    results = await refresh_all_baselines(siem)
    return BaselineRefreshResponse(refreshed=results, total=len(results))


async def _load_latest_report(
    db: AsyncSession, user: User, conversation_id: str,
) -> HuntReport:
    stmt = (select(HuntReport)
            .where(HuntReport.conversation_id == conversation_id)
            .where(HuntReport.user_id == user.id)
            .order_by(HuntReport.created_at.desc()).limit(1))
    row = (await db.execute(stmt)).scalar_one_or_none()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND,
                            detail=f"'{conversation_id}' için hunt raporu bulunamadı.")
    return row


@router.get("/hunt/{conversation_id}/report.md")
async def download_report_md(
    conversation_id: str,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Son hunt raporunu Markdown olarak indir — GitHub/Slack'te render edilebilir."""
    report = await _load_latest_report(db, user, conversation_id)
    fname = f"soc-hunt-report-{conversation_id[:8]}.md"
    return Response(
        content=report.report_markdown,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


class HuntReportInfo(BaseModel):
    conversation_id: str
    created_at: str
    findings: list[dict]
    has_markdown: bool


@router.get("/hunt/{conversation_id}/report", response_model=HuntReportInfo)
async def get_report_json(
    conversation_id: str,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Findings JSON — MITRE matrisi ve UI özet için."""
    report = await _load_latest_report(db, user, conversation_id)
    return HuntReportInfo(
        conversation_id=report.conversation_id,
        created_at=report.created_at.isoformat(),
        findings=report.findings or [],
        has_markdown=bool(report.report_markdown),
    )


@router.get("/playbooks", response_model=PlaybookCatalog)
async def list_playbooks(user: User = Depends(get_current_user)):
    """Frontend Settings/Hunt UI için — hangi playbook'lar var, ne yapıyorlar."""
    return PlaybookCatalog(playbooks=[
        PlaybookInfo(
            id=p.id, name=p.name, description=p.description,
            mitre_techniques=p.mitre_techniques,
            default_severity=p.default_severity,
        ) for p in PLAYBOOKS
    ])


@router.post("/hunt")
async def hunt(
    req: HuntRequest,
    user: User = Depends(get_current_user),
    llm=Depends(get_llm),
    siem=Depends(get_siem),
    db: AsyncSession = Depends(get_db),
):
    """Otomatik tarama başlatır — SSE ile canlı adım-adım + son konsolide rapor."""
    try:
        get_limiter().check_and_increment(user.id)
    except TooManyRequests as e:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, detail=str(e))

    # Konuşma oluştur/al — cache anahtarı ve rapor tarih izi için
    conv = await db.get(Conversation, req.conversation_id)
    if conv is None:
        conv = Conversation(
            id=req.conversation_id, user_id=user.id,
            title="Otomatik tarama", messages=[],
        )
        db.add(conv)
        await db.commit()

    masker = (Masker(mode=settings.masking_mode)
              if settings.masking_mode != "off" else None)

    async def event_stream():
        answer_text = ""
        async for ev in run_hunt(
            llm=llm, siem=siem, user_id=user.id,
            conversation_id=req.conversation_id,
            masker=masker, playbook_ids=req.playbook_ids,
        ):
            if ev.type == "answer":
                answer_text = ev.data.get("text", "")
            yield {"event": ev.type,
                    "data": json.dumps(ev.data, ensure_ascii=False)}

        if answer_text:
            history = list(conv.messages or [])
            conv.messages = history + [
                {"role": "user", "content": "[otomatik tarama modu]"},
                {"role": "assistant", "content": answer_text},
            ]
            await db.commit()

    return EventSourceResponse(event_stream())
