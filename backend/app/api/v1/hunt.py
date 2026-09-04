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
from app.hunting.playbooks import PLAYBOOKS, from_custom_row
from app.hunting.scanner import run_hunt
from app.security.masking import Masker
from app.security.spl_guard import SPLGuard
from app.storage.audit import audit
from app.storage.db import get_db
from app.storage.models import Conversation, CustomPlaybook, HuntReport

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
    source: str = "builtin"           # "builtin" | "custom"
    spl: str = ""                     # yalnızca custom'da doldurulur (kullanıcı düzenleyebilsin)


class PlaybookCatalog(BaseModel):
    playbooks: list[PlaybookInfo]


_SEVERITIES = {"düşük", "orta", "yüksek", "kritik"}


class CustomPlaybookCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=200)
    description: str = Field("", max_length=1000)
    mitre_techniques: list[str] = Field(default_factory=list, max_length=10)
    spl: str = Field(..., min_length=5, max_length=4000)
    finding_threshold: int = Field(1, ge=1, le=100000)
    default_severity: str = "orta"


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
async def list_playbooks(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Playbook kataloğu — yerleşik 7 + kullanıcının kendi özel kuralları.
    Özel kurallar yalnızca sahibine döner (user-scoped)."""
    items = [
        PlaybookInfo(
            id=p.id, name=p.name, description=p.description,
            mitre_techniques=p.mitre_techniques,
            default_severity=p.default_severity, source="builtin",
        ) for p in PLAYBOOKS
    ]
    rows = (await db.execute(
        select(CustomPlaybook).where(CustomPlaybook.user_id == user.id)
        .order_by(CustomPlaybook.created_at)
    )).scalars().all()
    for r in rows:
        items.append(PlaybookInfo(
            id=f"custom:{r.id}", name=r.name, description=r.description or "",
            mitre_techniques=list(r.mitre_techniques or []),
            default_severity=r.default_severity, source="custom",
            spl=r.spl_template,
        ))
    return PlaybookCatalog(playbooks=items)


@router.post("/playbooks", response_model=PlaybookInfo, status_code=status.HTTP_201_CREATED)
async def create_playbook(
    req: CustomPlaybookCreate,
    user: User = Depends(get_current_user),
    siem=Depends(get_siem),
    db: AsyncSession = Depends(get_db),
):
    """Kullanıcı özel hunting kuralı ekler.

    GÜVENLİK: SPL, kaydedilmeden ÖNCE tam SPL Guard'dan geçer —
    1) regex/yapısal (denylist, earliest zorunlu, subsearch derinliği)
    2) AST (parser çıktısı, fail-closed).
    Reddedilirse 400 + net sebep döner, DB'ye HİÇBİR ŞEY yazılmaz.
    Çalışma anında da her playbook gibi tekrar denetlenir (defense-in-depth).
    """
    if req.default_severity not in _SEVERITIES:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            detail=f"Geçersiz şiddet: {req.default_severity}. "
                                   f"Geçerli: {', '.join(_SEVERITIES)}")

    # Katman 1 — regex/yapısal (adapter'a delege, dil-agnostik)
    v = siem.regex_guard(req.spl)
    if not v.allowed:
        await audit(user.id, "-", "custom_playbook_rejected",
                    {"stage": "regex", "reason": v.reason, "spl": req.spl})
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            detail=f"SPL güvenlik denetiminden geçmedi: {v.reason}")

    # Katman 2 — AST (parser, fail-closed)
    guard = SPLGuard(siem)
    ast = await guard.check_ast(req.spl)
    if not ast.allowed:
        await audit(user.id, "-", "custom_playbook_rejected",
                    {"stage": "ast", "reason": ast.reason, "spl": req.spl})
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            detail=f"SPL AST denetiminden geçmedi: {ast.reason}")

    row = CustomPlaybook(
        user_id=user.id, name=req.name, description=req.description,
        mitre_techniques=req.mitre_techniques, spl_template=req.spl,
        finding_threshold=req.finding_threshold,
        default_severity=req.default_severity,
    )
    db.add(row)
    await db.commit()
    await db.refresh(row)
    await audit(user.id, "-", "custom_playbook_created",
                {"id": row.id, "name": row.name})
    return PlaybookInfo(
        id=f"custom:{row.id}", name=row.name, description=row.description or "",
        mitre_techniques=list(row.mitre_techniques or []),
        default_severity=row.default_severity, source="custom", spl=row.spl_template,
    )


@router.delete("/playbooks/{playbook_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_playbook(
    playbook_id: str,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Kullanıcı yalnızca KENDİ özel kuralını silebilir. Yerleşik playbook silinemez."""
    raw_id = playbook_id[len("custom:"):] if playbook_id.startswith("custom:") else playbook_id
    row = await db.get(CustomPlaybook, raw_id)
    if row is None or row.user_id != user.id:
        # Başkasının/olmayan kuralı → 404 (varlık sızdırma yok)
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Kural bulunamadı")
    await db.delete(row)
    await db.commit()
    await audit(user.id, "-", "custom_playbook_deleted", {"id": raw_id})
    return Response(status_code=status.HTTP_204_NO_CONTENT)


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
