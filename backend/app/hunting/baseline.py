"""Hunting playbook baseline biriktirici + sapma tespiti (v3 Faz 4).

Nightly job her playbook'u SESSİZCE koştur (SSE'siz), sonucu
`hunting_baselines` tablosuna yazar. `compare_to_baseline` bugünkü sonucu
son N günün ortalamasıyla karşılaştırır; anormal büyüklükte sapma varsa
`BaselineDelta` döndürür → orchestrator şiddeti bir kademe yükseltir.

Baseline yaklaşımı:
- Son 14 gün ortalaması (rehberdeki "haftalık cycle" için 14g > 7g)
- Aynı gün-tipini önceler (day_of_week filtresi) — Pzt vs Cts farklı normlar
- Yeterli veri yoksa (< 3 kayıt) "belirsiz" → sapma tespiti YOK
- Eşik: bugün ≥ (baseline_avg × 2) VEYA bugün ≥ (baseline_avg + 2σ)
"""
import logging
import math
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.hunting.playbooks import PLAYBOOKS, HuntingPlaybook
from app.siem.base import QueryResult, SIEMAdapter
from app.storage.db import async_session_maker
from app.storage.models import HuntingBaseline

logger = logging.getLogger("soc_assistant.baseline")

BASELINE_WINDOW_DAYS = 14
MIN_SAMPLES = 3
DEVIATION_MULTIPLIER = 2.0     # bugün ≥ 2× ortalama → sapma
DEVIATION_SIGMA = 2.0          # bugün ≥ ortalama + 2σ → sapma


@dataclass
class BaselineStats:
    samples: int                 # değerlendirilen gün sayısı
    avg: float
    stdev: float
    max_seen: int

    @classmethod
    def compute(cls, counts: list[int]) -> "BaselineStats | None":
        if len(counts) < MIN_SAMPLES:
            return None
        avg = sum(counts) / len(counts)
        # Örneklem std sapma (n-1); tek numuneyle 0
        var = sum((c - avg) ** 2 for c in counts) / max(len(counts) - 1, 1)
        return cls(samples=len(counts), avg=avg, stdev=math.sqrt(var),
                    max_seen=max(counts))


@dataclass
class BaselineDelta:
    is_deviation: bool           # eşik aşıldı mı
    baseline_avg: float
    baseline_samples: int
    delta_pct: float             # bugün / avg → % olarak sapma
    reason: str                  # kullanıcıya gösterilecek tek cümle
    stats: BaselineStats | None = None


def compare_to_baseline(row_count: int, stats: BaselineStats | None) -> BaselineDelta:
    """Bugünkü satır sayısını baseline istatistiğiyle karşılaştırır."""
    if stats is None or stats.samples < MIN_SAMPLES:
        return BaselineDelta(
            is_deviation=False, baseline_avg=0, baseline_samples=(stats.samples if stats else 0),
            delta_pct=0.0,
            reason=("Baseline yetersiz — bu playbook için henüz "
                    f"{stats.samples if stats else 0} örneklem var (min {MIN_SAMPLES})."),
            stats=stats,
        )
    if stats.avg <= 0:
        # Ortalama 0 ama bugün ≥ 1 → doğal sapma
        if row_count > 0:
            return BaselineDelta(
                is_deviation=True, baseline_avg=0.0, baseline_samples=stats.samples,
                delta_pct=float("inf"),
                reason=f"Bu playbook son {stats.samples} günde hiç sonuç dönmemişti; "
                       f"bugün {row_count} satır → yeni anomali.",
                stats=stats,
            )
        return BaselineDelta(
            is_deviation=False, baseline_avg=0.0, baseline_samples=stats.samples,
            delta_pct=0.0, reason="Baseline sıfır ve bugün de 0 — sessiz.",
            stats=stats,
        )

    delta_pct = 100.0 * row_count / stats.avg
    over_multiplier = row_count >= stats.avg * DEVIATION_MULTIPLIER
    over_sigma = row_count >= stats.avg + DEVIATION_SIGMA * stats.stdev
    is_dev = over_multiplier and over_sigma

    if is_dev:
        reason = (f"Bugün {row_count} satır; son {stats.samples} günde ortalama "
                  f"{stats.avg:.1f} (±{stats.stdev:.1f}) — normali "
                  f"%{delta_pct - 100:.0f} aştı.")
    else:
        reason = (f"Bugün {row_count} satır; son {stats.samples} günde ortalama "
                  f"{stats.avg:.1f} — normal aralıkta.")
    return BaselineDelta(
        is_deviation=is_dev, baseline_avg=stats.avg,
        baseline_samples=stats.samples, delta_pct=delta_pct,
        reason=reason, stats=stats,
    )


# ---------------------------------------------------------------------------
# DB katmanı
# ---------------------------------------------------------------------------

async def load_baseline_stats(
    db: AsyncSession, playbook_id: str, today: date | None = None,
) -> BaselineStats | None:
    """Son BASELINE_WINDOW_DAYS gün için satır sayılarını getir; aynı gün-tipini
    (day_of_week) öne al, yeterli örneklem yoksa tüm günlere düş."""
    today = today or date.today()
    since = datetime.combine(today - timedelta(days=BASELINE_WINDOW_DAYS), datetime.min.time())
    stmt = (select(HuntingBaseline)
            .where(HuntingBaseline.playbook_id == playbook_id)
            .where(HuntingBaseline.date >= since)
            .order_by(HuntingBaseline.date.desc()))
    rows = list((await db.execute(stmt)).scalars())
    if not rows:
        return None

    # Öncelik: aynı gün-tipi (Pzt vs Cts farklı olabilir)
    dow = today.weekday()
    same_dow = [r.row_count for r in rows if r.day_of_week == dow]
    if len(same_dow) >= MIN_SAMPLES:
        return BaselineStats.compute(same_dow)
    # Aksi hâlde bütün örneklem
    all_counts = [r.row_count for r in rows]
    return BaselineStats.compute(all_counts)


async def record_baseline(
    db: AsyncSession, playbook_id: str, row_count: int, today: date | None = None,
) -> None:
    today = today or date.today()
    ts = datetime.combine(today, datetime.min.time())
    db.add(HuntingBaseline(
        playbook_id=playbook_id, date=ts, day_of_week=today.weekday(),
        row_count=row_count,
    ))
    await db.commit()


# ---------------------------------------------------------------------------
# Nightly biriktirme job'ı
# ---------------------------------------------------------------------------

async def _run_playbook_silent(siem: SIEMAdapter, p: HuntingPlaybook) -> int | None:
    """Playbook'u sessizce koştur (progress yield etme), toplam satır sayısını döndür.
    Guard'a girmez — nightly job (kendi SPL'lerimiz, kontrolümüzde)."""
    try:
        async for item in siem.run_query(p.spl, timeout=60):
            if isinstance(item, QueryResult):
                return item.total_count
    except Exception as e:
        logger.warning("baseline job %s: siem hatası %s", p.id, e)
    return None


async def refresh_all_baselines(siem: SIEMAdapter) -> dict[str, int]:
    """Tüm playbook'ları koştur ve baseline tablosuna yaz.
    Dönüş: {playbook_id: row_count} (başarısız olanlar hariç)."""
    results: dict[str, int] = {}
    async with async_session_maker() as db:
        for p in PLAYBOOKS:
            n = await _run_playbook_silent(siem, p)
            if n is None:
                continue
            await record_baseline(db, p.id, n)
            results[p.id] = n
    logger.info("baseline refresh: %d/%d playbook başarılı", len(results), len(PLAYBOOKS))
    return results


def schedule_baseline_job(scheduler: AsyncIOScheduler, siem: SIEMAdapter,
                          hour: int = 3, minute: int = 15) -> None:
    """Nightly baseline job'ını APScheduler'a kaydet.

    Schema discovery `hour=3` çalışıyor; baseline `hour=3, minute=15` — 15 dk
    sonra ki taze schema cache'i kullansın.
    """
    scheduler.add_job(
        refresh_all_baselines, "cron",
        hour=hour, minute=minute, args=[siem],
        id="hunting_baseline", replace_existing=True,
    )
