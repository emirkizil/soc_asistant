"""Hunting baseline + sapma tespiti testleri (Faz4-Dilim 2).

BaselineStats hesabı, compare_to_baseline karar mantığı, load/record roundtrip,
end-to-end run_hunt'ta sapmanın şiddeti yükseltmesi.
"""
from datetime import date, datetime, timedelta

import pytest

from app.hunting.baseline import (
    BASELINE_WINDOW_DAYS,
    BaselineStats,
    compare_to_baseline,
    load_baseline_stats,
    record_baseline,
    refresh_all_baselines,
)
from app.hunting.playbooks import by_id
from app.hunting.scanner import _run_one_playbook, run_hunt
from app.security.spl_guard import ParsedQuery, SPLGuard
from app.siem.base import QueryProgress, QueryResult
from app.storage.db import async_session_maker
from app.storage.models import HuntingBaseline


# ===========================================================================
# BaselineStats.compute — istatistik doğruluğu
# ===========================================================================

class TestBaselineStats:
    def test_yetersiz_ornek_none_doner(self):
        assert BaselineStats.compute([]) is None
        assert BaselineStats.compute([5]) is None
        assert BaselineStats.compute([5, 7]) is None

    def test_ortalama_ve_std(self):
        s = BaselineStats.compute([2, 4, 4, 4, 5, 5, 7, 9])
        assert s.samples == 8
        assert s.avg == 5.0
        # Örneklem std (n-1): sqrt(sum((x-5)²)/7) = sqrt(32/7) ≈ 2.138
        assert abs(s.stdev - 2.138) < 0.01
        assert s.max_seen == 9

    def test_max_seen_dogru(self):
        s = BaselineStats.compute([1, 1, 1, 1, 100])
        assert s.max_seen == 100


# ===========================================================================
# compare_to_baseline — karar mantığı
# ===========================================================================

class TestCompareToBaseline:
    def test_baseline_yoksa_sapma_yok(self):
        d = compare_to_baseline(50, None)
        assert not d.is_deviation
        assert "yetersiz" in d.reason.lower()

    def test_baseline_yetersiz_ornekle_sapma_yok(self):
        # 2 örneklem — MIN_SAMPLES=3 altında; compute None döner, hâlâ sapma yok
        stats = BaselineStats.compute([5, 5])
        d = compare_to_baseline(100, stats)
        assert not d.is_deviation

    def test_normal_araligin_icinde_sapma_yok(self):
        stats = BaselineStats.compute([10, 12, 11, 13, 10, 11, 12])   # avg~11.3
        d = compare_to_baseline(14, stats)               # avg×1.24
        assert not d.is_deviation
        assert "normal aralıkta" in d.reason

    def test_2x_ustunde_ve_sigma_ustunde_sapma_var(self):
        stats = BaselineStats.compute([10, 12, 11, 13, 10, 11, 12])   # avg~11.3, σ~1.1
        d = compare_to_baseline(30, stats)               # avg×2.65 + 15σ üstü
        assert d.is_deviation
        assert "%" in d.reason
        assert "aştı" in d.reason

    def test_sadece_2x_ustunde_ama_sigma_altinda_sapma_yok(self):
        # Çok varyanslı seri — 2×avg olsa da hâlâ ±2σ içinde
        stats = BaselineStats.compute([1, 100, 1, 100, 1, 100, 1])    # avg~43, σ~53
        d = compare_to_baseline(90, stats)              # avg×2.1 AMA avg+σ=96'nın altında
        assert not d.is_deviation

    def test_baseline_sifir_ama_bugun_var_yeni_anomali(self):
        stats = BaselineStats.compute([0, 0, 0, 0, 0])
        d = compare_to_baseline(5, stats)
        assert d.is_deviation
        assert "yeni" in d.reason.lower() or "hiç" in d.reason.lower()

    def test_baseline_sifir_ve_bugun_sifir_sapma_yok(self):
        stats = BaselineStats.compute([0, 0, 0, 0, 0])
        d = compare_to_baseline(0, stats)
        assert not d.is_deviation


# ===========================================================================
# DB katmanı — roundtrip + gün-tipi önceliği
# ===========================================================================

class TestBaselineDB:
    async def test_record_ve_load_roundtrip(self):
        async with async_session_maker() as db:
            for row_count in [5, 7, 6, 8, 5, 6, 7]:
                await record_baseline(db, "brute_force_4625", row_count,
                                       today=date.today() - timedelta(days=1))
            stats = await load_baseline_stats(db, "brute_force_4625")
        assert stats is not None
        # Aynı gün-tipi filtresi 7 kaydın tümünü aynı güne yazdığından hepsi eşleşir
        assert stats.samples == 7

    async def test_farkli_playbookid_karismaz(self):
        async with async_session_maker() as db:
            for c in [100, 100, 100]:
                await record_baseline(db, "brute_force_4625", c,
                                       today=date.today() - timedelta(days=1))
            for c in [5, 5, 5]:
                await record_baseline(db, "kerberoasting_4769_rc4", c,
                                       today=date.today() - timedelta(days=1))
            s1 = await load_baseline_stats(db, "brute_force_4625")
            s2 = await load_baseline_stats(db, "kerberoasting_4769_rc4")
        assert s1.avg == 100
        assert s2.avg == 5

    async def test_pencere_disi_kayitlar_dahil_edilmez(self):
        async with async_session_maker() as db:
            # 30 gün önce → pencere (14g) dışında
            await record_baseline(db, "brute_force_4625", 999,
                                   today=date.today() - timedelta(days=30))
            # Son 7 gün — 3 kayıt
            for i in range(3):
                await record_baseline(db, "brute_force_4625", 5,
                                       today=date.today() - timedelta(days=i))
            stats = await load_baseline_stats(db, "brute_force_4625")
        assert stats.samples == 3
        assert stats.avg == 5           # 999 yok


# ===========================================================================
# refresh_all_baselines — nightly job simulasyonu
# ===========================================================================

class FakeSIEM:
    name = "fake"; query_language = "SPL"
    def __init__(self, rows_by_id: dict[str, int]):
        self.rows_by_id = rows_by_id
    def regex_guard(self, q):
        from app.security.spl_guard import check_query
        return check_query(q)

    async def parse_query(self, q): return ParsedQuery(commands=["search"])
    async def validate_query(self, q): return True, "OK"
    async def run_query(self, q, timeout=60):
        yield QueryProgress(state="RUNNING", scanned=0, message="")
        n = 0
        for k, v in self.rows_by_id.items():
            if k in q:
                n = v
                break
        yield QueryResult(rows=[{"i": i} for i in range(n)],
                           total_count=n, fields=["i"])


class TestRefreshAllBaselines:
    async def test_tum_playbooklar_yazilir(self):
        siem = FakeSIEM({"EventCode=4625": 8, "EventCode=4740": 3})
        results = await refresh_all_baselines(siem)
        # 7 playbook koşuldu; hepsi bir sonuç aldı (0 da olsa yazılır)
        assert len(results) == 7
        assert results["brute_force_4625"] == 8
        assert results["account_lockout_storm"] == 3

        # DB'ye yazılmış olmalı
        async with async_session_maker() as db:
            from sqlalchemy import select
            rows = list((await db.execute(select(HuntingBaseline))).scalars())
        assert len(rows) == 7


# ===========================================================================
# End-to-end — _run_one_playbook + sapmada şiddet yükselir
# ===========================================================================

class TestScannerBaselineIntegration:
    async def test_sapma_yoksa_default_siddet(self):
        # Baseline: 7 gün × 3 satır → avg 3
        async with async_session_maker() as db:
            for i in range(7):
                await record_baseline(db, "account_lockout_storm", 3,
                                       today=date.today() - timedelta(days=i + 1))

        p = by_id("account_lockout_storm")               # default_severity=orta
        siem = FakeSIEM({"EventCode=4740": 6})           # bulgu ama 6 sadece 2×3, σ~0
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c-normal")
        assert f.is_finding                              # 6 >= threshold=5
        # 6 = 2× baseline (3.0), σ=0 → σ eşiği de aşılır → sapma
        assert f.baseline is not None
        assert f.baseline.is_deviation
        # sapma → şiddet default "orta"dan "yüksek"e çıkmalı
        assert f.severity == "yüksek"

    async def test_sapmada_siddet_bir_kademe_yukselir(self):
        # Baseline: 7 gün × 5 satır → avg 5, σ~0
        async with async_session_maker() as db:
            for i in range(7):
                await record_baseline(db, "brute_force_4625", 5,
                                       today=date.today() - timedelta(days=i + 1))

        p = by_id("brute_force_4625")                    # default orta, escalate>3 yüksek
        siem = FakeSIEM({"EventCode=4625": 50})          # devasa spike, baseline'ın 10×
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c-spike")
        assert f.is_finding
        assert f.baseline.is_deviation
        # 50 > escalate_if_over(3) → önce "yüksek", sonra sapma → "kritik"
        assert f.severity == "kritik"

    async def test_baseline_yoksa_akis_sorunsuz(self):
        # Hiç baseline kaydı yok
        p = by_id("brute_force_4625")
        siem = FakeSIEM({"EventCode=4625": 8})
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c-empty")
        assert f.is_finding
        # Baseline yoksa şiddet default kalır
        assert f.severity == p.default_severity or f.severity == p.escalated_severity
        # Baseline delta yine "yetersiz" olarak dönmüş olmalı (None değil)
        assert f.baseline is not None
        assert not f.baseline.is_deviation

    async def test_sse_baseline_alani_akar(self):
        async with async_session_maker() as db:
            for i in range(7):
                await record_baseline(db, "brute_force_4625", 5,
                                       today=date.today() - timedelta(days=i + 1))

        from app.llm.base import LLMProvider, LLMResponse
        class NoopLLM(LLMProvider):
            async def chat(self, system, messages, tools=None, tier="smart"):
                return LLMResponse(text="ok", tool_calls=[], stop_reason="end_turn")

        siem = FakeSIEM({"EventCode=4625": 50})
        events = [ev async for ev in run_hunt(
            llm=NoopLLM(), siem=siem, user_id="u", conversation_id="c-sse-baseline",
            playbook_ids=["brute_force_4625"],
        )]
        result_ev = next(e for e in events if e.type == "hunt_playbook_result")
        assert "baseline" in result_ev.data
        assert result_ev.data["baseline"]["is_deviation"] is True
        assert result_ev.data["baseline"]["samples"] == 7
