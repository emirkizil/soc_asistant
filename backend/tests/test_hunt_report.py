"""Hunt rapor export testleri (Faz4-Dilim 3)."""
from datetime import datetime

import httpx
import pytest
from sqlalchemy import select

from app.api.deps import get_llm, get_siem
from app.config import settings
from app.hunting.report import build_markdown_report
from app.hunting.scanner import run_hunt
from app.llm.base import LLMProvider, LLMResponse
from app.main import app
from app.security.spl_guard import ParsedQuery
from app.siem.base import QueryProgress, QueryResult
from app.storage.db import async_session_maker
from app.storage.models import HuntReport


# ===========================================================================
# build_markdown_report — formatter unit testleri
# ===========================================================================

class TestMarkdownReport:
    def test_bulgu_yoksa_temiz_rapor(self):
        md = build_markdown_report(
            findings=[{"playbook_id": "p1", "playbook_name": "Playbook 1",
                        "mitre": ["T1110"], "row_count": 0, "severity": "orta",
                        "is_finding": False, "spl": "index=main earliest=-1h"}],
            report_text="Hiçbir şey bulunamadı.",
            conversation_id="c1",
        )
        assert "# AI SOC Assistant" in md
        assert "0 bulgu" in md
        assert "✅ Playbook 1" in md              # temiz ikonu
        assert "Hiçbir şey bulunamadı." in md

    def test_bulgu_varsa_severity_ve_mitre_link(self):
        md = build_markdown_report(
            findings=[{"playbook_id": "kb", "playbook_name": "Kerberoasting",
                        "mitre": ["T1558.003"], "row_count": 8, "severity": "kritik",
                        "is_finding": True, "spl": "index=main EventCode=4769 earliest=-24h",
                        "sample": [{"account": "svc-sql", "count": 8}]}],
            report_text="Kritik: 1 kerberoasting", conversation_id="c-kb",
        )
        assert "🚨 Kerberoasting" in md          # bulgu ikonu
        assert "🔴" in md and "kritik" in md.lower()   # severity badge (upper Türkçe I quirk'ini kabullen)
        # MITRE link doğru üretilmiş
        assert "[T1558.003](https://attack.mitre.org/techniques/T1558/003/)" in md
        # SPL kod bloğu
        assert "```spl" in md
        assert "EventCode=4769" in md
        # Örnek satır tablosu
        assert "| account | count |" in md
        assert "svc-sql" in md

    def test_baseline_delta_gozlenir(self):
        md = build_markdown_report(
            findings=[{"playbook_id": "bf", "playbook_name": "Brute Force",
                        "mitre": ["T1110"], "row_count": 50, "severity": "kritik",
                        "is_finding": True, "spl": "index=main EventCode=4625 earliest=-1h",
                        "baseline": {"avg": 5.0, "samples": 7,
                                       "delta_pct": 1000.0, "is_deviation": True}}],
            report_text="", conversation_id="c-bl",
        )
        assert "BASELINE'DAN SAPMA" in md
        assert "%1000" in md or "1000.0" in md

    def test_hatali_playbook_error_gorunur(self):
        md = build_markdown_report(
            findings=[{"playbook_id": "err", "playbook_name": "Hatalı",
                        "mitre": ["T1078"], "row_count": 0, "severity": "orta",
                        "is_finding": False, "spl": "index=main earliest=-1h",
                        "error": "siem: connection timeout"}],
            report_text="", conversation_id="c-err",
        )
        assert "⚠️ Hatalı" in md
        assert "connection timeout" in md

    def test_bulgular_siddet_sirasiyla_dizilir(self):
        findings = [
            {"playbook_id": "a", "playbook_name": "A", "mitre": [],
              "row_count": 1, "severity": "düşük", "is_finding": True, "spl": "x"},
            {"playbook_id": "b", "playbook_name": "B", "mitre": [],
              "row_count": 1, "severity": "kritik", "is_finding": True, "spl": "x"},
            {"playbook_id": "c", "playbook_name": "C", "mitre": [],
              "row_count": 1, "severity": "yüksek", "is_finding": True, "spl": "x"},
        ]
        md = build_markdown_report(findings, "", "c-order")
        # Kritik, yüksek, düşük sırasında geçmeli
        pos_a = md.find("### 🚨 A")
        pos_b = md.find("### 🚨 B")
        pos_c = md.find("### 🚨 C")
        assert pos_b < pos_c < pos_a

    def test_pipe_karakteri_escape_edilir(self):
        # Tablo hücresinde | olursa Markdown tablosu bozulur
        md = build_markdown_report(
            findings=[{"playbook_id": "p", "playbook_name": "P", "mitre": [],
                        "row_count": 1, "severity": "orta", "is_finding": True,
                        "spl": "x", "sample": [{"raw": "a|b|c"}]}],
            report_text="", conversation_id="c-pipe",
        )
        assert "a\\|b\\|c" in md


# ===========================================================================
# Scanner hunt bittikten sonra HuntReport DB'ye yazar
# ===========================================================================

class FakeSIEM:
    name = "fake"; query_language = "SPL"
    def __init__(self, n: int = 8): self.n = n
    def regex_guard(self, q):
        from app.security.spl_guard import check_query
        return check_query(q)

    async def parse_query(self, q): return ParsedQuery(commands=["search"])
    async def validate_query(self, q): return True, "OK"
    async def run_query(self, q, timeout=120):
        yield QueryProgress(state="RUNNING", scanned=1, message="")
        yield QueryResult(rows=[{"c": i} for i in range(self.n)],
                          total_count=self.n, fields=["c"])


class NoopLLM(LLMProvider):
    async def chat(self, system, messages, tools=None, tier="smart"):
        return LLMResponse(text="Konsolide brifing.", tool_calls=[], stop_reason="end_turn")


class TestHuntReportPersist:
    async def test_hunt_bittiginde_report_db_ye_yazilir(self):
        siem = FakeSIEM(n=5)
        events = [ev async for ev in run_hunt(
            llm=NoopLLM(), siem=siem, user_id="u1", conversation_id="c-persist",
            playbook_ids=["brute_force_4625"],
        )]
        # answer event geldi
        assert any(e.type == "answer" for e in events)

        async with async_session_maker() as db:
            rows = list((await db.execute(
                select(HuntReport).where(HuntReport.conversation_id == "c-persist")
            )).scalars())
        assert len(rows) == 1
        r = rows[0]
        assert r.user_id == "u1"
        assert len(r.findings) == 1
        assert r.findings[0]["playbook_id"] == "brute_force_4625"
        # Markdown rapor da hazır
        assert "AI SOC Assistant" in r.report_markdown
        assert "Konsolide brifing." in r.report_markdown


# ===========================================================================
# API endpoint'leri — Markdown indirme + JSON
# ===========================================================================

async def _login(client) -> dict:
    await client.post("/api/v1/auth/register",
                      json={"username": "reporter", "password": "TesterPass1!"})
    r = await client.post("/api/v1/auth/login",
                          json={"username": "reporter", "password": "TesterPass1!"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


class TestReportEndpoints:
    async def test_report_yoksa_404(self):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            h = await _login(c)
            r = await c.get("/api/v1/hunt/olmayan-conv/report.md", headers=h)
            assert r.status_code == 404
            r2 = await c.get("/api/v1/hunt/olmayan-conv/report", headers=h)
            assert r2.status_code == 404

    async def test_report_md_indirilir(self, monkeypatch):
        monkeypatch.setattr(settings, "require_query_approval", False)
        app.dependency_overrides[get_llm] = lambda: NoopLLM()
        app.dependency_overrides[get_siem] = lambda: FakeSIEM(n=7)
        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
                h = await _login(c)
                # Bir hunt koştur
                r = await c.post("/api/v1/hunt", headers=h, json={
                    "conversation_id": "c-md",
                    "playbook_ids": ["brute_force_4625"],
                })
                assert r.status_code == 200
                # Sonra Markdown indir
                r = await c.get("/api/v1/hunt/c-md/report.md", headers=h)
                assert r.status_code == 200
                assert r.headers["content-type"].startswith("text/markdown")
                assert "attachment" in r.headers["content-disposition"]
                assert "soc-hunt-report" in r.headers["content-disposition"]
                assert "AI SOC Assistant" in r.text
                assert "Brute Force" in r.text or "brute_force_4625" in r.text
        finally:
            app.dependency_overrides.clear()

    async def test_report_json_findings_doner(self, monkeypatch):
        monkeypatch.setattr(settings, "require_query_approval", False)
        app.dependency_overrides[get_llm] = lambda: NoopLLM()
        app.dependency_overrides[get_siem] = lambda: FakeSIEM(n=3)
        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
                h = await _login(c)
                await c.post("/api/v1/hunt", headers=h, json={
                    "conversation_id": "c-json",
                    "playbook_ids": ["brute_force_4625", "kerberoasting_4769_rc4"],
                })
                r = await c.get("/api/v1/hunt/c-json/report", headers=h)
                assert r.status_code == 200
                body = r.json()
                assert body["conversation_id"] == "c-json"
                assert len(body["findings"]) == 2
                ids = {f["playbook_id"] for f in body["findings"]}
                assert ids == {"brute_force_4625", "kerberoasting_4769_rc4"}
                assert body["has_markdown"] is True
        finally:
            app.dependency_overrides.clear()

    async def test_baska_kullanicinin_raporunu_goremez(self, monkeypatch):
        """user_id filtresi — Alice'in raporunu Bob göremez."""
        monkeypatch.setattr(settings, "require_query_approval", False)
        app.dependency_overrides[get_llm] = lambda: NoopLLM()
        app.dependency_overrides[get_siem] = lambda: FakeSIEM(n=5)
        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
                # Alice
                await c.post("/api/v1/auth/register",
                              json={"username": "alice", "password": "TesterPass1!"})
                ra = await c.post("/api/v1/auth/login",
                                    json={"username": "alice", "password": "TesterPass1!"})
                ha = {"Authorization": f"Bearer {ra.json()['access_token']}"}
                await c.post("/api/v1/hunt", headers=ha, json={
                    "conversation_id": "c-alice", "playbook_ids": ["brute_force_4625"],
                })
                # Bob
                await c.post("/api/v1/auth/register",
                              json={"username": "bob", "password": "TesterPass1!"})
                rb = await c.post("/api/v1/auth/login",
                                    json={"username": "bob", "password": "TesterPass1!"})
                hb = {"Authorization": f"Bearer {rb.json()['access_token']}"}
                r = await c.get("/api/v1/hunt/c-alice/report.md", headers=hb)
                assert r.status_code == 404      # bob göremez
        finally:
            app.dependency_overrides.clear()
