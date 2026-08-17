"""SplunkAdapter.parse_query fallback + Hunt hepsi-fail koruması testleri.

Gerçek dünyada gördüğümüz iki bug'a karşı:
1. Splunk parser 200 döndürüyor ama beklenen key şemasında komut yok → eskiden
   ValueError, şimdi client-side pipe-split fallback.
2. Tüm playbook'lar guard(AST) ile fail edince LLM'in "hepsi temiz" sahte
   brifing yazması engelleniyor — kullanıcıya net "sistem çalıştırılamadı"
   uyarısı.
"""
import httpx
import pytest

from app.hunting.scanner import run_hunt
from app.llm.base import LLMProvider, LLMResponse
from app.security.spl_guard import ParsedQuery
from app.siem.base import QueryProgress, QueryResult
from app.siem.splunk import SplunkAdapter


# ===========================================================================
# parse_query fallback — parser 200 dönüyor ama key şeması farklı
# ===========================================================================

class _StubTransport:
    """Splunk parser'ı belirli response ile mocklayan httpx transport."""
    def __init__(self, parser_json: dict):
        self.parser_json = parser_json
        self.calls = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        return httpx.Response(200, json=self.parser_json)


def _make_adapter(parser_json: dict) -> SplunkAdapter:
    transport = _StubTransport(parser_json)
    client = httpx.AsyncClient(transport=httpx.MockTransport(transport),
                                base_url="https://s.test:8089")
    return SplunkAdapter("https://s.test:8089", token="t", client=client)


class TestParseQueryFallback:
    async def test_yeni_surum_commands_list_okunur(self):
        adp = _make_adapter({
            "entry": [{"content": {"commands": ["search", "stats"]}}]
        })
        parsed = await adp.parse_query("index=main earliest=-1h | stats count")
        assert parsed.commands == ["search", "stats"]

    async def test_eski_surum_command_tekli_okunur(self):
        adp = _make_adapter({
            "entry": [{"content": {"command": "search"}}]
        })
        parsed = await adp.parse_query("index=main earliest=-1h")
        assert parsed.commands == ["search"]

    async def test_beklenmeyen_sema_client_split_fallback(self):
        """Splunk 200 döndürdü AMA content.command/commands YOK — gerçek dünya
        senaryosu. Eskiden ValueError, şimdi client-side split.
        """
        adp = _make_adapter({
            "entry": [{"content": {"search": "search index=main | stats count"}}]
        })
        parsed = await adp.parse_query(
            "index=main earliest=-1d | stats count by src_ip"
        )
        # Client-side split "search" (implicit) + "stats" veya sadece pipe segments
        # index=main earliest=-1d ⇒ ilk segment "index=main"
        assert len(parsed.commands) >= 2
        assert "stats" in parsed.commands

    async def test_bos_entry_client_split_fallback(self):
        adp = _make_adapter({"entry": []})
        parsed = await adp.parse_query("index=main earliest=-1h | stats count")
        assert "stats" in parsed.commands

    async def test_hem_parser_bos_hem_query_bos_valueerror(self):
        adp = _make_adapter({"entry": []})
        with pytest.raises(ValueError):
            await adp.parse_query("")


# ===========================================================================
# Hunt scanner: tüm playbook'lar guard-fail ise LLM'e sahte brifing yazdırma
# ===========================================================================

class ParserErrorSIEM:
    """Tüm sorgularda parse_query ValueError fırlatan SIEM — bugünkü Splunk
    bug'ının simülasyonu."""
    name = "fake"; query_language = "SPL"

    def regex_guard(self, q):
        from app.security.spl_guard import check_query
        return check_query(q)

    async def parse_query(self, q):
        raise ValueError("parser cevabından komut çıkarılamadı")

    async def validate_query(self, q): return True, "OK"

    async def run_query(self, q, timeout=120):
        # Buraya gelmemesi gerekir — guard fail ederse
        yield QueryProgress(state="RUNNING", scanned=0, message="")
        yield QueryResult(rows=[], total_count=0, fields=[])


class BuggyLLM(LLMProvider):
    """Sahte 'hepsi temiz' cevabı üreten LLM — bunun ÜRETİLMEMESİ lazım."""
    def __init__(self):
        self.called = False

    async def chat(self, system, messages, tools=None, tier="smart"):
        self.called = True
        return LLMResponse(text="Hepsi temiz, güvendesin.",
                            tool_calls=[], stop_reason="end_turn")


class TestHuntAllFailedProtection:
    async def test_tum_playbooklar_fail_edince_sahte_brifing_yazilmaz(self):
        siem = ParserErrorSIEM()
        llm = BuggyLLM()
        events = [ev async for ev in run_hunt(
            llm=llm, siem=siem, user_id="u", conversation_id="c-all-fail",
            playbook_ids=["brute_force_4625", "kerberoasting_4769_rc4"],
        )]

        # LLM'e CHAT çağrısı yapılmamış olmalı — "hepsi temiz" halüsinasyonu YOK
        assert not llm.called, "LLM'e chat çağrılmamalıydı — sahte brifing riski"

        # Cevap açıkça "çalıştırılamadı" uyarısı içermeli
        answer_ev = next(e for e in events if e.type == "answer")
        assert "ÇALIŞTIRILAMADI" in answer_ev.data["text"]
        assert "GERÇEK BULGU DEĞİL" in answer_ev.data["text"]
        # Playbook adları hataya eşlik etmeli
        assert "brute_force_4625" in answer_ev.data["text"]

        # hunt_report_start event'inde all_failed flag
        rs = next(e for e in events if e.type == "hunt_report_start")
        assert rs.data.get("all_failed") is True
        assert rs.data.get("findings_count") == 0

    async def test_kisman_fail_kabul_edilir_LLM_calisir(self):
        """Playbook'ların bazısı hatalı, bazısı başarılı ise LLM yine
        konsolide brifing yazar (gerçek bulgular var)."""

        class PartialSIEM:
            name = "fake"; query_language = "SPL"
            def regex_guard(self, q):
                from app.security.spl_guard import check_query
                return check_query(q)
            async def parse_query(self, q):
                # Sadece kerberoasting sorgusunda hata; diğerleri geçer
                if "4769" in q:
                    raise ValueError("parse fail")
                return ParsedQuery(commands=["search", "stats"])
            async def validate_query(self, q): return True, "OK"
            async def run_query(self, q, timeout=120):
                yield QueryProgress(state="RUNNING", scanned=0, message="")
                yield QueryResult(rows=[{"c": 1}], total_count=1, fields=["c"])

        class OkLLM(LLMProvider):
            def __init__(self): self.called = False
            async def chat(self, system, messages, tools=None, tier="smart"):
                self.called = True
                return LLMResponse(text="Kısmi brifing.", tool_calls=[],
                                    stop_reason="end_turn")

        llm = OkLLM()
        events = [ev async for ev in run_hunt(
            llm=llm, siem=PartialSIEM(), user_id="u",
            conversation_id="c-partial",
            playbook_ids=["brute_force_4625", "kerberoasting_4769_rc4"],
        )]
        assert llm.called, "En az bir başarılı playbook var → LLM çağrılmalı"
        assert "ÇALIŞTIRILAMADI" not in \
            next(e for e in events if e.type == "answer").data["text"]
