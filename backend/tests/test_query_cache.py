"""Sorgu sonucu cache ve rate limit testleri (Faz3-Dilim 1)."""
import time
from datetime import date, timedelta

import pytest

from app.core.query_cache import QueryResultCache
from app.core.rate_limit import RateLimiter, TooManyRequests
from app.siem.base import QueryResult


def _qr(rows: int = 1) -> QueryResult:
    return QueryResult(rows=[{"i": i} for i in range(rows)],
                        total_count=rows, fields=["i"])


class TestQueryResultCache:
    def test_ayni_konusma_ayni_spl_hit(self):
        c = QueryResultCache(ttl_seconds=60, max_per_conversation=10)
        c.put("c1", "index=main earliest=-1h | stats count", _qr(5))
        got = c.get("c1", "index=main earliest=-1h | stats count")
        assert got is not None
        assert got.total_count == 5

    def test_farkli_konusma_miss(self):
        c = QueryResultCache(ttl_seconds=60, max_per_conversation=10)
        c.put("c1", "index=main earliest=-1h", _qr(5))
        assert c.get("c2", "index=main earliest=-1h") is None

    def test_normalizasyon_bosluk_ve_buyukluk(self):
        c = QueryResultCache(ttl_seconds=60, max_per_conversation=10)
        c.put("c1", "index=main  earliest=-1h", _qr(5))
        # Farklı boşluk + büyük harf → aynı cache anahtarı
        got = c.get("c1", "INDEX=main earliest=-1h")
        assert got is not None

    def test_ttl_dolunca_miss(self):
        c = QueryResultCache(ttl_seconds=0, max_per_conversation=10)
        c.put("c1", "index=main", _qr(1))
        time.sleep(0.01)
        assert c.get("c1", "index=main") is None

    def test_lru_konusma_tavani(self):
        c = QueryResultCache(ttl_seconds=60, max_per_conversation=2)
        c.put("c1", "q1", _qr(1))
        c.put("c1", "q2", _qr(2))
        c.put("c1", "q3", _qr(3))                        # q1 düşer
        assert c.get("c1", "q1") is None
        assert c.get("c1", "q2") is not None
        assert c.get("c1", "q3") is not None

    def test_clear_ve_size(self):
        c = QueryResultCache()
        c.put("c1", "q", _qr(1))
        assert c.size() == 1
        c.clear()
        assert c.size() == 0


class TestRateLimiter:
    def test_limit_yoksa_gecer(self):
        r = RateLimiter(daily_limit=0)
        for _ in range(1000):
            r.check_and_increment("u1")               # her zaman geçer

    def test_limit_asimi_TooManyRequests(self):
        r = RateLimiter(daily_limit=3)
        for _ in range(3):
            r.check_and_increment("u1")
        with pytest.raises(TooManyRequests, match="Günlük soru limiti"):
            r.check_and_increment("u1")

    def test_farkli_kullanici_ayri_sayilir(self):
        r = RateLimiter(daily_limit=2)
        r.check_and_increment("alice")
        r.check_and_increment("alice")
        # alice tükendi ama bob taze
        r.check_and_increment("bob")
        assert r.current("alice") == 2
        assert r.current("bob") == 1

    def test_gun_degisince_sayac_resetlenir(self):
        r = RateLimiter(daily_limit=1)
        r.check_and_increment("u1")
        # Sayacı dünmüş gibi manipüle et
        r._store["u1"].day = date.today() - timedelta(days=1)
        r.check_and_increment("u1")                   # yeni gün → hata YOK
        assert r.current("u1") == 1


# ===========================================================================
# End-to-end: cache ve rate limit orchestrator/endpoint entegrasyonu
# ===========================================================================

class TestEndToEnd:
    async def test_ikinci_ayni_sorgu_siem_e_gitmez(self, monkeypatch):
        """Orchestrator seviyesinde cache — aynı SPL ikinci turda Splunk'a gitmez."""
        from app.core.orchestrator import run_agent
        from app.core.query_cache import get_cache
        from app.llm.base import LLMProvider, LLMResponse, ToolCall
        from app.security.spl_guard import ParsedQuery
        from app.siem.base import QueryProgress
        from app.config import settings

        monkeypatch.setattr(settings, "require_query_approval", False)
        get_cache().clear()

        SPL = "index=main EventCode=4625 earliest=-1h | stats count"

        class FakeLLM(LLMProvider):
            def __init__(self):
                self.script = [
                    LLMResponse(text=None, tool_calls=[
                        ToolCall(id="t1", name="run_siem_query",
                                 arguments={"query": SPL, "purpose": "p"}),
                    ], stop_reason="tool_use"),
                    LLMResponse(text="ilk", tool_calls=[], stop_reason="end_turn"),
                    LLMResponse(text=None, tool_calls=[
                        ToolCall(id="t2", name="run_siem_query",
                                 arguments={"query": SPL, "purpose": "p"}),
                    ], stop_reason="tool_use"),
                    LLMResponse(text="ikinci", tool_calls=[], stop_reason="end_turn"),
                ]

            async def chat(self, system, messages, tools=None, tier="smart"):
                return self.script.pop(0)

        class FakeSIEM:
            name = "fake"; query_language = "SPL"
            def __init__(self): self.calls = 0
            def regex_guard(self, q):
                from app.security.spl_guard import check_query
                return check_query(q)
            async def parse_query(self, q): return ParsedQuery(commands=["search", "stats"])
            async def validate_query(self, q): return True, "OK"
            async def run_query(self, q, timeout=120):
                self.calls += 1
                yield QueryProgress(state="RUNNING", scanned=1, message="")
                yield QueryResult(rows=[{"count": "42"}], total_count=1, fields=["count"])

        llm, siem = FakeLLM(), FakeSIEM()
        kw = dict(user_id="u", conversation_id="conv-cache", llm=llm, siem=siem)

        events1 = [ev async for ev in run_agent("soru 1", [], **kw)]
        events2 = [ev async for ev in run_agent("soru 2", [], **kw)]

        assert siem.calls == 1                          # ikinci tur SIEM'e gitmedi
        assert any(e.type == "query_progress" and e.data.get("state") == "CACHED"
                   for e in events2)

    async def test_limit_asimi_429(self, monkeypatch):
        """/api/v1/ask günlük limit aşımında 429 döner."""
        import httpx
        from app.api.deps import get_llm, get_siem
        from app.core.rate_limit import get_limiter
        from app.llm.base import LLMProvider, LLMResponse
        from app.main import app

        monkeypatch.setattr("app.core.rate_limit.get_limiter",
                            lambda: get_limiter())
        get_limiter().reset()
        get_limiter().daily_limit = 2

        class NoOpLLM(LLMProvider):
            async def chat(self, system, messages, tools=None, tier="smart"):
                return LLMResponse(text="ok", tool_calls=[], stop_reason="end_turn")

        class DummySIEM:
            name = "d"; query_language = "SPL"
        app.dependency_overrides[get_llm] = lambda: NoOpLLM()
        app.dependency_overrides[get_siem] = lambda: DummySIEM()
        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
                await c.post("/api/v1/auth/register",
                             json={"username": "quota", "password": "TesterPass1!"})
                r = await c.post("/api/v1/auth/login",
                                 json={"username": "quota", "password": "TesterPass1!"})
                h = {"Authorization": f"Bearer {r.json()['access_token']}"}

                # İlk 2 → 200 (SSE, gövde önemli değil)
                for i in range(2):
                    r = await c.post("/api/v1/ask", headers=h,
                                     json={"question": f"q{i}", "conversation_id": f"c{i}"})
                    assert r.status_code == 200

                # 3. → 429
                r = await c.post("/api/v1/ask", headers=h,
                                 json={"question": "q3", "conversation_id": "c3"})
                assert r.status_code == 429
                assert "Günlük" in r.json()["detail"]
        finally:
            app.dependency_overrides.clear()
            get_limiter().daily_limit = 0
            get_limiter().reset()
