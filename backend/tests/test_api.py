"""API katmanı testleri — SSE akışı, approve endpoint'i, yapılandırma hataları."""
import json

import httpx
import pytest

from sqlalchemy import select

from app.api.deps import get_llm, get_siem
from app.config import settings
from app.llm.base import LLMProvider, LLMResponse, ToolCall
from app.main import app
from app.security.spl_guard import ParsedQuery
from app.siem.base import QueryProgress, QueryResult


class FakeLLM(LLMProvider):
    def __init__(self, script):
        self.script = list(script)

    async def chat(self, system, messages, tools=None, tier="smart"):
        return self.script.pop(0)


class FakeSIEM:
    name = "fake"
    query_language = "SPL"

    def regex_guard(self, q):
        from app.security.spl_guard import check_query
        return check_query(q)

    async def parse_query(self, query):
        return ParsedQuery(commands=["search", "stats"])

    async def validate_query(self, query):
        return True, "OK"

    async def run_query(self, query, timeout=120):
        yield QueryProgress(state="RUNNING", scanned=42, message="42 event tarandı")
        yield QueryResult(rows=[{"src_ip": "1.2.3.4"}], total_count=1, fields=["src_ip"])


def sse_events(raw: str) -> list[tuple[str, dict]]:
    """Ham SSE gövdesini (event, data) çiftlerine ayrıştırır (CRLF toleranslı)."""
    events = []
    for chunk in raw.replace("\r\n", "\n").strip().split("\n\n"):
        ev_type, data = None, None
        for line in chunk.splitlines():
            if line.startswith("event: "):
                ev_type = line[7:]
            elif line.startswith("data: "):
                data = json.loads(line[6:])
        if ev_type:
            events.append((ev_type, data))
    return events


async def _make_user_and_token(client) -> dict:
    """Test kullanıcısı oluştur, JWT'yi header dict olarak döndür."""
    await client.post("/api/v1/auth/register",
                      json={"username": "tester", "password": "TesterPass1!"})
    r = await client.post("/api/v1/auth/login",
                          json={"username": "tester", "password": "TesterPass1!"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(settings, "require_query_approval", False)
    script = [
        LLMResponse(text="Bakıyorum.", tool_calls=[
            ToolCall(id="t1", name="run_siem_query",
                     arguments={"query": "index=main earliest=-1h | stats count",
                                "purpose": "sayım"}),
        ], stop_reason="tool_use"),
        LLMResponse(text="Analiz: sorun yok.", tool_calls=[], stop_reason="end_turn"),
    ]
    app.dependency_overrides[get_llm] = lambda: FakeLLM(script)
    app.dependency_overrides[get_siem] = lambda: FakeSIEM()
    transport = httpx.ASGITransport(app=app)
    yield httpx.AsyncClient(transport=transport, base_url="http://test")
    app.dependency_overrides.clear()


class TestAPI:
    async def test_health(self, client):
        async with client:
            r = await client.get("/health")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "ok"
        assert "X-Process-Time" in r.headers          # middleware çalışıyor

    async def test_ask_sse_akisi(self, client):
        async with client:
            h = await _make_user_and_token(client)
            r = await client.post("/api/v1/ask", headers=h, json={
                "question": "son 1 saatte kaç 4625 var?",
                "conversation_id": "conv-1",
            })
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")

        events = sse_events(r.text)
        types = [t for t, _ in events]
        assert "query_progress" in types
        assert types[-1] == "answer"
        answer = dict(events)["answer"]
        assert answer["text"] == "Analiz: sorun yok."

    async def test_gecmis_takip_sorusunda_tasinir(self, client):
        from app.storage.db import async_session_maker
        from app.storage.models import Conversation

        async with client:
            h = await _make_user_and_token(client)
            await client.post("/api/v1/ask", headers=h, json={
                "question": "ilk soru", "conversation_id": "conv-2",
            })

        async with async_session_maker() as s:
            conv = await s.get(Conversation, "conv-2")
            assert conv is not None
            assert conv.title == "ilk soru"
            hist = conv.messages
            assert hist[0] == {"role": "user", "content": "ilk soru"}
            assert hist[1]["role"] == "assistant"
            assert hist[1]["content"] == "Analiz: sorun yok."

    async def test_approve_endpointi(self, client):
        async with client:
            h = await _make_user_and_token(client)
            r = await client.post("/api/v1/approve", headers=h, json={
                "conversation_id": "conv-x", "approved": True,
            })
        assert r.status_code == 200
        assert r.json() == {"ok": True}

    async def test_gecersiz_istek_422(self, client):
        async with client:
            h = await _make_user_and_token(client)
            r = await client.post("/api/v1/ask", headers=h, json={"question": ""})
        assert r.status_code == 422


class TestUnconfigured:
    async def test_siem_yapilandirilmamis_503(self, monkeypatch):
        monkeypatch.setattr(settings, "splunk_base_url", "")
        import app.api.deps as deps
        monkeypatch.setattr(deps, "_siem", None)
        app.dependency_overrides[get_llm] = lambda: FakeLLM([])
        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
                h = await _make_user_and_token(c)
                r = await c.post("/api/v1/ask", headers=h, json={
                    "question": "test", "conversation_id": "c",
                })
            assert r.status_code == 503
            assert "SIEM" in r.json()["detail"]
        finally:
            app.dependency_overrides.clear()
