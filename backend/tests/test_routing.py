"""Model routing (fast/smart tier) testleri (Faz3-Dilim 2)."""
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.config import settings
from app.core.orchestrator import _has_tool_results, run_agent
from app.llm.base import LLMProvider, LLMResponse, ToolCall
from app.llm.claude import ClaudeProvider
from app.llm.ollama_provider import OllamaProvider
from app.security.spl_guard import ParsedQuery
from app.siem.base import QueryProgress, QueryResult


# ===========================================================================
# Provider seviyesi — _select_model routing
# ===========================================================================

class TestClaudeRouting:
    def test_default_smart(self, monkeypatch):
        monkeypatch.setattr(settings, "anthropic_model", "sonnet-default")
        monkeypatch.setattr(settings, "anthropic_model_fast", "")
        monkeypatch.setattr(settings, "anthropic_model_smart", "")
        p = ClaudeProvider(client=SimpleNamespace())
        assert p._select_model("smart") == "sonnet-default"
        assert p._select_model("fast") == "sonnet-default"

    def test_fast_secilir_config_dolu_ise(self, monkeypatch):
        monkeypatch.setattr(settings, "anthropic_model", "sonnet")
        monkeypatch.setattr(settings, "anthropic_model_fast", "haiku")
        monkeypatch.setattr(settings, "anthropic_model_smart", "opus")
        p = ClaudeProvider(client=SimpleNamespace())
        assert p._select_model("fast") == "haiku"
        assert p._select_model("smart") == "opus"


class TestOllamaRouting:
    def test_fast_ollama_model_secilir(self, monkeypatch):
        monkeypatch.setattr(settings, "ollama_model", "llama3.1")
        monkeypatch.setattr(settings, "ollama_model_fast", "llama3.2:3b")
        monkeypatch.setattr(settings, "ollama_model_smart", "")
        p = OllamaProvider()
        assert p._select_model("fast") == "llama3.2:3b"
        assert p._select_model("smart") == "llama3.1"


class TestClaudeChatTierGecer:
    async def test_chat_tier_a_gore_dogru_modeli_kullanir(self, monkeypatch):
        monkeypatch.setattr(settings, "anthropic_model_fast", "haiku")
        monkeypatch.setattr(settings, "anthropic_model_smart", "opus")

        # Sahte AsyncAnthropic client — kullanılan modeli yakala
        fake = SimpleNamespace(messages=SimpleNamespace(create=AsyncMock(
            return_value=SimpleNamespace(content=[SimpleNamespace(type="text", text="ok")],
                                          stop_reason="end_turn"))))
        p = ClaudeProvider(client=fake, model="sonnet")
        await p.chat("s", [], tools=[], tier="fast")
        assert fake.messages.create.call_args.kwargs["model"] == "haiku"
        await p.chat("s", [], tools=[], tier="smart")
        assert fake.messages.create.call_args.kwargs["model"] == "opus"


# ===========================================================================
# Orchestrator seviyesi — tier akışı
# ===========================================================================

class TieredFakeLLM(LLMProvider):
    """Her chat çağrısında (tier) kaydeder — akış doğrulaması için."""
    def __init__(self, script):
        self.script = list(script)
        self.tiers: list[str] = []

    async def chat(self, system, messages, tools=None, tier="smart"):
        self.tiers.append(tier)
        return self.script.pop(0)


class FakeSIEM:
    name = "fake"; query_language = "SPL"
    def regex_guard(self, q):
        from app.security.spl_guard import check_query
        return check_query(q)

    async def parse_query(self, q): return ParsedQuery(commands=["search"])
    async def validate_query(self, q): return True, "OK"
    async def run_query(self, q, timeout=120):
        yield QueryProgress(state="RUNNING", scanned=1, message="")
        yield QueryResult(rows=[{"c": "1"}], total_count=1, fields=["c"])


class TestOrchestratorRouting:
    async def test_tool_use_turu_fast_final_smart(self, monkeypatch):
        monkeypatch.setattr(settings, "require_query_approval", False)
        monkeypatch.setattr(settings, "enable_smart_synthesis", True)
        llm = TieredFakeLLM([
            LLMResponse(text=None, tool_calls=[
                ToolCall(id="t1", name="run_siem_query",
                          arguments={"query": "index=main earliest=-1h", "purpose": "p"}),
            ], stop_reason="tool_use"),
            LLMResponse(text="hızlı özet", tool_calls=[], stop_reason="end_turn"),
            # Smart re-synthesis çağrısı — bu son cevap kullanıcıya döner
            LLMResponse(text="kaliteli MITRE + analiz", tool_calls=[], stop_reason="end_turn"),
        ])
        events = []
        async for ev in run_agent("soru", [], llm, FakeSIEM(),
                                    user_id="u", conversation_id="c-route"):
            events.append(ev)

        assert llm.tiers == ["fast", "fast", "smart"]
        # Kullanıcıya smart cevabı gitmiş olmalı
        answer = next(e for e in events if e.type == "answer").data["text"]
        assert answer == "kaliteli MITRE + analiz"

    async def test_smart_synthesis_kapaliyken_fast_cevap_kullanicaya_gider(self, monkeypatch):
        monkeypatch.setattr(settings, "require_query_approval", False)
        monkeypatch.setattr(settings, "enable_smart_synthesis", False)
        llm = TieredFakeLLM([
            LLMResponse(text=None, tool_calls=[
                ToolCall(id="t1", name="run_siem_query",
                          arguments={"query": "index=main earliest=-1h", "purpose": "p"}),
            ], stop_reason="tool_use"),
            LLMResponse(text="hızlı özet", tool_calls=[], stop_reason="end_turn"),
        ])
        events = [ev async for ev in run_agent("soru", [], llm, FakeSIEM(),
                                                  user_id="u", conversation_id="c-no-smart")]
        assert llm.tiers == ["fast", "fast"]
        assert next(e for e in events if e.type == "answer").data["text"] == "hızlı özet"

    async def test_tool_kullanilmadan_cevap_gelirse_smart_re_synthesis_skiplenir(self, monkeypatch):
        """Soru tool gerektirmediyse (model direkt cevapladıysa) smart tur açılmaz."""
        monkeypatch.setattr(settings, "require_query_approval", False)
        monkeypatch.setattr(settings, "enable_smart_synthesis", True)
        llm = TieredFakeLLM([
            LLMResponse(text="MITRE T1110 brute force demektir", tool_calls=[], stop_reason="end_turn"),
        ])
        events = [ev async for ev in run_agent("T1110 nedir?", [], llm, FakeSIEM(),
                                                  user_id="u", conversation_id="c-notool")]
        assert llm.tiers == ["fast"]                     # smart re-synthesis YOK
        assert "T1110" in next(e for e in events if e.type == "answer").data["text"]


class TestHelpers:
    def test_has_tool_results(self):
        assert not _has_tool_results([{"role": "user", "content": "s"}])
        assert not _has_tool_results([{"role": "assistant", "content": [
            {"type": "text", "text": "x"}]}])
        assert _has_tool_results([{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": "sonuç"}]}])
