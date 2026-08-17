"""SplunkAdapter, schema discovery, ClaudeProvider ve summarizer testleri.

SplunkAdapter testleri httpx.MockTransport ile sahte bir Splunk REST API'sine
karşı koşar — gerçek ağ trafiği yoktur. ClaudeProvider testleri sahte bir
AsyncAnthropic istemcisi enjekte eder — gerçek API çağrısı yapılmaz.
"""
import json
import time
from types import SimpleNamespace

import httpx
import pytest

import app.siem.schema_discovery as schema_discovery
import app.siem.splunk as splunk_mod
from app.llm.claude import ClaudeProvider
from app.siem.base import QueryProgress, QueryResult, SchemaInfo
from app.siem.schema_discovery import get_cached_schema, refresh_schema_cache
from app.siem.splunk import SplunkAdapter
from app.summarizer import summarize_result


# ===========================================================================
# Sahte Splunk REST API'si (httpx.MockTransport)
# ===========================================================================

class FakeSplunkAPI:
    """MockTransport handler: server/info, parser, search/jobs uçları."""

    def __init__(self):
        self.parser_commands = ["search", "stats"]
        self.parser_status = 200
        self.job_states = ["RUNNING", "DONE"]   # sırayla dönen dispatchState'ler
        self._poll_count = 0
        self.results = {"results": [{"src_ip": "1.2.3.4", "count": "5"}],
                        "fields": [{"name": "src_ip"}, {"name": "count"}]}
        self.last_search: str | None = None
        self.cancelled = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/services/server/info":
            return httpx.Response(200, json={"generator": {"version": "9.0"}})

        if path == "/services/search/parser":
            if self.parser_status != 200:
                return httpx.Response(
                    self.parser_status,
                    json={"messages": [{"text": "Sözdizimi hatası: bilinmeyen komut"}]},
                )
            entries = [{"name": f"{c} ...", "content": {"command": c}}
                       for c in self.parser_commands]
            return httpx.Response(200, json={"entry": entries})

        if path == "/services/search/jobs" and request.method == "POST":
            self.last_search = request.content.decode()
            return httpx.Response(201, json={"sid": "sid123"})

        if path == "/services/search/jobs/sid123":
            state = self.job_states[min(self._poll_count, len(self.job_states) - 1)]
            self._poll_count += 1
            return httpx.Response(200, json={
                "entry": [{"content": {"dispatchState": state, "scanCount": 1000}}]
            })

        if path == "/services/search/jobs/sid123/control":
            self.cancelled = True
            return httpx.Response(200, json={})

        if path == "/services/search/jobs/sid123/results":
            return httpx.Response(200, json=self.results)

        return httpx.Response(404, json={})


@pytest.fixture
def fake_api():
    return FakeSplunkAPI()


@pytest.fixture
def adapter(fake_api, monkeypatch):
    monkeypatch.setattr(splunk_mod, "POLL_INTERVAL", 0.01)   # testleri hızlandır
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(fake_api.handler),
        base_url="https://splunk.test:8089",
    )
    return SplunkAdapter("https://splunk.test:8089", token="t", client=client)


# ===========================================================================
# SplunkAdapter
# ===========================================================================

class TestSplunkAdapter:
    async def test_connection_basarili(self, adapter):
        assert await adapter.test_connection() is True

    async def test_validate_query_gecerli(self, adapter):
        ok, msg = await adapter.validate_query("index=main earliest=-1h")
        assert ok and msg == "OK"

    async def test_validate_query_hatali_mesaj_doner(self, adapter, fake_api):
        fake_api.parser_status = 400
        ok, msg = await adapter.validate_query("index=main | bozukkomut")
        assert not ok
        assert "Sözdizimi" in msg

    async def test_parse_query_komutlari_cikarir(self, adapter, fake_api):
        # Makro genişletilmiş hâlde döner: parser "delete"i açığa çıkarır
        fake_api.parser_commands = ["search", "delete"]
        parsed = await adapter.parse_query("index=main `kotu_makro`")
        assert parsed.commands == ["search", "delete"]

    async def test_parse_query_bos_cevapta_client_split_fallback(self, adapter, fake_api):
        """Parser 200 döndü ama komut listesi çıkaramadıysa client-side
        pipe-split fallback devreye girer (gerçek Splunk sürüm uyumsuzluğu)."""
        fake_api.parser_commands = []
        parsed = await adapter.parse_query("index=main earliest=-1h | stats count")
        assert "stats" in parsed.commands            # fallback komutları çıkardı

    async def test_parse_query_http_hatasi_exception(self, adapter, fake_api):
        fake_api.parser_status = 500
        with pytest.raises(httpx.HTTPStatusError):
            await adapter.parse_query("index=main")

    async def test_run_query_progress_sonra_sonuc(self, adapter):
        items = [item async for item in adapter.run_query("index=main earliest=-1h")]
        progresses = [i for i in items if isinstance(i, QueryProgress)]
        results = [i for i in items if isinstance(i, QueryResult)]
        assert [p.state for p in progresses] == ["RUNNING", "DONE"]
        assert len(results) == 1
        assert results[0].rows == [{"src_ip": "1.2.3.4", "count": "5"}]
        assert results[0].fields == ["src_ip", "count"]

    async def test_run_query_search_prefixi_eklenir(self, adapter, fake_api):
        async for _ in adapter.run_query("index=main earliest=-1h"):
            pass
        assert "search+index%3Dmain" in fake_api.last_search

    async def test_run_query_pipe_ile_baslarsa_prefix_eklenmez(self, adapter, fake_api):
        async for _ in adapter.run_query("| metadata type=hosts"):
            pass
        assert not fake_api.last_search.startswith("search=search+search")
        assert "%7C+metadata" in fake_api.last_search   # "| metadata" url-encoded

    async def test_run_query_failed_job_exception(self, adapter, fake_api):
        fake_api.job_states = ["FAILED"]
        with pytest.raises(RuntimeError, match="FAILED"):
            async for _ in adapter.run_query("index=main earliest=-1h"):
                pass

    async def test_run_query_timeout_jobu_iptal_eder(self, adapter, fake_api):
        fake_api.job_states = ["RUNNING"]   # hiç bitmiyor
        with pytest.raises(TimeoutError):
            async for _ in adapter.run_query("index=main earliest=-1h", timeout=0):
                pass
        assert fake_api.cancelled   # kaynak bırakılmadı, cancel gönderildi


# ===========================================================================
# Schema discovery + cache
# ===========================================================================

class FakeDiscoveryAdapter:
    """run_query'si sorguya göre sabit sonuç döndüren sahte adapter."""

    def __init__(self, fail_key: str | None = None):
        self.fail_key = fail_key

    async def run_query(self, query: str, timeout: int = 60):
        if self.fail_key and self.fail_key in query:
            raise RuntimeError("keşif sorgusu patladı")
        if "eventcount" in query:
            yield QueryResult(rows=[{"index": "main"}, {"index": "winlog"}],
                              total_count=2, fields=["index"])
        elif "type=sourcetypes" in query:
            yield QueryResult(rows=[{"sourcetype": "XmlWinEventLog"}],
                              total_count=1, fields=["sourcetype"])
        elif "type=hosts" in query:
            yield QueryResult(rows=[{"host": "DC01"}], total_count=1, fields=["host"])
        else:  # fieldsummary
            yield QueryResult(rows=[{"field": "EventCode"}], total_count=1,
                              fields=["field"])


@pytest.fixture
def cache_path(tmp_path, monkeypatch):
    path = tmp_path / "schema_cache.json"
    monkeypatch.setattr(schema_discovery, "CACHE_PATH", path)
    return path


class TestSchemaDiscovery:
    async def test_refresh_cache_yazar_ve_schema_doner(self, cache_path):
        schema = await refresh_schema_cache(FakeDiscoveryAdapter())
        assert schema.indexes == ["main", "winlog"]
        assert schema.hosts == ["DC01"]
        assert cache_path.exists()

    async def test_cache_roundtrip(self, cache_path):
        await refresh_schema_cache(FakeDiscoveryAdapter())
        cached = get_cached_schema()
        assert isinstance(cached, SchemaInfo)
        assert cached.indexes == ["main", "winlog"]
        assert cached.common_fields["XmlWinEventLog"] == ["EventCode"]

    async def test_tek_sorgu_hatasi_kesfi_dusurmez(self, cache_path):
        schema = await refresh_schema_cache(FakeDiscoveryAdapter(fail_key="metadata"))
        assert schema.indexes == ["main", "winlog"]   # diğerleri sağlam
        assert schema.hosts == []                     # patlayan sorgu boş döndü

    def test_cache_yoksa_none(self, cache_path):
        assert get_cached_schema() is None

    async def test_ttl_dolmus_cache_none(self, cache_path):
        await refresh_schema_cache(FakeDiscoveryAdapter())
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        data["ts"] = time.time() - schema_discovery.CACHE_TTL - 1
        cache_path.write_text(json.dumps(data), encoding="utf-8")
        assert get_cached_schema() is None


# ===========================================================================
# ClaudeProvider (sahte Anthropic istemcisi ile)
# ===========================================================================

def _block(**kw):
    return SimpleNamespace(**kw)


class FakeAnthropicClient:
    def __init__(self, content=None, stop_reason="end_turn"):
        self._content = content or [_block(type="text", text="Merhaba")]
        self._stop_reason = stop_reason
        self.last_kwargs: dict | None = None
        self.messages = SimpleNamespace(create=self._create)

    async def _create(self, **kwargs):
        self.last_kwargs = kwargs
        return SimpleNamespace(content=self._content, stop_reason=self._stop_reason)


SIEM_TOOLS_ORNEK = [
    {"name": "run_siem_query", "description": "sorgu", "input_schema": {}},
    {"name": "lookup_mitre_technique", "description": "mitre", "input_schema": {}},
]


class TestClaudeProvider:
    async def test_text_cevabi_parse_edilir(self):
        fake = FakeAnthropicClient()
        resp = await ClaudeProvider(client=fake, model="m").chat("sys", [])
        assert resp.text == "Merhaba"
        assert resp.tool_calls == []
        assert resp.stop_reason == "end_turn"

    async def test_tool_use_cevabi_parse_edilir(self):
        fake = FakeAnthropicClient(
            content=[
                _block(type="text", text="Bakayım."),
                _block(type="tool_use", id="tu1", name="run_siem_query",
                       input={"query": "index=main earliest=-1h", "purpose": "test"}),
            ],
            stop_reason="tool_use",
        )
        resp = await ClaudeProvider(client=fake, model="m").chat(
            "sys", [], tools=SIEM_TOOLS_ORNEK
        )
        assert resp.stop_reason == "tool_use"
        assert len(resp.tool_calls) == 1
        assert resp.tool_calls[0].name == "run_siem_query"
        assert resp.tool_calls[0].arguments["query"] == "index=main earliest=-1h"

    async def test_prompt_caching_isaretleri(self):
        fake = FakeAnthropicClient()
        await ClaudeProvider(client=fake, model="m").chat(
            "sistem prompt", [], tools=SIEM_TOOLS_ORNEK
        )
        kw = fake.last_kwargs
        # Sistem bloğunda cache breakpoint'i (tools + system birlikte cache'lenir)
        assert kw["system"][0]["cache_control"] == {"type": "ephemeral"}
        assert kw["system"][0]["text"] == "sistem prompt"
        # Yalnızca SON tool'da breakpoint
        assert "cache_control" not in kw["tools"][0]
        assert kw["tools"][-1]["cache_control"] == {"type": "ephemeral"}

    async def test_paylasilan_tool_sabiti_mutate_edilmez(self):
        fake = FakeAnthropicClient()
        await ClaudeProvider(client=fake, model="m").chat("s", [], tools=SIEM_TOOLS_ORNEK)
        assert "cache_control" not in SIEM_TOOLS_ORNEK[-1]

    async def test_tools_yoksa_bos_liste(self):
        fake = FakeAnthropicClient()
        await ClaudeProvider(client=fake, model="m").chat("s", [])
        assert fake.last_kwargs["tools"] == []


# ===========================================================================
# Summarizer — high-cardinality filtresi + allowlist + rare events
# ===========================================================================

def _qr(rows: list[dict], fields: list[str]) -> QueryResult:
    return QueryResult(rows=rows, total_count=len(rows), fields=fields)


class TestSummarizer:
    def test_satir_esigi_ve_truncated(self):
        rows = [{"user": f"u{i % 3}"} for i in range(500)]
        s = summarize_result(_qr(rows, ["user"]), max_rows=200)
        assert len(s.rows) == 200
        assert s.truncated

    def test_esik_altinda_truncated_degil(self):
        s = summarize_result(_qr([{"user": "a"}, {"user": "b"}], ["user"]), max_rows=200)
        assert not s.truncated

    def test_alan_dagilimi_top5(self):
        rows = [{"EventCode": "4625"}] * 10 + [{"EventCode": "4624"}] * 5
        s = summarize_result(_qr(rows, ["EventCode"]))
        assert s.stats["EventCode"]["unique"] == 2
        assert s.stats["EventCode"]["top"][0] == {"value": "4625", "count": 10}

    def test_rare_event_yakalanir(self):
        # 99 normal komut + 1 mimikatz → frekans 1 ≤ 2, allowlist'te → rare
        rows = [{"CommandLine": "svchost.exe -k"} for _ in range(99)]
        rows.append({"CommandLine": "mimikatz.exe sekurlsa::logonpasswords"})
        s = summarize_result(_qr(rows, ["CommandLine"]))
        assert len(s.rare_rows) == 1
        assert "mimikatz" in s.rare_rows[0]["CommandLine"]
        assert any("yalnızca 1 kez" in r for r in s.rare_reasons)

    def test_high_cardinality_alan_elenir(self):
        # dest_ip allowlist'te AMA her satırda benzersiz → unique/total = 1.0 > 0.5
        rows = [{"dest_ip": f"10.0.0.{i}"} for i in range(100)]
        s = summarize_result(_qr(rows, ["dest_ip"]))
        assert s.rare_rows == []   # cardinality filtresi alanı düşürdü

    def test_allowlist_disi_alan_rare_uretmez(self):
        # src_port doğal-benzersiz VE allowlist dışı — asla rare üretmemeli
        rows = [{"src_port": "443"} for _ in range(50)] + [{"src_port": "31337"}]
        s = summarize_result(_qr(rows, ["src_port"]))
        assert s.rare_rows == []

    def test_alt_cizgili_ic_alanlar_atlanir(self):
        rows = [{"_time": str(i), "user": "ali"} for i in range(10)]
        s = summarize_result(_qr(rows, ["_time", "user"]))
        assert "_time" not in s.stats

    def test_rare_cap_tavani(self):
        # 40 farklı nadir kullanıcı + baskın çoğunluk → tavan 30'da kesilir
        rows = [{"user": "normal"} for _ in range(1000)]
        rows += [{"user": f"nadir_{i}"} for i in range(40)]
        s = summarize_result(_qr(rows, ["user"]), rare_cap=30)
        assert len(s.rare_rows) == 30

    def test_ayni_satir_iki_alandan_rare_olursa_dedupe(self):
        # Tek anomalik satır hem CommandLine hem user ile nadir — bir kez eklenir
        rows = [{"CommandLine": "normal.exe", "user": "svc"} for _ in range(50)]
        rows.append({"CommandLine": "evil.exe", "user": "hacker"})
        s = summarize_result(_qr(rows, ["CommandLine", "user"]))
        assert len(s.rare_rows) == 1
        assert len(s.rare_reasons) == 1
