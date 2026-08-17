"""ElasticAdapter unit testleri + abstraction'ın kanıtı (Faz4-Dilim 4).

Testlerin iki ayağı:
1. **Unit** — ElasticAdapter'ın interface'i doğru uyguladığı (MockTransport)
2. **Abstraction kanıtı** — aynı `run_agent` fonksiyonu, aynı orchestrator kodu
   Elastic adapter ile SPL yerine ES|QL üzerinden çalışıyor. Yeni SIEM eklemek
   gerçekten "adapter yaz, config'e ekle" — orchestrator sıfır değişiklikte.
"""
import httpx
import pytest

from app.config import Settings
from app.core.orchestrator import run_agent
from app.llm.base import LLMProvider, LLMResponse, ToolCall
from app.security.spl_guard import ParsedQuery
from app.siem.base import QueryProgress, QueryResult
from app.siem.elastic import ElasticAdapter, _extract_esql_commands
from app.siem.registry import available_adapters, build_adapter


# ===========================================================================
# Sahte Elastic API'si — MockTransport
# ===========================================================================

class FakeElastic:
    """Elasticsearch API'nin ES|QL + /_cat/indices kısmını taklit eder."""

    def __init__(self):
        self.query_status = 200                        # 200 | 400
        self.rows = [["dc01", 42], ["dc02", 7]]        # ES|QL values
        self.columns = [{"name": "host.name", "type": "keyword"},
                        {"name": "count", "type": "long"}]
        self.indices = [
            {"index": "logs-main-000001"}, {"index": "logs-winlog-000001"},
            {"index": ".hidden-system"},                # sistem — filtrelenir
        ]
        self.last_query: str | None = None

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(200, json={"version": {"number": "8.15.0"}})
        if path == "/_cat/indices":
            return httpx.Response(200, json=self.indices)
        if path == "/_query" and request.method == "POST":
            import json
            body = json.loads(request.content.decode())
            self.last_query = body.get("query", "")
            if self.query_status != 200:
                return httpx.Response(self.query_status, json={
                    "error": {"root_cause": [{"reason": "Syntax hatası: XYZ"}]}
                })
            return httpx.Response(200, json={
                "columns": self.columns,
                "values": self.rows,
            })
        return httpx.Response(404)


@pytest.fixture
def fake_es():
    return FakeElastic()


@pytest.fixture
def adapter(fake_es):
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(fake_es.handler),
        base_url="https://es.test:9200",
    )
    return ElasticAdapter("https://es.test:9200", api_key="ApiKey123", client=client)


# ===========================================================================
# _extract_esql_commands — komut çıkarma
# ===========================================================================

class TestExtractCommands:
    def test_basit_from_where_stats(self):
        cmds = _extract_esql_commands("FROM logs-* | WHERE event.code == 4625 | STATS COUNT(*)")
        assert cmds == ["FROM", "WHERE", "STATS"]

    def test_pipe_bosluklu_ve_bosluksuz(self):
        cmds = _extract_esql_commands("FROM x|WHERE a==1|LIMIT 10")
        assert cmds == ["FROM", "WHERE", "LIMIT"]

    def test_case_insensitive_upper_donur(self):
        cmds = _extract_esql_commands("from x | where a==1")
        assert cmds == ["FROM", "WHERE"]

    def test_bos_segment_atlanir(self):
        cmds = _extract_esql_commands("FROM x | | WHERE y")
        assert cmds == ["FROM", "WHERE"]


# ===========================================================================
# ElasticAdapter — regex_guard
# ===========================================================================

class TestElasticRegexGuard:
    def test_from_baslamayanlar_reddedilir(self, adapter):
        v = adapter.regex_guard("SELECT * FROM logs")            # SPL/SQL karışım
        assert not v.allowed
        assert "FROM" in v.reason

    def test_from_ile_baslayan_zaman_filtresiz_reddedilir(self, adapter):
        v = adapter.regex_guard("FROM logs-* | STATS COUNT(*)")
        assert not v.allowed
        assert "@timestamp" in v.reason or "LIMIT" in v.reason

    def test_timestamp_filtresi_varsa_gecer(self, adapter):
        v = adapter.regex_guard(
            "FROM logs-* | WHERE @timestamp > NOW() - 1 hour | STATS COUNT(*)"
        )
        assert v.allowed

    def test_limit_muafiyeti(self, adapter):
        # @timestamp yok ama küçük LIMIT var — kabul edilebilir
        v = adapter.regex_guard("FROM logs-* | STATS COUNT(*) | LIMIT 10")
        assert v.allowed

    def test_row_ve_show_generating_kabul_edilir(self, adapter):
        assert adapter.regex_guard("ROW a=1 | LIMIT 1").allowed
        assert adapter.regex_guard("SHOW INFO | LIMIT 1").allowed


# ===========================================================================
# validate_query + parse_query + run_query — MockTransport
# ===========================================================================

class TestElasticQueryOps:
    async def test_validate_query_probe_limit_ekler(self, adapter, fake_es):
        ok, msg = await adapter.validate_query(
            "FROM logs-* | WHERE @timestamp > NOW() - 1 hour | STATS COUNT(*)"
        )
        assert ok
        assert "LIMIT 1" in (fake_es.last_query or "")

    async def test_validate_query_hatali_syntax_msg(self, adapter, fake_es):
        fake_es.query_status = 400
        ok, msg = await adapter.validate_query("FROM logs-* | LIMIT 1")
        assert not ok
        assert "Syntax hatası" in msg

    async def test_parse_query_komut_listesi(self, adapter):
        parsed = await adapter.parse_query(
            "FROM logs-* | WHERE event.code == 4625 | STATS COUNT(*)"
        )
        assert parsed.commands == ["FROM", "WHERE", "STATS"]

    async def test_parse_query_bos_exception(self, adapter):
        with pytest.raises(ValueError):
            await adapter.parse_query("   ")

    async def test_run_query_progress_sonra_sonuc(self, adapter):
        items = [item async for item in adapter.run_query(
            "FROM logs-* | WHERE @timestamp > NOW() - 1 hour | STATS COUNT(*) BY host.name"
        )]
        progresses = [i for i in items if isinstance(i, QueryProgress)]
        results = [i for i in items if isinstance(i, QueryResult)]
        assert len(progresses) >= 1
        assert len(results) == 1
        r = results[0]
        # Columns → rows dict dönüşümü
        assert r.fields == ["host.name", "count"]
        assert r.rows == [{"host.name": "dc01", "count": 42},
                          {"host.name": "dc02", "count": 7}]
        assert r.total_count == 2

    async def test_run_query_hata_status(self, adapter, fake_es):
        fake_es.query_status = 400
        with pytest.raises(RuntimeError, match="Syntax"):
            async for _ in adapter.run_query("FROM logs-* | LIMIT 1"):
                pass


# ===========================================================================
# discover_schema
# ===========================================================================

class TestDiscoverSchema:
    async def test_index_listesi_sistem_haric(self, adapter):
        schema = await adapter.discover_schema()
        assert "logs-main-000001" in schema.indexes
        assert "logs-winlog-000001" in schema.indexes
        assert ".hidden-system" not in schema.indexes    # . ile başlayanlar atlandı

    async def test_hostlar_yakalanir(self, adapter):
        schema = await adapter.discover_schema()
        assert "dc01" in schema.hosts
        assert "dc02" in schema.hosts


# ===========================================================================
# Registry — factory
# ===========================================================================

class TestRegistry:
    def test_available_adapters(self):
        assert set(available_adapters()) == {"splunk", "elastic"}

    def test_bilinmeyen_adapter_ValueError(self):
        with pytest.raises(ValueError, match="Bilinmeyen"):
            build_adapter("wazuh", Settings())

    def test_elastic_yapilandirilmadiginda_hata(self):
        s = Settings(siem_adapter="elastic", elastic_base_url="", elastic_api_key="")
        with pytest.raises(ValueError, match="Elastic yapılandırılmamış"):
            build_adapter("elastic", s)

    def test_elastic_yapilandirildiginda_adapter_doner(self):
        s = Settings(siem_adapter="elastic",
                     elastic_base_url="https://es:9200",
                     elastic_api_key="key123")
        adp = build_adapter("elastic", s)
        assert adp.name == "elastic"
        assert adp.query_language == "ES|QL"

    def test_splunk_yapilandirildiginda_adapter_doner(self):
        s = Settings(siem_adapter="splunk",
                     splunk_base_url="https://spl:8089",
                     splunk_token="tok")
        adp = build_adapter("splunk", s)
        assert adp.name == "splunk"
        assert adp.query_language == "SPL"


# ===========================================================================
# ABSTRACTION'IN KANITI: aynı orchestrator, ElasticAdapter ile çalışıyor
# ===========================================================================

class TestOrchestratorPolymorphism:
    """Rehberdeki iddianın somut kanıtı: 'yarın Elastic adapter'ı yazan biri,
    core'a dokunmadan PR atabilir'. Aşağıdaki test aynen `run_agent`'ı çağırıyor,
    hiçbir if-else yok."""

    async def test_run_agent_elastic_adapter_ile_calisir(self, monkeypatch):
        from app.config import settings
        monkeypatch.setattr(settings, "require_query_approval", False)
        monkeypatch.setattr(settings, "enable_smart_synthesis", False)

        # Model ES|QL üretir — sistem prompt'una `query_language="ES|QL"` gider
        ESQL = ("FROM logs-* | WHERE @timestamp > NOW() - 1 hour "
                "AND event.code == 4625 | STATS COUNT(*)")

        class FakeLLM(LLMProvider):
            def __init__(self):
                self.script = [
                    LLMResponse(text=None, tool_calls=[
                        ToolCall(id="t1", name="run_siem_query",
                                  arguments={"query": ESQL, "purpose": "hunt"}),
                    ], stop_reason="tool_use"),
                    LLMResponse(text="Analiz tamam.", tool_calls=[],
                                 stop_reason="end_turn"),
                ]
                self.system_seen: list[str] = []

            async def chat(self, system, messages, tools=None, tier="smart"):
                self.system_seen.append(system)
                return self.script.pop(0)

        fake_es = FakeElastic()
        fake_es.rows = [["dc01", 45]]
        fake_es.columns = [{"name": "host.name", "type": "keyword"},
                            {"name": "count", "type": "long"}]
        client = httpx.AsyncClient(
            transport=httpx.MockTransport(fake_es.handler),
            base_url="https://es.test:9200",
        )
        siem = ElasticAdapter("https://es.test:9200", api_key="k", client=client)
        llm = FakeLLM()

        events = [ev async for ev in run_agent(
            question="DC01'e brute force var mı?", history=[],
            llm=llm, siem=siem, user_id="u1", conversation_id="c-elastic",
        )]

        # 1) Sistem prompt'ta query_language ES|QL olarak geçmeli
        assert "ES|QL" in llm.system_seen[0]

        # 2) Elastic'e gerçekten ES|QL sorgusu gönderildi
        assert fake_es.last_query is not None
        assert "FROM logs-*" in fake_es.last_query

        # 3) Nihai cevap kullanıcıya döndü
        assert any(e.type == "answer" and e.data["text"] == "Analiz tamam."
                    for e in events)

        # 4) Progress event'i akmış (run_query async generator interface çalıştı)
        assert any(e.type == "query_progress" for e in events)

    async def test_regex_guard_splunk_ve_elastic_farkli_kurallar(self):
        """Aynı 'kötü sorgu' iki adapter'da farklı gerekçelerle reddedilir —
        adapter kendi dilinin kurallarını bildiğinin kanıtı."""
        from app.siem.splunk import SplunkAdapter
        splunk = SplunkAdapter("https://s:8089", token="t")
        client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200)))
        elastic = ElasticAdapter("https://e:9200", api_key="k", client=client)

        # Splunk: earliest yoksa reddeder
        v_spl = splunk.regex_guard("index=main EventCode=4625 | stats count")
        assert not v_spl.allowed
        assert "earliest" in v_spl.reason

        # Elastic: FROM ile başlamıyorsa reddeder (SPL sözdizimini kabul etmez)
        v_es = elastic.regex_guard("index=main EventCode=4625 | stats count")
        assert not v_es.allowed
        assert "FROM" in v_es.reason
