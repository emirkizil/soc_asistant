"""Runtime hostname-as-index yakalayıcı testleri (RCA §3.2'ye karşı)."""
import app.core.orchestrator as orch
from app.core.orchestrator import _hostname_as_index_hint, _user_index_intent_hint
from app.siem.base import SchemaInfo


def _stub_schema(monkeypatch, schema):
    monkeypatch.setattr(orch, "_get_cached_schema_for_check", lambda: schema)


class TestHostnameHint:
    def test_cache_bosken_dc01_yakalanir(self, monkeypatch):
        _stub_schema(monkeypatch, None)
        hint = _hostname_as_index_hint("index=dc01 EventCode=4625 earliest=-1h")
        assert hint is not None
        assert "dc01" in hint
        assert "host=dc01" in hint

    def test_cache_varken_bilinmeyen_index_yakalanir(self, monkeypatch):
        _stub_schema(monkeypatch, SchemaInfo(
            indexes=["main", "winlog", "firewall"], sourcetypes={}, common_fields={}, hosts=[],
        ))
        hint = _hostname_as_index_hint("index=dc01 EventCode=4625 earliest=-1h")
        assert hint is not None
        assert "main, winlog" in hint or "firewall" in hint

    def test_bilinen_index_gecer(self, monkeypatch):
        _stub_schema(monkeypatch, SchemaInfo(
            indexes=["main", "winlog"], sourcetypes={}, common_fields={}, hosts=[],
        ))
        assert _hostname_as_index_hint("index=main host=DC01 earliest=-1h") is None
        assert _hostname_as_index_hint("index=winlog EventCode=4625 earliest=-1h") is None

    def test_wildcard_ve_main_muaf(self, monkeypatch):
        _stub_schema(monkeypatch, None)
        assert _hostname_as_index_hint("index=* earliest=-1h") is None
        assert _hostname_as_index_hint("index=main earliest=-1h") is None

    def test_cache_bosken_hostname_gorunmeyen_ad_gecer(self, monkeypatch):
        _stub_schema(monkeypatch, None)
        # "cybersec" hostname pattern'ine uymaz (rakam yok, dc/srv öneki yok)
        assert _hostname_as_index_hint("index=cybersec earliest=-1h") is None

    def test_web01_ve_sql_prod_01_yakalanir(self, monkeypatch):
        _stub_schema(monkeypatch, None)
        assert _hostname_as_index_hint("index=web01 earliest=-1h") is not None
        assert _hostname_as_index_hint("index=sql-prod-01 earliest=-1h") is not None


class TestUserIndexIntentHint:
    """Kullanıcı 'X indexinde' derken model host=*X* yazdıysa yakala.

    llama3.1:8b gerçek dünya bug'ı: 'web indexinde anomali var mi' → LLM
    `index=main host=*web*` üretiyor. Kullanıcı 'web indexi' dedi, X=web
    bir INDEX. Model host filtresi yerine `index=web` kullanmalıydı.
    """

    def test_web_indexinde_ama_host_yakalanir(self):
        hint = _user_index_intent_hint(
            "web indexinde anomali var mi son 3 saatte",
            "index=main host=*web* earliest=-3h | stats count",
        )
        assert hint is not None
        assert "web" in hint
        assert "index=web" in hint

    def test_dogru_index_kullanildiysa_gecer(self):
        assert _user_index_intent_hint(
            "web indexinde anomali var mi",
            "index=web earliest=-3h",
        ) is None

    def test_intent_yoksa_gecer(self):
        assert _user_index_intent_hint(
            "dc01 hostunda ne oldu",
            "index=main host=dc01 earliest=-1h",
        ) is None
        assert _user_index_intent_hint(
            "son 1 saatte 4625 var mi",
            "index=main EventCode=4625 earliest=-1h",
        ) is None

    def test_firewall_indexinde_ama_host_yakalanir(self):
        hint = _user_index_intent_hint(
            "firewall indexinde ne var",
            "index=main host=*firewall* earliest=-1h",
        )
        assert hint is not None
        assert "firewall" in hint

    def test_host_wildcard_olmadan_da_yakalanir(self):
        hint = _user_index_intent_hint(
            "web indexi bos mu",
            "index=main host=web earliest=-1h",
        )
        assert hint is not None
