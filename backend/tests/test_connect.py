"""/api/v1/connect testleri — bağlantı kaydı, Fernet, ilk schema discovery."""
import httpx
import pytest
from sqlalchemy import select

from app.api import deps
from app.api.v1 import connect as connect_module
from app.main import app
from app.security.spl_guard import ParsedQuery
from app.siem.base import QueryResult
from app.storage.db import async_session_maker
from app.storage.models import SIEMConnection
from app.storage.secrets import decrypt_secret


class FakeSplunkAdapter:
    """SplunkAdapter yerine geçen — connection test'i her zaman OK,
    run_query keşif sorgularına sahte cevap verir."""
    name = "splunk"
    query_language = "SPL"
    closed = False

    def __init__(self, base_url, token, verify_ssl=True):
        self.base_url = base_url
        self.token = token
        self.verify_ssl = verify_ssl

    async def test_connection(self):
        return True

    async def aclose(self):
        self.closed = True

    async def parse_query(self, q):
        return ParsedQuery(commands=["search"])

    async def run_query(self, q, timeout=60):
        yield QueryResult(rows=[{"index": "main"}], total_count=1, fields=["index"])


class FailingSplunkAdapter(FakeSplunkAdapter):
    async def test_connection(self):
        return False


class RaisingSplunkAdapter(FakeSplunkAdapter):
    async def test_connection(self):
        raise ConnectionError("split kablosu")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(connect_module, "SplunkAdapter", FakeSplunkAdapter)
    monkeypatch.setattr(deps, "_siem", None)
    transport = httpx.ASGITransport(app=app)
    yield httpx.AsyncClient(transport=transport, base_url="http://test")


async def _token(client) -> dict:
    await client.post("/api/v1/auth/register",
                      json={"username": "conn", "password": "TesterPass1!"})
    r = await client.post("/api/v1/auth/login",
                          json={"username": "conn", "password": "TesterPass1!"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


class TestConnect:
    async def test_basarili_baglanti_kaydedilir_ve_token_sifrelenir(self, client):
        async with client:
            h = await _token(client)
            r = await client.post("/api/v1/connect", headers=h, json={
                "adapter": "splunk",
                "base_url": "https://splunk.test:8089",
                "token": "gizli-token-abc",
                "verify_ssl": False,
                "default_index": "main",
            })
        assert r.status_code == 200
        assert r.json()["ok"] is True

        async with async_session_maker() as s:
            row = (await s.execute(select(SIEMConnection))).scalar_one()
            assert row.base_url == "https://splunk.test:8089"
            assert row.encrypted_token != "gizli-token-abc"        # şifreli
            assert decrypt_secret(row.encrypted_token) == "gizli-token-abc"
            assert row.verify_ssl is False
        # /connect sonrası SIEM adapter singleton'ı hazır
        assert deps._siem is not None

    async def test_ikinci_baglanti_oncekini_siler(self, client):
        async with client:
            h = await _token(client)
            await client.post("/api/v1/connect", headers=h, json={
                "adapter": "splunk", "base_url": "https://s1:8089",
                "token": "t1", "verify_ssl": False, "default_index": "main",
            })
            r = await client.post("/api/v1/connect", headers=h, json={
                "adapter": "splunk", "base_url": "https://s2:8089",
                "token": "t2", "verify_ssl": False, "default_index": "main",
            })
        assert r.status_code == 200
        async with async_session_maker() as s:
            rows = (await s.execute(select(SIEMConnection))).scalars().all()
            assert len(rows) == 1
            assert rows[0].base_url == "https://s2:8089"

    async def test_basarisiz_baglanti_401(self, client, monkeypatch):
        monkeypatch.setattr(connect_module, "SplunkAdapter", FailingSplunkAdapter)
        async with client:
            h = await _token(client)
            r = await client.post("/api/v1/connect", headers=h, json={
                "adapter": "splunk", "base_url": "https://x:8089",
                "token": "kotu", "verify_ssl": False, "default_index": "main",
            })
        assert r.status_code == 401
        assert "token/URL" in r.json()["detail"]

    async def test_baglanti_exception_502(self, client, monkeypatch):
        monkeypatch.setattr(connect_module, "SplunkAdapter", RaisingSplunkAdapter)
        async with client:
            h = await _token(client)
            r = await client.post("/api/v1/connect", headers=h, json={
                "adapter": "splunk", "base_url": "https://x:8089",
                "token": "t", "verify_ssl": False, "default_index": "main",
            })
        assert r.status_code == 502

    async def test_bilinmeyen_adapter_400(self, client):
        async with client:
            h = await _token(client)
            r = await client.post("/api/v1/connect", headers=h, json={
                "adapter": "elastic",  # şu an sadece splunk destekli
                "base_url": "https://x:9200", "token": "t",
                "verify_ssl": False, "default_index": "main",
            })
        # Not: Pydantic Literal["splunk"] zaten 422 dönebilir — hangisi olursa olsun red
        assert r.status_code in (400, 422)


class TestGetConnectionEndpoint:
    async def test_baglantisiz_kullanici_connected_false(self, client):
        async with client:
            h = await _token(client)
            r = await client.get("/api/v1/connect", headers=h)
        assert r.status_code == 200
        assert r.json() == {"connected": False, "adapter": None, "base_url": None,
                             "verify_ssl": None, "default_index": None,
                             "schema_indexes": [], "schema_hosts": []}

    async def test_baglanti_sonrasi_metadata_doner_token_donmez(self, client):
        async with client:
            h = await _token(client)
            await client.post("/api/v1/connect", headers=h, json={
                "adapter": "splunk", "base_url": "https://s:8089",
                "token": "gizli-token-abc", "verify_ssl": False,
                "default_index": "main",
            })
            r = await client.get("/api/v1/connect", headers=h)
        body = r.json()
        assert body["connected"] is True
        assert body["adapter"] == "splunk"
        assert body["base_url"] == "https://s:8089"
        assert body["default_index"] == "main"
        # Token'ın hiçbir yerde dönmediğini kanıtla (kritik güvenlik!)
        assert "token" not in body
        assert "gizli-token-abc" not in str(body)


class TestGetSIEMFromDB:
    async def test_db_de_baglanti_varsa_get_siem_bunu_yukler(self, client, monkeypatch):
        """/connect ile bağlantı kaydettikten sonra, cache temizlense bile
        get_siem() DB'den yükleyip aynı adapter'ı üretmeli."""
        async with client:
            h = await _token(client)
            await client.post("/api/v1/connect", headers=h, json={
                "adapter": "splunk", "base_url": "https://mydb:8089",
                "token": "gizli", "verify_ssl": True, "default_index": "main",
            })
        # Process cache'i temizle → DB fallback yolu test edilsin
        monkeypatch.setattr(deps, "_siem", None)
        siem = await deps.get_siem()
        assert siem.base_url == "https://mydb:8089"
        # SplunkAdapter token'ı Authorization header'ında saklar
        assert siem.client.headers.get("Authorization") == "Bearer gizli"

    async def test_hiç_baglanti_yoksa_503(self, monkeypatch):
        monkeypatch.setattr(deps, "_siem", None)
        # .env fallback'i de kapat
        from app.config import settings
        monkeypatch.setattr(settings, "splunk_base_url", "")
        monkeypatch.setattr(settings, "splunk_token", "")
        with pytest.raises(Exception) as ei:
            await deps.get_siem()
        assert "503" in str(ei.value) or "SIEM" in str(ei.value)
