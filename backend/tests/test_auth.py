"""Auth katmanı testleri — register, login, JWT doğrulama, korumalı endpoint."""
import httpx
import pytest

from app.api.deps import get_llm, get_siem
from app.config import settings
from app.llm.base import LLMProvider, LLMResponse
from app.main import app
from app.security.auth import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)


class NoOpLLM(LLMProvider):
    async def chat(self, system, messages, tools=None, tier="smart"):
        return LLMResponse(text="ok", tool_calls=[], stop_reason="end_turn")


@pytest.fixture
def client():
    app.dependency_overrides[get_llm] = lambda: NoOpLLM()
    app.dependency_overrides[get_siem] = lambda: object()
    transport = httpx.ASGITransport(app=app)
    yield httpx.AsyncClient(transport=transport, base_url="http://test")
    app.dependency_overrides.clear()


class TestPasswordHash:
    def test_verify_dogru_sifreyi_geciriyor(self):
        h = hash_password("HunterHunter2!")
        assert verify_password("HunterHunter2!", h)

    def test_verify_yanlis_sifreyi_reddediyor(self):
        assert not verify_password("yanlis", hash_password("dogru123"))

    def test_hash_deterministik_degil(self):
        # bcrypt salt'lı — aynı şifre farklı hash
        assert hash_password("aynı") != hash_password("aynı")


class TestJWT:
    def test_uret_ve_coz_roundtrip(self):
        token, expires_in = create_access_token("u-42")
        assert expires_in == settings.jwt_access_token_expire_minutes * 60
        assert decode_access_token(token) == "u-42"

    def test_gecersiz_token_reddedilir(self):
        from jose import JWTError
        with pytest.raises(JWTError):
            decode_access_token("kirik.token.metni")

    def test_suresi_dolmus_token_reddedilir(self):
        from jose import JWTError
        token, _ = create_access_token("u-42", expires_in_seconds=-1)
        with pytest.raises(JWTError):
            decode_access_token(token)


class TestAuthEndpoints:
    async def test_register_login_ve_korumali_endpoint_zinciri(self, client):
        async with client:
            r = await client.post("/api/v1/auth/register", json={
                "username": "alice", "password": "GucluSifre1!",
            })
            assert r.status_code == 201
            assert r.json()["username"] == "alice"

            r = await client.post("/api/v1/auth/login", json={
                "username": "alice", "password": "GucluSifre1!",
            })
            assert r.status_code == 200
            body = r.json()
            assert body["token_type"] == "bearer"
            assert body["expires_in"] > 0
            token = body["access_token"]

            # Korumalı endpoint: /api/v1/approve — token'la 200
            r = await client.post("/api/v1/approve",
                                  headers={"Authorization": f"Bearer {token}"},
                                  json={"conversation_id": "c1", "approved": True})
            assert r.status_code == 200

    async def test_ayni_username_ikinci_register_409(self, client):
        async with client:
            await client.post("/api/v1/auth/register", json={
                "username": "bob", "password": "ParolaX1!",
            })
            r = await client.post("/api/v1/auth/register", json={
                "username": "bob", "password": "farkli456!",
            })
        assert r.status_code == 409

    async def test_yanlis_sifre_401(self, client):
        async with client:
            await client.post("/api/v1/auth/register", json={
                "username": "carol", "password": "GucluSifre1!",
            })
            r = await client.post("/api/v1/auth/login", json={
                "username": "carol", "password": "yanlis-sifre",
            })
        assert r.status_code == 401

    async def test_token_yoksa_korumali_endpoint_401(self, client):
        async with client:
            r = await client.post("/api/v1/approve",
                                  json={"conversation_id": "c1", "approved": True})
        assert r.status_code == 401

    async def test_gecersiz_token_ile_401(self, client):
        async with client:
            r = await client.post("/api/v1/approve",
                                  headers={"Authorization": "Bearer kirik"},
                                  json={"conversation_id": "c1", "approved": True})
        assert r.status_code == 401

    async def test_kisa_sifre_422(self, client):
        async with client:
            r = await client.post("/api/v1/auth/register", json={
                "username": "u", "password": "kısa",
            })
        assert r.status_code == 422

    async def test_gecersiz_username_pattern_422(self, client):
        async with client:
            r = await client.post("/api/v1/auth/register", json={
                "username": "alice$$$", "password": "GucluSifre1!",
            })
        assert r.status_code == 422
