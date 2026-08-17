"""DB persist katmanı testleri — ORM CRUD, audit, Fernet, chat history."""
import pytest
from sqlalchemy import select

from app.storage.audit import audit
from app.storage.db import async_session_maker
from app.storage.models import AuditLog, Conversation, SIEMConnection, User
from app.storage.secrets import (
    SecretEncryptionKeyMissing,
    decrypt_secret,
    encrypt_secret,
)


class TestFernet:
    def test_roundtrip(self):
        cipher = encrypt_secret("splunk-token-xyz")
        assert cipher != "splunk-token-xyz"           # gerçekten şifrelendi
        assert decrypt_secret(cipher) == "splunk-token-xyz"

    def test_farkli_ciphertext_uretir(self):
        # Fernet nonce içerir → aynı plaintext her seferinde farklı cipher
        assert encrypt_secret("aynı") != encrypt_secret("aynı")

    def test_gecersiz_cipher_hata(self):
        with pytest.raises(SecretEncryptionKeyMissing):
            decrypt_secret("bozuk-cipher-metni")

    def test_anahtar_yoksa_hata(self, monkeypatch):
        from app.config import settings
        monkeypatch.setattr(settings, "secret_encryption_key", "")
        with pytest.raises(SecretEncryptionKeyMissing, match="tanımlı değil"):
            encrypt_secret("x")


class TestAuditPersist:
    async def test_audit_db_ye_yazilir(self):
        await audit("u1", "c1", "query_proposed",
                    {"query": "index=main earliest=-1h"})
        await audit("u1", "c1", "query_executed", {"rows": 42})

        async with async_session_maker() as s:
            rows = (await s.execute(
                select(AuditLog).order_by(AuditLog.id)
            )).scalars().all()

        assert len(rows) == 2
        assert rows[0].action == "query_proposed"
        assert rows[0].detail["query"] == "index=main earliest=-1h"
        assert rows[1].action == "query_executed"
        assert rows[1].detail == {"rows": 42}
        assert rows[0].ts is not None


class TestConversationPersist:
    async def test_conversation_kaydedilir_ve_geri_okunur(self):
        async with async_session_maker() as s:
            user = User(username="alice", password_hash="x")
            s.add(user)
            await s.commit()
            conv = Conversation(id="c-alice-1", user_id=user.id, title="test",
                                messages=[{"role": "user", "content": "s1"}])
            s.add(conv)
            await s.commit()

        async with async_session_maker() as s:
            got = await s.get(Conversation, "c-alice-1")
            assert got.title == "test"
            assert got.messages == [{"role": "user", "content": "s1"}]

    async def test_conversation_mesaj_ekleyip_guncellenir(self):
        async with async_session_maker() as s:
            u = User(username="bob", password_hash="x")
            s.add(u); await s.commit()
            c = Conversation(id="c-bob", user_id=u.id, messages=[])
            s.add(c); await s.commit()

            c.messages = c.messages + [{"role": "user", "content": "yeni"}]
            await s.commit()

        async with async_session_maker() as s:
            got = await s.get(Conversation, "c-bob")
            assert len(got.messages) == 1


class TestSIEMConnectionPersist:
    async def test_token_sifrelenmis_saklanir(self):
        cipher = encrypt_secret("gizli-splunk-tokeni")
        async with async_session_maker() as s:
            u = User(username="c", password_hash="x")
            s.add(u); await s.commit()
            conn = SIEMConnection(
                user_id=u.id, adapter="splunk",
                base_url="https://splunk:8089",
                encrypted_token=cipher, verify_ssl=False,
            )
            s.add(conn); await s.commit()
            conn_id = conn.id

        # DB'deki alanın kendisi ŞİFRELİ olmalı; sadece decrypt ile açılabilir
        async with async_session_maker() as s:
            got = await s.get(SIEMConnection, conn_id)
            assert got.encrypted_token != "gizli-splunk-tokeni"
            assert decrypt_secret(got.encrypted_token) == "gizli-splunk-tokeni"
