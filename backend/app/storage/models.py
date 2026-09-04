"""ORM modelleri: User, Conversation, AuditLog, SIEMConnection (v3 Bölüm 11.1).

- User: JWT auth için (Dilim 2'de kullanılacak)
- Conversation: Anthropic-format tool turlarıyla birlikte tam geçmiş (Bölüm 8.2)
- AuditLog: her sorgu yaşam döngüsü (Bölüm 11.1)
- SIEMConnection: Splunk (vb.) bağlantısı; token Fernet ile ŞİFRELİ saklanır

`messages` ve `detail` alanları JSON — Postgres'te JSONB, SQLite'ta TEXT.
"""
from datetime import datetime
from uuid import uuid4

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.storage.db import Base


def _uuid() -> str:
    return uuid4().hex


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    username: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(300))
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class Conversation(Base):
    __tablename__ = "conversations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(64),
                                          ForeignKey("users.id", ondelete="CASCADE"),
                                          index=True)
    title: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(),
                                                  onupdate=func.now())
    # Tool turları dahil TAM Anthropic-format mesaj listesi
    messages: Mapped[list] = mapped_column(JSON, default=list)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), index=True)
    user_id: Mapped[str] = mapped_column(String(64), index=True)
    conversation_id: Mapped[str] = mapped_column(String(64), index=True)
    action: Mapped[str] = mapped_column(String(50), index=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


class HuntingBaseline(Base):
    """Bir playbook'un belirli bir günkü satır sayısı — nightly job biriktirir.

    Sapma tespiti (v3 Faz 4): bugünkü hunt sonucu, son N günün ortalamasına
    göre X kat büyükse "sapma var" flag'i ve şiddet bir kademe yükseltilir.
    `day_of_week` haftalık pattern'lere duyarlı olmak için (Pazartesi vs Cumartesi
    farklı normlar).
    """
    __tablename__ = "hunting_baselines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    playbook_id: Mapped[str] = mapped_column(String(80), index=True)
    date: Mapped[datetime] = mapped_column(DateTime, index=True)
    day_of_week: Mapped[int] = mapped_column(Integer, index=True)  # 0=Pazartesi, 6=Pazar
    row_count: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class HuntReport(Base):
    """Otomatik tarama raporu — findings + LLM konsolide brifing.

    Frontend Markdown export ve MITRE matris görselleştirmesi için: `findings`
    JSON'ı her playbook'un ham çıktısını (id, name, mitre, row_count, severity,
    is_finding, baseline, sample_rows, rare_rows) taşır; `report_markdown` LLM
    tarafından üretilen SOC brifingidir.
    """
    __tablename__ = "hunt_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    conversation_id: Mapped[str] = mapped_column(String(64), index=True)
    user_id: Mapped[str] = mapped_column(String(64), index=True)
    findings: Mapped[list] = mapped_column(JSON, default=list)
    report_markdown: Mapped[str] = mapped_column(String(200_000), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(),
                                                  index=True)


class SIEMConnection(Base):
    __tablename__ = "siem_connections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String(64),
                                          ForeignKey("users.id", ondelete="CASCADE"),
                                          index=True)
    adapter: Mapped[str] = mapped_column(String(50))            # "splunk"
    base_url: Mapped[str] = mapped_column(String(500))
    # Fernet ile şifrelenmiş token — DÜZ METİN OLARAK ASLA GİRMEZ
    encrypted_token: Mapped[str] = mapped_column(String(2000))
    verify_ssl: Mapped[bool] = mapped_column(Boolean, default=True)
    default_index: Mapped[str] = mapped_column(String(100), default="main")
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class CustomPlaybook(Base):
    """Kullanıcının eklediği özel hunting kuralı (playbook).

    GÜVENLİK: `spl_template` kullanıcının yazdığı SPL'dir. Kaydedilmeden ÖNCE
    SPL Guard'dan (regex + AST + fail-closed) geçirilir (`api/v1/playbooks.py`);
    çalışırken de her playbook gibi `_run_one_playbook` içinde tekrar denetlenir
    (defense-in-depth). `user_id` ile scope'lanır — bir kullanıcı yalnızca kendi
    kurallarını görür, listeler, siler ve koşturur.
    """
    __tablename__ = "custom_playbooks"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(64),
                                          ForeignKey("users.id", ondelete="CASCADE"),
                                          index=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(String(1000), default="")
    mitre_techniques: Mapped[list] = mapped_column(JSON, default=list)
    spl_template: Mapped[str] = mapped_column(String(4000))
    finding_threshold: Mapped[int] = mapped_column(Integer, default=1)
    default_severity: Mapped[str] = mapped_column(String(20), default="orta")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(),
                                                  index=True)
