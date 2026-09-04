"""Uygulama ayarları — pydantic-settings ile tek yerden (v3 rehberi Bölüm 4).

Tüm değerler .env dosyasından (veya ortam değişkenlerinden) okunur.
Sırlar (Splunk token, Fernet anahtarı, JWT anahtarı) asla koda gömülmez.
"""
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- LLM ---
    llm_provider: Literal["anthropic", "ollama"] = "anthropic"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-opus-5"            # default (smart)
    # Model routing (Bölüm 8.3) — fast: mekanik işler (SPL üretimi/düzeltme),
    # smart: nihai sentez + MITRE eşleme. Boşsa smart hepsinde kullanılır.
    # Öneri: fast=claude-sonnet-5 (ucuz işçi), smart=claude-opus-5 (nihai analiz).
    anthropic_model_fast: str = ""                    # ör. claude-sonnet-5
    anthropic_model_smart: str = ""                   # boşsa anthropic_model
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1"                    # default (smart)
    ollama_model_fast: str = ""                       # ör. llama3.2:3b
    ollama_model_smart: str = ""                      # boşsa ollama_model
    # Nihai `end_turn` cevabından sonra smart model ile bir "sentez turu"
    # koştur (kalite iyileşmesi, +1 çağrı). Fast=smart ise no-op.
    enable_smart_synthesis: bool = True

    # --- Güvenlik ---
    secret_encryption_key: str = ""          # Fernet anahtarı (prod'da zorunlu)
    require_query_approval: bool = True      # human-in-the-loop varsayılan AÇIK
    parser_check_timeout: float = 2.0        # AST denetimi için katı timeout (sn)
    parser_fail_mode: Literal["closed", "open"] = "closed"  # closed: parser cevapsızsa sorgu onaysız geçmez

    # --- Maskeleme (Bölüm 6.3) — üç kademe:
    # off           → hiçbir şey maskelenmez (lab ortamı)
    # internal_only → kişisel veri + iç ağ (RFC1918 subnet-koruyucu) maskelenir,
    #                 IOC'ler (dış IP, hash, domain) açık kalır  [kurumsal varsayılan]
    # strict        → her şey maskelenir
    masking_mode: Literal["off", "internal_only", "strict"] = "off"

    # --- JWT (Bölüm 11.2) ---
    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 60

    # --- SIEM seçimi + adapter'a özel ayarlar (v3 Faz 4) ---
    # `splunk` (varsayılan) veya `elastic`. Yeni bir adapter eklendiğinde
    # `Literal` tipine + `siem/registry.py`'ye ekle.
    siem_adapter: Literal["splunk", "elastic"] = "splunk"

    # Splunk (salt-okunur servis hesabı)
    splunk_base_url: str = ""
    splunk_token: str = ""
    splunk_verify_ssl: bool = True

    # Elastic (API key auth)
    elastic_base_url: str = ""
    elastic_api_key: str = ""
    elastic_verify_ssl: bool = True

    # --- Hunting playbook'larının hedef index'i ---
    # Playbook SPL'lerinde index adı SABİT YAZILMAZ; buradan gelir. Her kurumun
    # index isimlendirmesi farklıdır — sabit `index=main` projeyi yalnızca tek
    # bir kurulumda çalışır hâle getiriyordu (gerçek dünyada 7/7 playbook 0
    # satır döndürdü çünkü Windows logları başka index'teydi).
    # Virgülle birden fazla verilebilir: "winlog,main" → (index=winlog OR index=main)
    hunt_index: str = "main"

    # Playbook'ların zaman penceresi override'ı. Boş → her playbook kendi
    # `earliest`'ini kullanır (-1h, -24h...). Set edilirse HEPSİ bununla ezilir.
    # Statik/lab verisi için gerekli: veri tek bir zamanda toplu yüklendiyse
    # ve/veya container (UTC) ile SIEM (yerel saat) arasında fark varsa dar
    # pencereler (-1h) veriyi ıskalar. Lab için öneri: "-30d" veya "0" (tüm zaman).
    hunt_lookback: str = ""

    # --- Sınırlar — dinamik iterasyon bütçesi (Bölüm 8) ---
    max_iterations_quick: int = 2            # basit/tekil sorular
    max_iterations_deep: int = 8             # hunting / çok adımlı analiz
    max_result_rows_to_llm: int = 200        # LLM'e giden satır eşiği
    rare_event_max_rows: int = 30            # rare_events bölümü satır tavanı
    query_timeout_seconds: int = 120
    context_prune_after: int = 2             # bu adımdan eski tool result'lar özetlenir

    # --- Schema discovery (Bölüm 5.3) ---
    discovery_index_allowlist: list[str] = ["main", "winlog", "firewall", "proxy", "ot"]
    discovery_cron_hour: int = 3             # gece 03:00'te arka plan keşfi

    # --- Sorgu sonucu cache (Bölüm 11.3) ---
    # Aynı konuşmada aynı SPL tekrar üretilirse Splunk'a gitmeden cache'ten dön.
    query_result_cache_ttl_seconds: int = 300      # 5 dk
    query_result_cache_max_per_conversation: int = 20

    # --- LLM çağrı limitleri (Bölüm 11.3) ---
    # Yanlış yapılandırılmış bir cron'un fatura şişirmesini engeller.
    # Günlük soru limiti kullanıcı başına — 0 = limit yok (dev).
    per_user_daily_question_limit: int = 0

    # --- Veritabanı ---
    database_url: str = "sqlite+aiosqlite:///./soc_assistant.db"


settings = Settings()
