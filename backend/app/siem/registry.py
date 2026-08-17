"""SIEM adapter factory / kayıt (v3 Bölüm 5).

Yeni adapter ekleme rehberi:
1. `app/siem/<name>.py` — `SIEMAdapter` interface'ini uygulayan sınıf yaz.
2. Config'e adapter-özel ayarlar (`<name>_base_url`, `<name>_api_key` vb.) ekle.
3. Aşağıdaki `_ADAPTERS` sözlüğüne bir factory kaydı ekle.
4. Orchestrator, hunting, guard, summarizer'a **hiçbir şey dokunma** — interface
   üzerinden çalışırlar.

Bu dosya rehberdeki "abstraction'ın kanıtı" iddiasının somut kanıtı.
"""
from collections.abc import Callable

from app.config import Settings
from app.siem.base import SIEMAdapter
from app.siem.elastic import ElasticAdapter
from app.siem.splunk import SplunkAdapter


def _splunk_from_settings(s: Settings) -> SIEMAdapter:
    if not s.splunk_base_url or not s.splunk_token:
        raise ValueError(
            "Splunk yapılandırılmamış — .env'de SPLUNK_BASE_URL ve SPLUNK_TOKEN tanımlayın."
        )
    return SplunkAdapter(
        base_url=s.splunk_base_url,
        token=s.splunk_token,
        verify_ssl=s.splunk_verify_ssl,
    )


def _elastic_from_settings(s: Settings) -> SIEMAdapter:
    if not s.elastic_base_url or not s.elastic_api_key:
        raise ValueError(
            "Elastic yapılandırılmamış — .env'de ELASTIC_BASE_URL ve "
            "ELASTIC_API_KEY tanımlayın."
        )
    return ElasticAdapter(
        base_url=s.elastic_base_url,
        api_key=s.elastic_api_key,
        verify_ssl=s.elastic_verify_ssl,
    )


_ADAPTERS: dict[str, Callable[[Settings], SIEMAdapter]] = {
    "splunk": _splunk_from_settings,
    "elastic": _elastic_from_settings,
}


def build_adapter(name: str, settings: Settings) -> SIEMAdapter:
    factory = _ADAPTERS.get(name.lower())
    if factory is None:
        raise ValueError(
            f"Bilinmeyen SIEM adapter'ı: '{name}'. "
            f"Geçerli değerler: {', '.join(sorted(_ADAPTERS))}"
        )
    return factory(settings)


def available_adapters() -> list[str]:
    return sorted(_ADAPTERS.keys())
