"""SIEMAdapter abstract interface (v3 Bölüm 5.1).

Orchestrator hiçbir zaman "Splunk" bilmez; yalnızca bu sözleşmeyi bilir.
Yeni bir SIEM (Elastic, Wazuh...) desteklemek = bu sınıfı uygulamak.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import AsyncIterator

from app.security.spl_guard import GuardVerdict, ParsedQuery


@dataclass
class QueryResult:
    rows: list[dict]
    total_count: int
    fields: list[str]
    truncated: bool = False
    stats: dict = field(default_factory=dict)   # alan dağılımları vb.


@dataclass
class QueryProgress:
    state: str          # QUEUED | RUNNING | DONE | FAILED
    scanned: int = 0    # taranan event sayısı
    message: str = ""


@dataclass
class SchemaInfo:
    indexes: list[str]
    sourcetypes: dict[str, list[str]]   # index -> sourcetype listesi
    common_fields: dict[str, list[str]] # sourcetype -> alan listesi
    hosts: list[str]


class SIEMAdapter(ABC):
    """Tüm SIEM adapter'larının uygulaması gereken sözleşme."""

    name: str            # "splunk", "elastic", ...
    query_language: str  # "SPL", "ES|QL", ...

    @abstractmethod
    async def test_connection(self) -> bool: ...

    @abstractmethod
    async def validate_query(self, query: str) -> tuple[bool, str]:
        """Sorguyu ÇALIŞTIRMADAN sözdizimi kontrolü yapar."""

    @abstractmethod
    def regex_guard(self, query: str) -> GuardVerdict:
        """Hızlı lokal ön eleme — dile özel regex/yapısal kurallar.

        Her adapter kendi dil kurallarını bilir (SPL denylist, ES|QL zaman
        filtresi vb.). Orchestrator dil-agnostiktir; sadece `siem.regex_guard`
        çağırır. AST katmanı `parse_query`'ye dayanır ve zaten polimorfiktir.
        """

    @abstractmethod
    async def parse_query(self, query: str) -> ParsedQuery:
        """Sorguyu parser'a gönderir, AYRIŞTIRILMIŞ komut listesini döndürür.

        SPL Guard'ın AST katmanı (Bölüm 6.1) bu metoda dayanır: makrolar
        genişletilmiş hâlde döner, gizlenmiş komutlar burada görünür olur.
        Parser çıktısı okunamazsa exception fırlatılmalıdır (fail-closed).
        """

    @abstractmethod
    def run_query(
        self, query: str, timeout: int
    ) -> AsyncIterator[QueryProgress | QueryResult]:
        """Async generator: önce QueryProgress'ler, en sonda QueryResult yield eder."""

    @abstractmethod
    async def discover_schema(self) -> SchemaInfo: ...
