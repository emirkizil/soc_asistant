"""Elastic (Elasticsearch) adapter — ES|QL kullanır (v3 Faz 4).

`SIEMAdapter` interface'ini birebir uygular. Orchestrator ve tüm hunting/
guard/summarizer katmanları hiçbir değişiklik olmadan çalışır — abstraction'ın
kanıtı.

ES|QL avantajları (SPL'e göre):
- Senkron endpoint (`POST /_query`) — async job yönetimi yok, tek çağrı
- Read-only bir dil — DELETE/UPDATE yok, DENY komut ihtiyacı az
- Piped syntax SPL'e yapı olarak benziyor: `FROM x | WHERE ... | STATS ...`

Cevap formatı: `{"columns": [{"name","type"}, ...], "values": [[...], [...]]}`
Bunu `QueryResult` `rows: list[dict]` yapısına çeviriyoruz — orchestrator ve
summarizer değişmez.

Auth: Elastic API key (`Authorization: ApiKey <base64>`).
"""
import re

import httpx

from app.security.spl_guard import GuardVerdict, ParsedQuery
from app.siem.base import QueryProgress, QueryResult, SchemaInfo, SIEMAdapter

# ES|QL komut sözlüğü — parse_query için pipe-split komut çıkarma
# Not: ES|QL read-only olduğundan DENY komut listesi boş; ama gelecek genişlemelere
# karşı yapı hazır (ör. `DROP INDEX` gelirse eklenir).
ESQL_DENY_COMMANDS: set[str] = set()


class ElasticAdapter(SIEMAdapter):
    name = "elastic"
    query_language = "ES|QL"

    def __init__(
        self,
        base_url: str,
        api_key: str,
        verify_ssl: bool = True,
        client: httpx.AsyncClient | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        headers = {"Authorization": f"ApiKey {api_key}"} if api_key else {}
        self.client = client or httpx.AsyncClient(
            headers=headers, verify=verify_ssl, timeout=30,
        )

    async def aclose(self) -> None:
        await self.client.aclose()

    # ------------------------------------------------------------------
    async def test_connection(self) -> bool:
        r = await self.client.get(f"{self.base_url}/")
        return r.status_code == 200

    # ------------------------------------------------------------------
    def regex_guard(self, query: str) -> GuardVerdict:
        """ES|QL için hızlı lokal ön eleme.

        Kurallar (SPL'in DENY_COMMANDS / earliest zorunluluğundan farklı):
        - Sorgu FROM/ROW/SHOW ile başlamalı (ES|QL generating commands)
        - Zaman filtresi zorunlu: `@timestamp` içermeli VEYA `LIMIT` bulunmalı
          (küçük sorguları hızla döndürmek için LIMIT muafiyet)
        - Subquery derinliği: ES|QL parantezli subquery henüz yok — kural gereksiz
        - DENY_COMMANDS: şimdilik boş (ES|QL read-only)
        """
        stripped = query.strip()
        upper = stripped.upper()
        if not upper.startswith(("FROM ", "ROW ", "SHOW ")):
            return GuardVerdict(False, "ES|QL sorgusu FROM, ROW veya SHOW ile başlamalı", [])

        # Zaman filtresi zorunluluğu (ES|QL'de earliest= yok)
        if "@timestamp" not in stripped and "LIMIT" not in upper:
            return GuardVerdict(
                False,
                "ES|QL sorgusunda `@timestamp` üzerinde zaman filtresi veya "
                "`LIMIT` bulunmalı (tam tarama yasak)", [],
            )

        # Pipe-split komut denylist kontrolü (şimdilik boş, gelecek genişlemeler için)
        commands = _extract_esql_commands(stripped)
        for cmd in commands:
            if cmd in ESQL_DENY_COMMANDS:
                return GuardVerdict(False, f"Yasaklı ES|QL komutu: '{cmd}'", [])

        return GuardVerdict(True, "OK", [])

    # ------------------------------------------------------------------
    async def validate_query(self, query: str) -> tuple[bool, str]:
        """Sorguyu ÇALIŞTIRMADAN sözdizimi kontrolü. Elastic'te dedicated
        parse endpoint'i yok — kısa deneme (küçük LIMIT) sözdizimini doğrular.
        Uzun tarama olmasın diye `LIMIT 1` ekleriz (fail'de anlamsız değil).
        """
        probe = self._with_limit_probe(query)
        r = await self.client.post(f"{self.base_url}/_query",
                                     json={"query": probe})
        if r.status_code == 200:
            return True, "OK"
        try:
            msg = r.json().get("error", {}).get("root_cause", [{}])[0] \
                            .get("reason", r.text[:300])
        except Exception:
            msg = r.text[:300]
        return False, msg

    # ------------------------------------------------------------------
    async def parse_query(self, query: str) -> ParsedQuery:
        """ES|QL parse — makro genişletme yok, string parse yeterli.

        SPL'de parser'a gitmemizin sebebi makro genişletme (`` `macro` ``)
        güvenlik açığıydı. ES|QL'de makro yok, pipe-split güvenli. Yine de
        boş sorguda exception (fail-closed).
        """
        commands = _extract_esql_commands(query)
        if not commands:
            raise ValueError("ES|QL sorgusu boş — komut çıkarılamadı")
        return ParsedQuery(commands=commands)

    # ------------------------------------------------------------------
    async def run_query(self, query: str, timeout: int = 120):
        """Senkron `POST /_query` — SPL gibi async job yok.
        Uyumluluk için tek bir QueryProgress + sonunda QueryResult yield eder.
        """
        yield QueryProgress(state="RUNNING", scanned=0,
                             message="ES|QL çalıştırılıyor")
        r = await self.client.post(
            f"{self.base_url}/_query",
            json={"query": query},
            timeout=timeout,
        )
        if r.status_code != 200:
            try:
                msg = r.json().get("error", {}).get("root_cause", [{}])[0].get("reason", r.text)
            except Exception:
                msg = r.text[:300]
            raise RuntimeError(f"Elastic sorgu hatası: {msg}")

        data = r.json()
        columns = [c["name"] for c in data.get("columns", [])]
        rows = [dict(zip(columns, row)) for row in data.get("values", [])]
        yield QueryResult(rows=rows, total_count=len(rows), fields=columns)

    # ------------------------------------------------------------------
    async def discover_schema(self) -> SchemaInfo:
        """Elastic'te index listesi (`_cat/indices`) + host örneği (ES|QL)."""
        indexes: list[str] = []
        try:
            r = await self.client.get(f"{self.base_url}/_cat/indices",
                                        params={"format": "json"})
            if r.status_code == 200:
                indexes = [i["index"] for i in r.json()
                           if not i["index"].startswith(".")]      # sistem indekslerini at
        except Exception:
            pass

        hosts: list[str] = []
        try:
            r = await self.client.post(f"{self.base_url}/_query", json={
                "query": "FROM logs-* | STATS COUNT(*) BY host.name | LIMIT 50",
            })
            if r.status_code == 200:
                data = r.json()
                cols = [c["name"] for c in data.get("columns", [])]
                if "host.name" in cols:
                    idx = cols.index("host.name")
                    hosts = [v[idx] for v in data.get("values", []) if v[idx]]
        except Exception:
            pass

        return SchemaInfo(
            indexes=indexes, sourcetypes={}, common_fields={}, hosts=hosts,
        )

    # ------------------------------------------------------------------
    def _with_limit_probe(self, query: str) -> str:
        """validate_query için — sorguya LIMIT 1 ekle, ağır tarama olmasın."""
        stripped = query.rstrip().rstrip(";")
        # Zaten LIMIT varsa dokunma
        if re.search(r"\bLIMIT\s+\d+", stripped, re.IGNORECASE):
            return stripped
        return f"{stripped} | LIMIT 1"


# ---------------------------------------------------------------------------
def _extract_esql_commands(esql: str) -> list[str]:
    """Pipe ile ayrılmış her segmentin ilk kelimesini UPPER olarak döndür.

    ES|QL komutları: FROM, WHERE, STATS, EVAL, KEEP, DROP, RENAME, SORT,
    LIMIT, MV_EXPAND, ENRICH, ROW, SHOW, DISSECT, GROK, LOOKUP JOIN, vb.
    """
    commands: list[str] = []
    for segment in esql.split("|"):
        seg = segment.strip()
        if not seg:
            continue
        first = re.split(r"\s+", seg, maxsplit=1)[0].upper()
        commands.append(first)
    return commands
