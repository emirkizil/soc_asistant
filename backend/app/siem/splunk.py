"""Splunk REST API adapter — async job yönetimi (v3 Bölüm 5.2).

Splunk'ın `search/jobs` endpoint'i senkron değildir: job oluşturulur, durumu
poll edilir, bittiğinde sonuç çekilir. Adapter bunu async generator olarak
sarmalar; orchestrator progress'leri SSE'ye aktarır.

`parse_query` SPL Guard'ın AST katmanının (Bölüm 6.1) dayanağıdır:
`/services/search/parser` sorguyu ayrıştırılmış komut düğümleri olarak,
makroları GENİŞLETİLMİŞ hâlde döndürür. Çıktı okunamazsa exception
fırlatılır — guard tarafında fail-closed davranışı tetikler.
"""
import asyncio

import httpx

from app.security.spl_guard import (
    GuardVerdict,
    ParsedQuery,
    _extract_commands,
    check_query,
)
from app.siem.base import QueryProgress, QueryResult, SchemaInfo, SIEMAdapter

# Job durumu poll aralığı (sn). Testlerde küçültülerek beklemeler hızlandırılır.
POLL_INTERVAL = 1.0


class SplunkAdapter(SIEMAdapter):
    name = "splunk"
    query_language = "SPL"

    def __init__(
        self,
        base_url: str,
        token: str,
        verify_ssl: bool = True,
        client: httpx.AsyncClient | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        # Testler MockTransport'lu hazır bir client enjekte edebilir
        self.client = client or httpx.AsyncClient(
            headers={"Authorization": f"Bearer {token}"},
            verify=verify_ssl,
            timeout=30,
        )

    async def aclose(self) -> None:
        await self.client.aclose()

    # ------------------------------------------------------------------
    def regex_guard(self, query: str) -> GuardVerdict:
        """SPL için regex ön eleme — mevcut `spl_guard.check_query`'ye delege."""
        return check_query(query)

    async def test_connection(self) -> bool:
        r = await self.client.get(
            f"{self.base_url}/services/server/info",
            params={"output_mode": "json"},
        )
        return r.status_code == 200

    # ------------------------------------------------------------------
    async def validate_query(self, query: str) -> tuple[bool, str]:
        """Splunk'ın kendi parser endpoint'i ile syntax kontrolü.
        Kendi SPL parser'ını yazma — Splunk'ınki zaten var."""
        r = await self._parser_request(query)
        if r.status_code == 200:
            return True, "OK"
        try:
            msg = r.json()["messages"][0]["text"]
        except Exception:
            msg = r.text[:300]
        return False, msg

    # ------------------------------------------------------------------
    async def parse_query(self, query: str) -> ParsedQuery:
        """Parser çıktısındaki ayrıştırılmış komut listesini döndürür.

        Parser 200 döndürdüğü halde beklenen key şemasında komut çıkarılamıyorsa
        **client-side pipe-split fallback** devreye girer. Bu ideal değil (makro
        genişletme kaybolur) ama regex katmanı zaten pipe-split komutları
        denylist ile kontrol ediyor; asıl kayıp, makro içine gizlenmiş komut
        yakalamada. Splunk parser response format'ı sürümler arası değişebildiği
        için bu fallback sistemi çalışır tutmanın maliyetidir.

        Fallback bile bir şey üretemezse (boş sorgu vb.) ValueError.
        """
        r = await self._parser_request(query)
        r.raise_for_status()
        data = r.json()

        commands: list[str] = []
        for entry in data.get("entry", []):
            content = entry.get("content", {}) or {}
            # Yeni Splunk sürümlerinde `content.commands` list olabilir
            if isinstance(content.get("commands"), list):
                commands.extend(str(c).lower() for c in content["commands"] if c)
                continue
            # Eski/varyant: content.command tek string
            cmd = content.get("command")
            if not cmd:
                # Bazı sürümlerde komut adı entry adında taşınır ("search ...")
                name = str(entry.get("name", "")).strip()
                cmd = name.split()[0] if name else None
            if cmd:
                commands.append(str(cmd).lower())

        # Fallback: parser response'undan çıkaramazsak client-side pipe split
        if not commands:
            commands = _extract_commands(query)

        if not commands:
            raise ValueError("Ne parser'dan ne fallback pipe-split ile komut çıkarılamadı")
        return ParsedQuery(commands=commands)

    # ------------------------------------------------------------------
    async def run_query(self, query: str, timeout: int = 120):
        q = self._normalize(query)

        # 1) Job oluştur
        r = await self.client.post(
            f"{self.base_url}/services/search/jobs",
            data={"search": q, "output_mode": "json", "exec_mode": "normal"},
        )
        r.raise_for_status()
        sid = r.json()["sid"]

        # 2) Poll et — her turda progress yield et
        elapsed = 0.0
        while True:
            await asyncio.sleep(POLL_INTERVAL)
            elapsed += POLL_INTERVAL
            jr = await self.client.get(
                f"{self.base_url}/services/search/jobs/{sid}",
                params={"output_mode": "json"},
            )
            content = jr.json()["entry"][0]["content"]
            state = content["dispatchState"]  # QUEUED, RUNNING, DONE, FAILED
            yield QueryProgress(
                state=state,
                scanned=int(content.get("scanCount", 0)),
                message=f"{content.get('scanCount', 0)} event tarandı",
            )
            if state == "DONE":
                break
            if state == "FAILED":
                raise RuntimeError(f"Splunk job FAILED (sid={sid})")
            if elapsed > timeout:
                # Job'ı iptal et, kaynak bırakma
                await self.client.post(
                    f"{self.base_url}/services/search/jobs/{sid}/control",
                    data={"action": "cancel"},
                )
                raise TimeoutError(f"Sorgu {timeout}s içinde bitmedi")

        # 3) Sonuçları çek
        rr = await self.client.get(
            f"{self.base_url}/services/search/jobs/{sid}/results",
            params={"output_mode": "json", "count": 0},
        )
        data = rr.json()
        rows = data.get("results", [])
        fields = [f["name"] for f in data.get("fields", [])]
        yield QueryResult(rows=rows, total_count=len(rows), fields=fields)

    # ------------------------------------------------------------------
    async def discover_schema(self) -> SchemaInfo:
        """Keşif sorgularını koşar ve cache'i tazeler (Bölüm 5.3).

        Normal akışta bu metodu kullanıcı isteği DEĞİL, zamanlanmış arka plan
        job'ı çağırır; orchestrator her zaman cache'ten okur.
        """
        from app.siem.schema_discovery import refresh_schema_cache

        return await refresh_schema_cache(self)

    # ------------------------------------------------------------------
    async def _parser_request(self, query: str) -> httpx.Response:
        """Parser endpoint'e istek — POST form-encoded (uzun sorgular için
        Splunk'ın önerdiği biçim; bazı sürümler GET'e 405 döner)."""
        return await self.client.post(
            f"{self.base_url}/services/search/parser",
            data={"q": self._normalize(query), "output_mode": "json"},
        )

    @staticmethod
    def _normalize(query: str) -> str:
        """SPL "search" ile başlamıyorsa başına ekler (REST API gerektirir)."""
        q = query.strip()
        return q if q.startswith(("search ", "|")) else f"search {q}"
