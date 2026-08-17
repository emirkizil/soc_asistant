"""Index/sourcetype/field keşfi + cache — arka plan job'ı (v3 Bölüm 5.3).

Tasarım kararları:
1. Keşif kullanıcı isteğinde değil, APScheduler ile gece (varsayılan 03:00)
   çalışan zamanlanmış job'da koşar; `/api/ask` her zaman cache'ten okur.
2. `| metadata` ve `| eventcount summarize=false` UCUZDUR (event taramaz).
   Asıl pahalı olan `fieldsummary`dir: index allowlist + dar zaman aralığı
   + `head` örneklemi ZORUNLU.
3. `index=*` yerine allowlist (`settings.discovery_index_allowlist`).
"""
import json
import time
from pathlib import Path

from apscheduler.schedulers.asyncio import AsyncIOScheduler

from app.config import settings
from app.siem.base import QueryResult, SchemaInfo, SIEMAdapter

CACHE_TTL = 26 * 3600      # nightly job + pay: 26 saat
CACHE_PATH = Path("./schema_cache.json")


def _discovery_queries() -> dict[str, str]:
    allow = settings.discovery_index_allowlist
    idx_filter = "index IN (" + ", ".join(allow) + ")"
    return {
        # UCUZ (metadata bazlı — event taramaz, geniş kapsam sorun değil):
        "indexes": "| eventcount summarize=false index=* | dedup index | table index",
        "sourcetypes": "| metadata type=sourcetypes index=* | table sourcetype",
        "hosts": "| metadata type=hosts index=* | head 50 | table host",
        # PAHALI (event tarar — allowlist + dar zaman + örneklem ZORUNLU):
        "fields_win": (
            f"search {idx_filter} sourcetype=XmlWinEventLog earliest=-1h "
            "| head 1000 | fieldsummary | where count > 100 | table field"
        ),
    }


async def refresh_schema_cache(adapter: SIEMAdapter) -> SchemaInfo:
    """Arka plan job'ının çağırdığı asıl keşif fonksiyonu."""
    results: dict[str, list[str]] = {}
    for key, q in _discovery_queries().items():
        try:
            async for item in adapter.run_query(q, timeout=60):
                if isinstance(item, QueryResult):
                    col = item.fields[0] if item.fields else None
                    results[key] = [r.get(col, "") for r in item.rows if col]
        except Exception:
            results[key] = []   # tek sorgunun hatası tüm keşfi düşürmesin

    schema = SchemaInfo(
        indexes=results.get("indexes", []),
        sourcetypes={"*": results.get("sourcetypes", [])},
        common_fields={"XmlWinEventLog": results.get("fields_win", [])},
        hosts=results.get("hosts", []),
    )
    CACHE_PATH.write_text(
        json.dumps({"ts": time.time(), "schema": schema.__dict__}, ensure_ascii=False),
        encoding="utf-8",
    )
    return schema


def get_cached_schema() -> SchemaInfo | None:
    """Orchestrator'ın kullandığı hızlı yol — asla Splunk'a gitmez."""
    if not CACHE_PATH.exists():
        return None
    cached = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
    if time.time() - cached["ts"] > CACHE_TTL:
        return None
    return SchemaInfo(**cached["schema"])


def schedule_discovery(scheduler: AsyncIOScheduler, adapter: SIEMAdapter) -> None:
    """FastAPI lifespan içinde çağrılır — nightly keşif job'ını kurar."""
    scheduler.add_job(
        refresh_schema_cache, "cron",
        hour=settings.discovery_cron_hour, args=[adapter],
        id="schema_discovery", replace_existing=True,
    )
