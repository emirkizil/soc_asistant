"""AI SOC Assistant — MCP Server sarmalayıcısı (v3 Faz 5).

Aynı çekirdeği (SplunkAdapter + SPL Guard + summarizer + hunting playbooks)
Model Context Protocol üzerinden Claude Desktop'a (ve diğer MCP istemcilerine)
expose eder. Web arayüzünü hiç kurmadan Splunk tool'larını LLM'e bağlamak
isteyenler için.

Kritik güvenlik: MCP senaryosunda LLM istemci tarafındadır (ör. Claude Desktop),
yani bizim orchestrator + prompt injection savunması devre dışıdır. AMA:
- SPL Guard aynen geçerlidir — her sorgu regex + AST + fail-closed'dan geçer
- Splunk servis hesabı salt-okunur (RBAC) — guard bypass'lansa bile
  `delete`/`rest`/`collect` capability'leri hesap seviyesinde YOK
- Sonuçlar maskeleyiciden geçer (kişisel veri + iç ağ subnet-koruyucu)

Kurulum (Claude Desktop `~/.config/claude/claude_desktop_config.json`):

    {
      "mcpServers": {
        "soc-assistant": {
          "command": "python",
          "args": ["-m", "server"],
          "cwd": "/path/to/soc_asistant/mcp-server",
          "env": {
            "SPLUNK_BASE_URL": "https://splunk:8089",
            "SPLUNK_TOKEN": "eyJ...",
            "SPLUNK_VERIFY_SSL": "false",
            "MASKING_MODE": "internal_only",
            "PYTHONPATH": "/path/to/soc_asistant/backend"
          }
        }
      }
    }
"""
import json
import os
import sys
from typing import Any

# Backend paket yolunu ekle — mcp-server bağımsız çalışır ama çekirdeği
# backend/ altındaki app'ten import eder
_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend"))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from mcp.server.fastmcp import FastMCP        # noqa: E402

from app.config import settings                # noqa: E402
from app.hunting.playbooks import PLAYBOOKS    # noqa: E402
from app.hunting.scanner import run_hunt       # noqa: E402
from app.llm.base import LLMProvider, LLMResponse  # noqa: E402
from app.security.masking import Masker        # noqa: E402
from app.security.spl_guard import SPLGuard    # noqa: E402
from app.siem.base import QueryResult          # noqa: E402
from app.siem.splunk import SplunkAdapter      # noqa: E402
from app.summarizer import summarize_result    # noqa: E402


mcp = FastMCP("soc-assistant")

_adapter: SplunkAdapter | None = None
_guard: SPLGuard | None = None
_masker: Masker | None = None


def _get_adapter() -> SplunkAdapter:
    global _adapter, _guard, _masker
    if _adapter is None:
        if not settings.splunk_base_url or not settings.splunk_token:
            raise RuntimeError(
                "MCP server için SPLUNK_BASE_URL ve SPLUNK_TOKEN ortam "
                "değişkenleri şart."
            )
        _adapter = SplunkAdapter(
            base_url=settings.splunk_base_url,
            token=settings.splunk_token,
            verify_ssl=settings.splunk_verify_ssl,
        )
        _guard = SPLGuard(_adapter)
        _masker = (Masker(mode=settings.masking_mode)
                   if settings.masking_mode != "off" else None)
    return _adapter


@mcp.tool()
async def run_splunk_query(query: str) -> str:
    """Splunk üzerinde güvenlik denetiminden geçirilmiş bir SPL sorgusu çalıştırır.

    Guard (regex + AST + fail-closed) yıkıcı komutları reddeder. Sonuç
    özetlenir; kişisel veri ve iç ağ subnet-koruyucu maskelenir. Zaman
    aralığı (earliest=) zorunludur.
    """
    adapter = _get_adapter()
    guard = _guard
    masker = _masker
    assert guard is not None

    verdict = await guard.check(query)
    if not verdict.allowed:
        return f"SORGU REDDEDİLDİ (güvenlik denetimi): {verdict.reason}"

    final: QueryResult | None = None
    try:
        async for item in adapter.run_query(query, timeout=settings.query_timeout_seconds):
            if isinstance(item, QueryResult):
                final = item
    except TimeoutError:
        return "SORGU ZAMAN AŞIMI: zaman aralığını daralt veya stats ile özetle."
    except Exception as e:
        return f"SORGU HATASI: {e}"

    if final is None:
        return "SORGU HATASI: SIEM sonuç döndürmedi."

    summary = summarize_result(final, max_rows=settings.max_result_rows_to_llm)
    rows = summary.rows
    if masker:
        rows = masker.mask_rows(rows)

    payload: dict[str, Any] = {
        "total_count": final.total_count,
        "returned_count": len(rows),
        "truncated": summary.truncated,
        "fields": final.fields,
        "sample_rows": rows,
        "top_values": summary.stats,
    }
    if summary.rare_rows:
        payload["rare_events"] = {
            "rows": (masker.mask_rows(summary.rare_rows) if masker else summary.rare_rows),
            "reasons": summary.rare_reasons,
        }
    if verdict.warnings:
        payload["warnings"] = verdict.warnings
    return json.dumps(payload, ensure_ascii=False, indent=2)


@mcp.tool()
async def get_siem_schema() -> str:
    """SIEM ortamındaki index, sourcetype, host ve alan envanterini döndürür.
    Doğru SPL üretmeye yardım eder — model tahmin yerine bilgiyle yazar.
    """
    adapter = _get_adapter()
    schema = await adapter.discover_schema()
    return json.dumps({
        "indexes": schema.indexes,
        "sourcetypes": schema.sourcetypes,
        "hosts": schema.hosts[:30],
        "common_fields": schema.common_fields,
    }, ensure_ascii=False, indent=2)


@mcp.tool()
async def list_hunting_playbooks() -> str:
    """Hazır 7 hunting playbook'unu (brute force, Kerberoasting, AS-REP,
    lateral movement, account lockout, new account, priv esc) listeler.
    """
    return json.dumps([
        {
            "id": p.id, "name": p.name, "description": p.description,
            "mitre_techniques": p.mitre_techniques,
            "default_severity": p.default_severity,
        }
        for p in PLAYBOOKS
    ], ensure_ascii=False, indent=2)


class _NoopLLM(LLMProvider):
    async def chat(self, system, messages, tools=None, tier="smart"):
        return LLMResponse(
            text="[MCP: konsolide brifing istemci LLM'ine bırakıldı]",
            tool_calls=[], stop_reason="end_turn",
        )


@mcp.tool()
async def run_hunt_scan(playbook_ids: list[str] | None = None) -> str:
    """Otomatik tarama modunu çalıştırır — verilen playbook'ları (yoksa
    hepsini) koşturur, bulguları yapısal olarak döndürür. Konsolide brifingi
    Claude Desktop kendisi yazar (bu tool sadece ham findings verir).
    """
    adapter = _get_adapter()
    masker = _masker
    findings: list[dict] = []
    async for ev in run_hunt(
        llm=_NoopLLM(), siem=adapter, user_id="mcp",
        conversation_id="mcp-hunt", masker=masker, playbook_ids=playbook_ids,
    ):
        if ev.type == "hunt_playbook_result":
            findings.append(ev.data)
    return json.dumps({"findings": findings}, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    mcp.run()
