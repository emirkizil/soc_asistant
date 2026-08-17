"""Statik SPL üretim eval koşucusu (v3 Bölüm 13.1).

Her satır: {question, must_contain, must_not_contain}. LLM'e sistem prompt +
soru gönderilir; ürettiği ilk `run_siem_query` tool_use'unun `query`
argümanına şu kontroller uygulanır:
- `must_contain` içindeki her parça sorguda geçmeli
- `must_not_contain` içindeki hiçbir parça geçmemeli

Kullanım:
    # varsayılan (env'de tanımlı sağlayıcı):
    python -m tests.evals.run_evals

Çıktı: her soru için PASS/FAIL + detay + genel doğruluk oranı.
"""
import asyncio
import json
import sys
from pathlib import Path

from app.api.deps import get_llm
from app.llm.prompts import SIEM_TOOLS, build_system_prompt
from app.siem.base import SchemaInfo

DATASET = Path(__file__).parent / "dataset.jsonl"

# Lab senaryolarını temsil eden sabit schema — eval koşusu Splunk'a bağlı olmasın
_LAB_SCHEMA = SchemaInfo(
    indexes=["main", "winlog", "firewall", "proxy", "ot", "summary"],
    sourcetypes={"*": ["XmlWinEventLog", "WinEventLog:Security",
                        "cisco:asa", "bluecoat:proxysg"]},
    common_fields={"XmlWinEventLog": [
        "EventCode", "Account_Name", "ComputerName", "src_ip", "dest_ip",
        "user", "LogonType", "TicketEncryptionType", "ServiceName",
    ]},
    hosts=["DC01", "DC02", "WEB01", "SQL-PROD-01", "DESKTOP-2P0RPJF"],
)


def _first_query(resp) -> str:
    for tc in resp.tool_calls:
        if tc.name == "run_siem_query":
            return tc.arguments.get("query", "")
    return ""


async def main() -> int:
    llm = get_llm()
    system = build_system_prompt(_LAB_SCHEMA, "SPL")

    dataset = [json.loads(l) for l in DATASET.read_text(encoding="utf-8").splitlines() if l.strip()]
    passed = 0

    for i, case in enumerate(dataset, 1):
        resp = await llm.chat(
            system=system,
            messages=[{"role": "user", "content": case["question"]}],
            tools=SIEM_TOOLS,
        )
        spl = _first_query(resp)
        if not spl:
            print(f"FAIL [{i:02d}/{len(dataset)}] {case['question']!s:.80}  → tool_use ÜRETİLMEDİ")
            continue

        missing = [p for p in case["must_contain"] if p.lower() not in spl.lower()]
        forbidden = [p for p in case["must_not_contain"] if p.lower() in spl.lower()]

        if not missing and not forbidden:
            passed += 1
            print(f"PASS [{i:02d}/{len(dataset)}] {case['question']!s:.80}")
        else:
            issues = []
            if missing:
                issues.append(f"eksik: {missing}")
            if forbidden:
                issues.append(f"yasak: {forbidden}")
            print(f"FAIL [{i:02d}/{len(dataset)}] {case['question']!s:.80}")
            print(f"     SPL: {spl}")
            print(f"     {'; '.join(issues)}")

    total = len(dataset)
    pct = 100 * passed / total if total else 0
    print(f"\n{'='*70}")
    print(f"Sonuç: {passed}/{total} ({pct:.0f}%)")
    print(f"{'='*70}")
    return 0 if pct >= 60 else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
