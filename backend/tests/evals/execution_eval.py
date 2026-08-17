"""Execution-based SPL eval koşucusu (v3 Bölüm 13.2).

Rehberin kritik metodolojisi:
> Statik eval "doğru görünen" SPL'i ölçer; execution eval "doğru çalışan" SPL'i.
> İki sonuç kümesinin BİREBİR JSON eşitliğini arama — kırılgan. İki tamamen
> doğru SPL farklı kolonlar, farklı sıralama, `stats` vs `table` üretebilir.
> Bunun yerine ANAHTAR METRİKLERİ karşılaştır.

`compare()` iki şeye bakar:
1. **row_count** (varsa) — üretilen sonucun toplam satır sayısı beklenenle eşit
   (`min_row_count` de destekli, ≥ eşleşme)
2. **must_find_values** (varsa) — tespit edilmesi GEREKEN IP/hesap/host,
   sonucun herhangi bir hücresinde geçiyor mu (kolon adından bağımsız).

Kullanım (Splunk erişimi + Ollama/Anthropic + JWT_SECRET_KEY şart):
    docker compose exec backend python -m tests.evals.execution_eval

Ya da local venv'den (backend'in .env'ini enjekte ederek):
    LLM_PROVIDER=ollama OLLAMA_BASE_URL=http://localhost:11434 \\
    OLLAMA_MODEL=llama3.1 DATABASE_URL="sqlite+aiosqlite:///:memory:" \\
    SECRET_ENCRYPTION_KEY=... JWT_SECRET_KEY=... \\
    SPLUNK_BASE_URL=https://splunk.example.local:8089 SPLUNK_TOKEN=... \\
    SPLUNK_VERIFY_SSL=false python -m tests.evals.execution_eval

Çıktı: her soru için PASS/FAIL + referans vs üretilen sonuç karşılaştırması +
genel geçme oranı.
"""
import asyncio
import json
import sys
from pathlib import Path

from app.api.deps import get_llm, get_siem
from app.llm.prompts import SIEM_TOOLS, build_system_prompt
from app.siem.base import QueryResult
from app.siem.schema_discovery import get_cached_schema

DATASET = Path(__file__).parent / "execution_dataset.jsonl"


def _first_query(resp) -> str:
    for tc in resp.tool_calls:
        if tc.name == "run_siem_query":
            return tc.arguments.get("query", "")
    return ""


def compare(generated: QueryResult, expected: dict) -> tuple[bool, str]:
    """Anahtar metrik karşılaştırması — birebir JSON eşitliği ARAMAZ."""
    # row_count kontrolü (tam eşleşme)
    if "row_count" in expected and generated.total_count != expected["row_count"]:
        return False, (f"row_count: bekleniyordu {expected['row_count']}, "
                       f"üretilen {generated.total_count}")

    # min_row_count kontrolü (>=)
    if "min_row_count" in expected and generated.total_count < expected["min_row_count"]:
        return False, (f"min_row_count: en az {expected['min_row_count']} bekleniyordu, "
                       f"üretilen {generated.total_count}")

    # must_find_values: kolondan bağımsız, satırların HERHANGİ bir hücresi
    if "must_find_values" in expected:
        all_cells = {str(v).lower() for row in generated.rows for v in row.values()}
        missing = [v for v in expected["must_find_values"]
                    if v.lower() not in all_cells]
        if missing:
            return False, f"must_find_values eksik: {missing}"

    return True, "eşleşti"


async def _run_spl(siem, spl: str) -> QueryResult | None:
    """SPL'i çalıştır, son QueryResult'ı döndür (progress'leri atla)."""
    final: QueryResult | None = None
    try:
        async for item in siem.run_query(spl, timeout=60):
            if isinstance(item, QueryResult):
                final = item
    except Exception as e:
        print(f"     ! SIEM hatası: {e}")
    return final


async def main() -> int:
    # In-memory SQLite ya da fresh Postgres senaryosunda tabloları oluştur —
    # get_siem DB'ye bakar, tablo yoksa patlar
    from app.storage.db import init_db
    await init_db()

    llm = get_llm()
    siem = await get_siem()
    schema = get_cached_schema()
    system = build_system_prompt(schema, siem.query_language)

    dataset = [json.loads(l) for l in DATASET.read_text(encoding="utf-8").splitlines() if l.strip()]
    passed = 0
    skipped = 0

    for i, case in enumerate(dataset, 1):
        q = case["question"]
        ref_spl = case["reference_spl"]
        expected = case["expected"]

        print(f"\n[{i:02d}/{len(dataset)}] {q!s:.80}")
        print(f"     Ref SPL : {ref_spl}")

        # 1) Referans SPL'i çalıştır — hedef bilinen doğru sonuç
        ref_result = await _run_spl(siem, ref_spl)
        if ref_result is None:
            print("     SKIP: referans SPL Splunk'ta koşamadı")
            skipped += 1
            continue

        # 2) LLM'e soruyu sor — SPL üretmeli
        resp = await llm.chat(
            system=system, tier="fast",
            messages=[{"role": "user", "content": q}],
            tools=SIEM_TOOLS,
        )
        gen_spl = _first_query(resp)
        if not gen_spl:
            print("     FAIL: model tool_use üretmedi")
            continue
        print(f"     Gen SPL : {gen_spl}")

        # 3) Üretilen SPL'i çalıştır
        gen_result = await _run_spl(siem, gen_spl)
        if gen_result is None:
            print("     FAIL: üretilen SPL Splunk'ta koşamadı (guard/syntax hatası olabilir)")
            continue

        # 4) Karşılaştır (anahtar metrikler)
        ok, why = compare(gen_result, expected)
        print(f"     Sonuç   : ref={ref_result.total_count} satır | "
              f"gen={gen_result.total_count} satır | {why}")
        if ok:
            passed += 1
            print("     PASS")
        else:
            print(f"     FAIL: {why}")

    total = len(dataset) - skipped
    pct = 100 * passed / total if total else 0
    print(f"\n{'='*70}")
    print(f"Sonuç: {passed}/{total} ({pct:.0f}%) — {skipped} atlandı")
    print(f"{'='*70}")

    if hasattr(siem, "aclose"):
        await siem.aclose()
    if hasattr(llm, "aclose"):
        await llm.aclose()

    return 0 if pct >= 50 else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
