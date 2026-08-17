"""Büyük sonuç kümesi özetleyici + rare event detection (v3 Bölüm 9).

Sorgu 50.000 satır dönerse hepsi LLM'e gidemez. Ama "ilk N satır + top-5
dağılım" tek başına tehlikelidir: güvenlikte sinyal çoğu zaman AZINLIKTADIR —
tek anomalik satır top-N özetinde kaybolursa false negative üretilir.
Strateji üç bileşen:

1. İlk N satır (bağlam)
2. Alan dağılımı (kesilen kısmın istatistiksel hissi)
3. Rare events — nadir görülen değer taşıyan satırlar ayrı bölümde

Rare event detection'ın iki tuzağı ve çözümleri:
- High cardinality: `_time`, `src_port`, `session_id` gibi alanlar doğal
  olarak benzersizdir. Çözüm: (a) statik alan allowlist'i, (b) allowlist'te
  olsa bile `unique/total > CARDINALITY_CEILING` ise alan otomatik elenir.
- Taşma: nadir satırlar da kalabalıklaşabilir → `rare_cap` tavanı + dedupe.
"""
from collections import Counter
from dataclasses import dataclass, field

from app.siem.base import QueryResult

# Rare analizi SADECE bu alanlarda koşar (anomali sinyali taşıyan alanlar).
# _time, src_port, session_id gibi doğal-benzersiz alanlar bilinçli olarak DIŞARIDA.
RARE_FIELD_ALLOWLIST = {
    "command_line", "CommandLine", "process_name", "Image", "ParentImage",
    "user", "Account_Name", "src_user", "dest_ip", "dest", "user_agent",
    "EventCode", "signature", "url", "ServiceName", "TicketEncryptionType",
}
CARDINALITY_CEILING = 0.5   # unique/total bu oranı aşarsa alan rare hesabından düşer
RARE_FREQ_THRESHOLD = 2     # ≤2 kez görülen değer "nadir"


@dataclass
class Summary:
    rows: list[dict]
    truncated: bool
    stats: dict                                  # alan başına top-5 dağılım
    rare_rows: list[dict] = field(default_factory=list)
    rare_reasons: list[str] = field(default_factory=list)  # hangi alan/değer nadirdi


def summarize_result(result: QueryResult, max_rows: int = 200,
                     rare_cap: int = 30) -> Summary:
    total = max(result.total_count, 1)
    truncated = result.total_count > max_rows
    head_rows = result.rows[:max_rows]

    stats: dict = {}
    rare_rows: list[dict] = []
    rare_reasons: list[str] = []
    seen_row_ids: set[int] = set()

    for f in result.fields:
        if f.startswith("_"):                    # _raw, _time, _cd vb. iç alanlar
            continue
        counter = Counter(str(r.get(f, "")) for r in result.rows)

        # Genel dağılım özeti (her alan için)
        if len(counter) > 1:
            stats[f] = {
                "unique": len(counter),
                "top": [{"value": v, "count": c} for v, c in counter.most_common(5)],
            }

        # Rare analizi: allowlist + cardinality çifte filtresi
        if f not in RARE_FIELD_ALLOWLIST:
            continue
        if len(counter) / total > CARDINALITY_CEILING:
            continue                             # ID-benzeri alan — otomatik elendi

        rare_values = {v for v, c in counter.items() if c <= RARE_FREQ_THRESHOLD and v}
        if not rare_values:
            continue
        for r in result.rows:
            if len(rare_rows) >= rare_cap:
                break
            if str(r.get(f, "")) in rare_values and id(r) not in seen_row_ids:
                rare_rows.append(r)
                seen_row_ids.add(id(r))
                rare_reasons.append(f"{f}={r.get(f)} (yalnızca "
                                    f"{counter[str(r.get(f))]} kez görüldü)")

    return Summary(rows=head_rows, truncated=truncated, stats=stats,
                   rare_rows=rare_rows, rare_reasons=rare_reasons)
