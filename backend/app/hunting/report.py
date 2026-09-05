"""Hunt bulgularını Markdown raporuna çeviren formatter (v3 Faz 4).

Rapor iki bölümden oluşur:
1. **LLM konsolide brifing** — smart tier'ın yazdığı SOC brifingi
2. **Her playbook detayı** — MITRE badge'ları + severity + baseline + örnek satırlar

Markdown çıktısı `text/markdown` olarak indirilebilir, dosya olarak
paylaşılabilir. GitHub/Slack'te doğrudan render edilir.
"""
from datetime import datetime, timezone
from typing import Any


def _severity_badge(sev: str) -> str:
    icons = {"düşük": "🟢", "orta": "🟡", "yüksek": "🟠", "kritik": "🔴"}
    return f"{icons.get(sev, '⚪')} **{sev.upper()}**"


def _mitre_link(tid: str) -> str:
    """T1558.003 → https://attack.mitre.org/techniques/T1558/003/"""
    url = f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"
    return f"[{tid}]({url})"


def _fmt_baseline(bl: dict[str, Any] | None) -> str:
    if not bl:
        return ""
    pct = bl.get("delta_pct")
    dev = bl.get("is_deviation")
    samples = bl.get("samples", 0)
    avg = bl.get("avg", 0)
    if dev:
        badge = "📈 **BASELINE'DAN SAPMA**"
    else:
        badge = "📊 Baseline"
    return (f"- {badge}: son {samples} günün ortalaması "
            f"{avg} → bugün {'yeni anomali' if pct is None else f'%{pct}'}\n")


def _fmt_sample(rows: list[dict]) -> str:
    if not rows:
        return "_(örnek satır yok)_"
    # Tablo başlıkları için ilk satırın anahtarlarını kullan
    cols = list(rows[0].keys())
    header = "| " + " | ".join(cols) + " |\n"
    sep = "| " + " | ".join(["---"] * len(cols)) + " |\n"
    body = ""
    for r in rows[:5]:
        body += "| " + " | ".join(str(r.get(c, "")).replace("|", "\\|") for c in cols) + " |\n"
    return header + sep + body


def build_markdown_report(
    findings: list[dict], report_text: str, conversation_id: str,
    created_at: datetime | None = None,
) -> str:
    """Findings + LLM brifingi → tam Markdown raporu."""
    ts = (created_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    total = len(findings)
    positive = [f for f in findings if f.get("is_finding")]
    errored = [f for f in findings if f.get("error")]
    critical = [f for f in positive if f.get("severity") == "kritik"]
    high = [f for f in positive if f.get("severity") == "yüksek"]

    md = [
        f"# AI SOC Assistant — Otomatik Tarama Raporu",
        f"",
        f"- **Konuşma:** `{conversation_id}`",
        f"- **Tarih:** {ts}",
        f"- **Playbook:** {total} koşuldu, **{len(positive)} bulgu**, {len(errored)} hata",
        f"- **Kritik:** {len(critical)} · **Yüksek:** {len(high)}",
        f"",
        f"---",
        f"",
        f"## 📋 Konsolide Brifing",
        f"",
        report_text or "_(brifing üretilmedi)_",
        f"",
        f"---",
        f"",
        f"## 🔬 Playbook Detayları",
        f"",
    ]

    # Sıra: bulgular → doğrulanamayanlar → temizler → hatalar
    order = {"kritik": 0, "yüksek": 1, "orta": 2, "düşük": 3}

    def _rank(f: dict) -> int:
        if f.get("is_finding"):
            return 0
        if f.get("error"):
            return 3
        if f.get("unverified"):
            return 1
        return 2

    sorted_findings = sorted(
        findings,
        key=lambda f: (_rank(f), order.get(f.get("severity") or "düşük", 9)),
    )

    for f in sorted_findings:
        pid = f.get("playbook_id", "?")
        name = f.get("playbook_name", pid)
        mitre = f.get("mitre") or []
        row_count = f.get("row_count", 0)
        # Bulgu olmayanlarda severity None gelir (sahte alarm önlemi) — badge
        # zaten sadece is_finding dalında basılır, burada güvenli varsayılan.
        sev = f.get("severity") or "düşük"
        is_finding = f.get("is_finding")
        error = f.get("error")
        unverified = f.get("unverified")

        # Başlık ikonu
        if error:
            icon = "⚠️"
        elif is_finding:
            icon = "🚨"
        elif unverified:
            icon = "❓"
        else:
            icon = "✅"

        md.append(f"### {icon} {name} `{pid}`")
        md.append("")
        if mitre:
            md.append("- **MITRE ATT&CK:** " + " · ".join(_mitre_link(t) for t in mitre))
        if is_finding:
            md.append(f"- **Sonuç:** {row_count} satır — {_severity_badge(sev)}")
        elif unverified:
            md.append(f"- **Sonuç:** DOĞRULANAMADI — {f.get('unverified_reason', '')}")
        else:
            md.append(f"- **Sonuç:** {row_count} satır — _bulgu yok_")
        if error:
            md.append(f"- **Hata:** `{error}`")
        bl = f.get("baseline")
        if bl:
            md.append(_fmt_baseline(bl).rstrip())

        # SPL
        md.append("")
        md.append("**SPL:**")
        md.append("```spl")
        md.append(f.get("spl", ""))
        md.append("```")

        # Örnek satırlar
        sample = f.get("sample") or []
        if sample and is_finding:
            md.append("")
            md.append("**Örnek satırlar:**")
            md.append("")
            md.append(_fmt_sample(sample))

        # Rare events
        rare = f.get("rare") or []
        if rare:
            md.append("")
            md.append("**Nadir gözlemler:**")
            md.append("")
            md.append(_fmt_sample(rare))

        md.append("")
        md.append("---")
        md.append("")

    md.append(f"_AI SOC Assistant tarafından üretildi — {ts}_")
    return "\n".join(md)
