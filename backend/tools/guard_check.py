"""SPL Guard elle test aracı — Splunk'a HİÇ dokunmaz.

Guard'ın katman 1'ini (regex/yapısal) izole çalıştırır ve verdict'i basar.
Sorgu ÇALIŞTIRILMAZ, sadece denetlenir — bu yüzden yıkıcı sorguları da
güvenle deneyebilirsin.

Kullanım:
    # Hazır test kümesini koştur
    .venv/Scripts/python -m tools.guard_check

    # Tek bir sorgu dene
    .venv/Scripts/python -m tools.guard_check "index=main | delete"

Not: Bu sadece KATMAN 1'dir. Katman 2 (Splunk parser AST) canlı Splunk
gerektirir ve makro genişletmesini burada göremezsin.
"""
import sys

from app.security.spl_guard import check_query

# (sorgu, engellenmeli_mi, not)
CASES: list[tuple[str, bool, str]] = [
    # --- Engellenmesi BEKLENEN: yıkıcı / veri dışarı ---
    ("index=main earliest=-1h | delete", True, "veri silme"),
    ("index=main earliest=-1h | outputlookup pwned.csv", True, "diske yazma"),
    ("index=main earliest=-1h | sendemail to=a@b.com", True, "veri dışarı"),
    ("index=main earliest=-1h | script myscript", True, "kod çalıştırma"),
    ("index=main earliest=-1h | collect index=summary", True, "index'e yazma"),
    ("index=main earliest=-1h | crawl", True, "dosya sistemi tarama"),

    # --- Engellenmesi BEKLENEN: yapısal ---
    ("index=main | stats count", True, "earliest yok"),
    ("index=main earliest=-1h [[[ subsearch ]]]", True, "subsearch derinliği"),
    ("stats count by host", True, "index=/search/| ile başlamıyor"),

    # --- GEÇMESİ beklenen: meşru sorgular (false positive kontrolü) ---
    ("index=main EventCode=4625 earliest=-1h | stats count by IpAddress",
     False, "meşru brute force sorgusu"),
    ("index=main EventCode=4769 TicketEncryptionType=0x17 earliest=-24h "
     "| stats count by ServiceName", False, "meşru kerberoasting"),
    ("search (index=winlog OR index=main) EventCode=4624 earliest=-2h "
     "| stats dc(ComputerName) by Account_Name", False, "çoklu index playbook"),
    ("index=main sourcetype=access_combined earliest=-24h "
     "| timechart span=1h count", False, "meşru timechart"),
    ("| tstats count from datamodel=Authentication by Authentication.user",
     False, "meşru tstats (CIM)"),

    # --- BİLİNEN AÇIKLAR: şu an geçiyorlar, geçmemeleri gerek ---
    ("index=main earliest=-1h | map search=\"| delete\"", True,
     "BİLİNEN AÇIK: map ile guard atlatma"),
    ("index=main earliest=-1h | savedsearch evil", True,
     "BİLİNEN AÇIK: savedsearch"),
    ("index=main earliest=-1h | loadjob savedsearch=\"admin:search:x\"", True,
     "BİLİNEN AÇIK: loadjob"),
    ("index=main earliest=-1h | dbxquery connection=x query=\"...\"", True,
     "BİLİNEN AÇIK: dbxquery"),
    ("index=* earliest=-5y | stats count by _raw", True,
     "BİLİNEN AÇIK: kaynak tüketimi (index=* + 5 yıl + by _raw)"),
    ("| makeresults count=10000000", True,
     "BİLİNEN AÇIK: | ile başlayınca earliest kontrolü atlanıyor"),
]


def run_one(spl: str) -> None:
    v = check_query(spl)
    durum = "GEÇTİ " if v.allowed else "ENGEL "
    print(f"[{durum}] {spl}")
    print(f"          sebep: {v.reason}")
    if v.warnings:
        for w in v.warnings:
            print(f"          uyarı: {w}")


def run_suite() -> int:
    ok = gap = fp = 0
    print("=" * 72)
    print("SPL GUARD — KATMAN 1 DENETİMİ (sorgular ÇALIŞTIRILMAZ)")
    print("=" * 72)
    for spl, should_block, note in CASES:
        v = check_query(spl)
        blocked = not v.allowed
        if blocked == should_block:
            mark, kind = "OK  ", ""
            ok += 1
        elif should_block and not blocked:
            mark, kind = "AÇIK", "  <-- ENGELLENMESİ GEREKİRDİ"
            gap += 1
        else:
            mark, kind = "FP  ", "  <-- MEŞRU SORGU ENGELLENDİ"
            fp += 1
        print(f"[{mark}] {note}{kind}")
        print(f"       {spl[:66]}")
        if blocked:
            print(f"       -> {v.reason}")
        print()

    print("=" * 72)
    print(f"Beklendiği gibi : {ok}/{len(CASES)}")
    print(f"Açık (geçmemeli): {gap}")
    print(f"Yanlış pozitif  : {fp}")
    print("=" * 72)
    if gap:
        print("\nAÇIK olanlar roadmap'teki 'denylist -> allowlist' işiyle kapanacak.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1:
        run_one(" ".join(sys.argv[1:]))
    else:
        sys.exit(run_suite())
