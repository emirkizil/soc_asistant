"""Gerçek veri şekli fixture'ı + mini SPL değerlendirici (regresyon testleri).

Neden var: mevcut testler `httpx.MockTransport` / sabit satır listeleriyle koşar,
sentetik `{src_ip, count}` alanlarıyla. Gerçek `XmlWinEventLog` ALAN ADLARINI
(`TargetUserName`, `IpAddress`, `Computer`) hiç görmezler — dolayısıyla "model
var olmayan alan kullandı → 0 satır → sessizce temiz" hata sınıfını yakalayamazlar
(bulgular_ve_cozum_onerileri.md, meta-bulgu).

Bu modül:
1. `EVENTS` — `splunk/attack_data` T1110.003 password-spray örneğinin ŞEKLİ:
   51× 4625 (50 farklı hesap × 1 deneme, IpAddress="-", + 1 test123 ::1),
   ayrıca 4688/4672/4624/4634 olayları. Ground truth (bulgular md §1).
2. `RealDataSIEM` — SPL'i bu veriye karşı GERÇEKTEN değerlendiren bir sahte
   adapter. Tam bir SPL motoru DEĞİL; playbook'ların ve tipik chat sorgularının
   kullandığı desenleri kapsar (field=value filtresi, eval coalesce, stats [dc]
   by, where eşiği). Kilit davranış: **var olmayan bir alana filtre = 0 sonuç**
   (Splunk'ın gerçek davranışı) — yanlış-alan bug'ını üretir.

Bu bir SPL motoru değil, test fixture'ıdır — kapsamı bilinçli olarak dardır.
"""
from __future__ import annotations

import re

from app.security.spl_guard import ParsedQuery, check_query
from app.siem.base import QueryProgress, QueryResult


# ---------------------------------------------------------------------------
# Fixture veri kümesi — attack_data T1110.003 password spray şekli
# ---------------------------------------------------------------------------
_HOST = "win-host-mvelazco-02713-447"

# 50 farklı kullanıcıya birer başarısız giriş (spray), IpAddress boş ("-")
_SPRAY_USERS = [
    "lemuel_holder", "lorene_holcomb", "mae_coleman", "marcelo_armstrong",
    "marc_dennis", "marlene_graves", "maryanne_sweet", "melanie_anthony",
    "myrna_cherry", "nadine_hopkins", "olga_chapman", "prince_mcgee",
    "quinton_wolf", "ross_jackson", "rufus_kidd", "sasha_holt", "saul_young",
    "tad_mcmahon", "thad_sosa", "tristan_campbell", "ada_frye", "bert_snow",
    "cleo_pratt", "dana_hurst", "earl_291sa", "faye_beck", "gilbert_may",
    "hazel_orr", "ivan_pope", "jenna_reid", "karl_boone", "lena_frost",
    "milo_dyer", "nora_webb", "otis_lane", "pearl_hood", "quincy_ash",
    "rosa_kidd", "seth_vaughn", "tessa_wolf", "ulric_dean", "vera_moss",
    "wade_pope", "xena_ruiz", "yuri_beck", "zoe_hart", "amos_reed",
    "bella_cross", "cyrus_lamb", "2235889183sa",   # servis hesabı örneği
]


def _mk(code, **fields):
    base = {"EventCode": str(code), "Computer": _HOST, "index": "main",
            "sourcetype": "XmlWinEventLog"}
    base.update(fields)
    return base


EVENTS: list[dict] = []
# 50 spray + 1 test123 = 51× 4625 (ground truth: 51 adet 4625)
for u in _SPRAY_USERS:
    EVENTS.append(_mk(4625, TargetUserName=u, IpAddress="-",
                      SubjectUserName="reed_larsen", LogonType="2"))
EVENTS.append(_mk(4625, TargetUserName="test123", IpAddress="::1",
                  SubjectUserName="reed_larsen", LogonType="2"))
# 20× 4624 başarılı giriş
for i in range(20):
    EVENTS.append(_mk(4624, TargetUserName=f"svc_{i % 4}", IpAddress="-",
                      LogonType="2"))
# 15× 4672 özel ayrıcalık
for i in range(15):
    EVENTS.append(_mk(4672, SubjectUserName="SYSTEM"))
# 111× 4688 process creation (sayı dolgusu)
for i in range(111):
    EVENTS.append(_mk(4688, NewProcessName="C\\\\Windows\\\\System32\\\\cmd.exe",
                      SubjectUserName="reed_larsen"))
# 1× 4768, 1× 4769 (RC4 değil → kerberoasting tetiklememeli)
EVENTS.append(_mk(4768, TargetUserName="reed_larsen", TicketEncryptionType="0x12"))
EVENTS.append(_mk(4769, ServiceName="host", TargetUserName="reed_larsen",
                 TicketEncryptionType="0x12"))


# ---------------------------------------------------------------------------
# Mini SPL değerlendirici
# ---------------------------------------------------------------------------
_FILTER_RE = re.compile(r'(\w+)\s*(!=|=)\s*("[^"]*"|\S+)')


def _match_base(base: str, events: list[dict]) -> list[dict]:
    """Base search (ilk pipe'tan önce) — field=value filtrelerini uygular.

    KİLİT: filtrede geçen alan HİÇBİR event'te yoksa 0 döner (Splunk davranışı).
    `(EventCode=A OR EventCode=B)` grubu OR olarak yorumlanır.
    """
    out = list(events)

    # Parantezli OR grupları: (EventCode=4720 OR EventCode=4728)
    for grp in re.findall(r"\(([^)]*)\)", base):
        if " OR " not in grp:
            continue
        alts = _FILTER_RE.findall(grp)
        def _ok(ev, alts=alts):
            for field, op, val in alts:
                val = val.strip('"')
                if op == "=" and str(ev.get(field, "")) == val:
                    return True
            return False
        out = [e for e in out if _ok(e)]
    base_noparen = re.sub(r"\([^)]*\)", " ", base)

    # Tekil field=value / field!=value filtreleri
    for field, op, val in _FILTER_RE.findall(base_noparen):
        if field in ("index", "earliest", "latest", "source"):
            continue                                   # omurga/zaman — atla
        # sourcetype GERÇEK filtre olarak uygulanır: tüm event'ler
        # sourcetype="XmlWinEventLog"; yanlış sourcetype (ör.
        # "WinEventLog:Security") → 0 satır (Splunk davranışı, D-4).
        val = val.strip('"')
        if val == "*":                                 # alan mevcut ve boş değil
            out = [e for e in out if e.get(field)]
            continue
        if op == "=":
            out = [e for e in out if str(e.get(field, "\x00")) == val]
        else:  # !=
            out = [e for e in out if str(e.get(field, "\x00")) != val]
    return out


def _apply_eval_coalesce(stage: str, rows: list[dict]) -> list[dict]:
    """`eval X=coalesce(a,b,c)` — ilk boş-olmayan alanı X'e ata (çoklu de destekler)."""
    for m in re.finditer(r"(\w+)\s*=\s*coalesce\(([^)]*)\)", stage):
        target, args = m.group(1), [a.strip() for a in m.group(2).split(",")]
        for r in rows:
            val = ""
            for a in args:
                if r.get(a):
                    val = r[a]
                    break
            r[target] = val
    return rows


def _apply_stats(stage: str, rows: list[dict]) -> list[dict]:
    """`stats count [as N] [dc(F) as D] [values(F) as V] [by G1,G2]` değerlendir."""
    count_as = "count"
    m = re.search(r"count\s+as\s+(\w+)", stage)
    if m:
        count_as = m.group(1)

    dc_specs = re.findall(r"dc\((\w+)\)\s+as\s+(\w+)", stage)
    val_specs = re.findall(r"values\((\w+)\)\s+as\s+(\w+)", stage)

    by_m = re.search(r"\bby\s+(.+)$", stage)
    by_fields = [f.strip() for f in by_m.group(1).split(",")] if by_m else []

    if not by_fields:                                  # global sayım (kontrol sorgusu)
        return [{count_as: str(len(rows))}]

    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        # Splunk: `stats ... by X` alanı X'i OLMAYAN event'leri hariç tutar —
        # null-grup ÜRETMEZ. Hiçbir event'te X yoksa → 0 satır (yanlış-alan
        # bug'ının gerçek imzası, D-1). Bu yüzden by-alanı boş olan satırları at.
        if any(not str(r.get(f, "")).strip() for f in by_fields):
            continue
        key = tuple(str(r.get(f)) for f in by_fields)
        groups.setdefault(key, []).append(r)

    out = []
    for key, members in groups.items():
        row = {f: k for f, k in zip(by_fields, key)}
        row[count_as] = str(len(members))
        for fld, alias in dc_specs:
            row[alias] = str(len({str(x.get(fld, "")) for x in members}))
        for fld, alias in val_specs:
            row[alias] = sorted({str(x.get(fld, "")) for x in members})
        out.append(row)
    return out


def _apply_where(stage: str, rows: list[dict]) -> list[dict]:
    """`where FIELD OP N` (>=, >, <=, <, ==, !=) — sayısal eşik filtresi."""
    m = re.search(r"where\s+(\w+)\s*(>=|<=|==|!=|>|<)\s*(\d+)", stage)
    if not m:
        return rows
    field, op, num = m.group(1), m.group(2), int(m.group(3))
    ops = {">=": lambda a, b: a >= b, ">": lambda a, b: a > b,
           "<=": lambda a, b: a <= b, "<": lambda a, b: a < b,
           "==": lambda a, b: a == b, "!=": lambda a, b: a != b}
    def _val(r):
        try:
            return int(r.get(field, 0))
        except (ValueError, TypeError):
            return 0
    return [r for r in rows if ops[op](_val(r), num)]


def eval_spl(spl: str, events: list[dict] | None = None) -> list[dict]:
    """SPL'i fixture verisine karşı değerlendirir; sonuç satırlarını döndürür."""
    events = EVENTS if events is None else events
    stages = [s.strip() for s in spl.split("|")]
    rows = _match_base(stages[0], events)
    rows = [dict(e) for e in rows]                     # kopya (eval mutasyonu için)
    for stage in stages[1:]:
        head = stage.split(None, 1)[0].lower() if stage else ""
        if head == "eval":
            rows = _apply_eval_coalesce(stage, rows)
        elif head == "stats":
            rows = _apply_stats(stage, rows)
        elif head == "where":
            rows = _apply_where(stage, rows)
        # sort / head / table / rename → sayımı etkilemez, atla
    return rows


class RealDataSIEM:
    """SPL'i gerçek-şekilli fixture verisine karşı değerlendiren sahte adapter."""
    name = "splunk"
    query_language = "SPL"

    def __init__(self, events: list[dict] | None = None):
        self.events = EVENTS if events is None else events
        self.executed: list[str] = []

    def regex_guard(self, q):
        return check_query(q)

    async def parse_query(self, q):
        return ParsedQuery(commands=["search", "stats"])

    async def validate_query(self, q):
        return True, "OK"

    async def run_query(self, q, timeout=120):
        self.executed.append(q)
        rows = eval_spl(q, self.events)
        yield QueryProgress(state="RUNNING", scanned=len(self.events), message="")
        fields = list(rows[0].keys()) if rows else []
        yield QueryResult(rows=rows, total_count=len(rows), fields=fields)
