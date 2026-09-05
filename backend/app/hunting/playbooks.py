"""Hazır hunting playbook'ları (v3 Bölüm 16 — Faz 4).

Her playbook: bir güvenlik senaryosunu tespit etmek için SPL sorgusu, MITRE
ATT&CK eşleşmesi, "bulgu sayılan" eşik ve varsayılan şiddet skoru içerir.

Windows/AD odaklı — lab senaryolarına (Kerberoasting, brute force, lateral
movement) doğrudan cevap veren 7 playbook. Yeni playbook eklemek: aşağıdaki
listeye tek entry — sistem otomatik toplar.

Not: playbook SPL'leri de SPL Guard'dan (regex + AST + fail-closed) geçer;
biz yazmış olsak bile defense-in-depth ilkesi ihlal edilmez.
"""
import re
from dataclasses import dataclass, field
from typing import Literal

from app.config import settings

Severity = Literal["düşük", "orta", "yüksek", "kritik"]


def render_index_clause(raw: str | None = None) -> str:
    """`settings.hunt_index` → SPL index yan tümcesi.

    Tek index  : "winlog"       → `index=winlog`
    Çok index  : "winlog,main"  → `search (index=winlog OR index=main)`

    Çoklu hâlde `search` öneki ZORUNLU: SPL Guard sorgunun `index=`, `search`
    ya da `|` ile başlamasını şart koşuyor; `(index=...` ile başlayan sorgu
    kendi guard'ımız tarafından reddedilirdi.
    """
    raw = settings.hunt_index if raw is None else raw
    parts = [p.strip() for p in (raw or "").split(",") if p.strip()]
    if not parts:
        return "index=main"
    if len(parts) == 1:
        return f"index={parts[0]}"
    return "search (" + " OR ".join(f"index={p}" for p in parts) + ")"


@dataclass
class HuntingPlaybook:
    id: str                         # slug — API/rapor referansı
    name: str                       # kullanıcı görür
    description: str                # tek cümle "ne arıyor"
    mitre_techniques: list[str]     # ["T1110", "T1558.003"]
    spl_template: str               # `{index}` yer tutuculu SPL — HER ZAMAN earliest= içerir
    finding_threshold: int = 1      # >= bu kadar satır → "bulgu var"
    default_severity: Severity = "orta"
    escalate_if_over: int | None = None   # üzerine çıkılırsa şiddet "yüksek/kritik"a çekilir
    escalated_severity: Severity = "yüksek"
    # Chat modu yönlendirmesi (O-5): soruyu bu playbook'a bağlayan anahtar
    # kelimeler. Güçlü eşleşmede orchestrator modeli doğrudan run_playbook'a
    # yönlendirir — böylece "çözülmüş problem" her seferinde yeniden çözülmez.
    keywords: list[str] = field(default_factory=list)

    @property
    def spl(self) -> str:
        """Çalıştırılacak SPL — index ve zaman penceresi config'ten çözülmüş hâli.

        Property olarak durur ki `.env`'de `HUNT_INDEX` / `HUNT_LOOKBACK`
        değiştiğinde yeniden başlatma dışında bir işlem gerekmesin ve tüm çağrı
        yerleri (`scanner`, `report`, testler) `p.spl` yazmaya devam edebilsin.
        """
        spl = self.spl_template
        # `{index}` yer tutucusu varsa çöz. Kullanıcı SPL'i braces içermeyebilir
        # ya da stray `{` içerebilir — .format'ı yalnızca gerektiğinde ve güvenle
        # uygula (özel playbook'lar ham SPL yazabilir).
        if "{index}" in spl:
            try:
                spl = spl.format(index=render_index_clause())
            except (KeyError, IndexError, ValueError):
                spl = spl.replace("{index}", render_index_clause())
        if settings.hunt_lookback:
            # HEPSİNİN earliest'ini config değeriyle ez (lab/statik veri için)
            spl = re.sub(r"earliest=\S+", f"earliest={settings.hunt_lookback}", spl)
        return spl


# Playbook kataloğu — her satır bir hunting senaryosu.
# `earliest` değerleri makul default'lar; baseline (Dilim 2) sapmaya bakacak.
PLAYBOOKS: list[HuntingPlaybook] = [
    HuntingPlaybook(
        id="brute_force_4625",
        name="Başarısız Giriş Spike (Brute Force / Password Spray)",
        description="Son 1 saatte bir kaynaktan yoğun 4625 — tek hesaba çok "
                    "deneme (brute force) VEYA çok hesaba az deneme (spray)",
        mitre_techniques=["T1110"],
        # coalesce: XmlWinEventLog ham alanları (IpAddress/TargetUserName) ile
        # CIM (src_ip/user) arasında taşınabilirlik. dc(user) spray göstergesi:
        # aynı kaynaktan çok sayıda FARKLI hesaba deneme = password spray.
        spl_template=(
            "{index} EventCode=4625 earliest=-1h "
            "| eval user=coalesce(TargetUserName, Account_Name, user), "
            "src=coalesce(IpAddress, src_ip, src, ComputerName) "
            "| stats count as denemeler dc(user) as farkli_hesap "
            "values(user) as hesaplar by src "
            "| where denemeler >= 5 | sort - denemeler | head 20"
        ),
        finding_threshold=1,
        keywords=["brute force","password spray","spray","şifre deneme","parola deneme","başarısız giriş","failed login","4625","kaba kuvvet"],
        default_severity="orta",
        escalate_if_over=3,           # 3+ farklı hedef/kaynak → yüksek
        escalated_severity="yüksek",
    ),
    HuntingPlaybook(
        id="kerberoasting_4769_rc4",
        name="Kerberoasting Göstergesi (4769 + RC4)",
        description="Service ticket'lar RC4-HMAC (0x17) ile — modern AD'de "
                    "zayıf şifreleme, olası Kerberoasting",
        mitre_techniques=["T1558.003"],
        spl_template=(
            "{index} EventCode=4769 TicketEncryptionType=0x17 earliest=-24h "
            "| eval user=coalesce(TargetUserName, Account_Name, user) "
            "| stats count by ServiceName, user "
            "| where ServiceName!=\"krbtgt\" | sort - count"
        ),
        finding_threshold=1,
        keywords=["kerberoasting","kerberoast","4769","service ticket","tgs","rc4","spn"],
        default_severity="yüksek",
        escalate_if_over=5,
        escalated_severity="kritik",
    ),
    HuntingPlaybook(
        id="asrep_roasting_4768_rc4",
        name="AS-REP Roasting Göstergesi (4768 + RC4)",
        description="TGT istekleri RC4-HMAC (0x17) ile — preauth-yok hesaplarda "
                    "kırılabilir hash sızıntısı",
        mitre_techniques=["T1558.004"],
        spl_template=(
            "{index} EventCode=4768 TicketEncryptionType=0x17 earliest=-24h "
            "| eval user=coalesce(TargetUserName, Account_Name, user) "
            "| stats count by user | sort - count"
        ),
        finding_threshold=1,
        keywords=["as-rep","asrep","as rep roasting","4768","preauth","tgt"],
        default_severity="yüksek",
    ),
    HuntingPlaybook(
        id="account_lockout_storm",
        name="Hesap Kilitlenme Fırtınası",
        description="Son 1 saatte 5+ hesap kilitlendiyse — brute force ya da "
                    "policy sorunu",
        mitre_techniques=["T1110"],
        spl_template=(
            "{index} EventCode=4740 earliest=-1h "
            "| stats count by TargetUserName, TargetDomainName "
            "| sort - count"
        ),
        finding_threshold=5,
        keywords=["hesap kilitlen","lockout","4740","kilitlenme","account locked"],
        default_severity="orta",
        escalate_if_over=10,
        escalated_severity="yüksek",
    ),
    HuntingPlaybook(
        id="lateral_movement_type3",
        name="Lateral Movement Göstergesi (Type 3 zinciri)",
        description="Son 2 saatte aynı hesabın 3+ farklı hosta network logon'u",
        mitre_techniques=["T1021"],
        spl_template=(
            "{index} EventCode=4624 LogonType=3 earliest=-2h "
            "| eval user=coalesce(TargetUserName, Account_Name, user), "
            "host=coalesce(ComputerName, Computer, host) "
            "| stats dc(host) as hosts values(host) as host_list "
            "by user | where hosts >= 3 | sort - hosts"
        ),
        finding_threshold=1,
        keywords=["lateral movement","yanal hareket","yatay hareket","lateral","type 3","logontype 3","4624"],
        default_severity="yüksek",
        escalate_if_over=3,           # 3+ hesap yayılıyor → kritik
        escalated_severity="kritik",
    ),
    HuntingPlaybook(
        id="new_privileged_account",
        name="Yeni Hesap + Yetkilendirme",
        description="Son 24 saatte oluşturulan hesap hemen ayrıcalıklı gruba "
                    "eklendiyse — persistence göstergesi",
        mitre_techniques=["T1136.002", "T1098"],
        spl_template=(
            "{index} (EventCode=4720 OR EventCode=4728 OR EventCode=4732) "
            "earliest=-24h | stats values(EventCode) as codes count by TargetUserName "
            "| where mvcount(codes)>=2"
        ),
        finding_threshold=1,
        keywords=["yeni hesap","privileged account","ayrıcalıklı hesap","4720","4728","4732","yetki yükselt","persistence"],
        default_severity="yüksek",
    ),
    HuntingPlaybook(
        id="special_privileges_assigned",
        name="Alışılmadık Özel Ayrıcalık Ataması",
        description="Son 24 saatte 4672 (özel ayrıcalık) — normalde admin dışında"
                    " görünmemeli, yeni ad = araştır",
        mitre_techniques=["T1078"],
        spl_template=(
            "{index} EventCode=4672 earliest=-24h "
            "| eval user=coalesce(SubjectUserName, Account_Name, TargetUserName) "
            "| stats count by user "
            "| sort - count | head 20"
        ),
        finding_threshold=1,
        keywords=["özel ayrıcalık","special privilege","4672","ayrıcalık atama","privilege assigned"],
        default_severity="düşük",
        escalate_if_over=20,
        escalated_severity="orta",
    ),
]


def by_id(playbook_id: str) -> HuntingPlaybook | None:
    return next((p for p in PLAYBOOKS if p.id == playbook_id), None)


def _normalize_tr(text: str) -> str:
    """Türkçe küçültme + aksan sadeleştirme (keyword eşleşmesi için)."""
    t = text.casefold()
    for a, b in (("ı", "i"), ("ş", "s"), ("ğ", "g"), ("ü", "u"),
                 ("ö", "o"), ("ç", "c"), ("â", "a")):
        t = t.replace(a, b)
    return t


def preroute(question: str, playbooks: list[HuntingPlaybook] | None = None) -> str | None:
    """Soruyu playbook keyword'lerine göre eşleştir (O-5 deterministik yönlendirme).

    `llama3.1:8b` tool seçiminde güvenilir değil; bu yüzden LLM'den ÖNCE bir
    eşleşme katmanı. Güçlü eşleşmede (>=2 keyword, ya da tek ama çok-kelimeli
    spesifik bir ifade) playbook id döner; orchestrator modeli doğrudan o
    playbook'a yönlendirir. Zayıf/çoklu eşleşmede None → LLM karar verir.
    """
    q = _normalize_tr(question)
    scores: dict[str, int] = {}
    for p in (playbooks if playbooks is not None else PLAYBOOKS):
        hits = 0
        for kw in p.keywords:
            words = [w for w in _normalize_tr(kw).split() if w]
            # Türkçe çekim için kelime-bazlı alt-dize eşleşmesi:
            # "hesap kilitlen" → "hesaplar kilitlendi" içinde ("hesap"⊂"hesaplar").
            if words and all(w in q for w in words):
                # Çok-kelimeli spesifik ifade (ör. "password spray") daha güçlü
                hits += 2 if len(words) > 1 else 1
        if hits:
            scores[p.id] = hits
    if not scores:
        return None
    best = max(scores, key=scores.get)
    # Tek net kazanan + yeterli güven → yönlendir. Beraberlik → LLM karar versin.
    top = sorted(scores.values(), reverse=True)
    if scores[best] >= 2 and (len(top) == 1 or top[0] > top[1]):
        return best
    return None


# --- Kullanıcının özel playbook'ları (DB) -----------------------------------
_ALLOWED_SEVERITIES = {"düşük", "orta", "yüksek", "kritik"}


def from_custom_row(row) -> HuntingPlaybook:
    """`CustomPlaybook` ORM satırını çalıştırılabilir `HuntingPlaybook`'a çevirir.

    id'ye `custom:` öneki eklenir ki yerleşik playbook id'leriyle çakışmasın ve
    frontend/rapor tarafında kullanıcı kuralı olduğu ayırt edilebilsin.
    """
    sev = row.default_severity if row.default_severity in _ALLOWED_SEVERITIES else "orta"
    return HuntingPlaybook(
        id=f"custom:{row.id}",
        name=row.name,
        description=row.description or "",
        mitre_techniques=list(row.mitre_techniques or []),
        spl_template=row.spl_template,
        finding_threshold=max(1, int(row.finding_threshold or 1)),
        default_severity=sev,
    )


async def load_user_playbooks(user_id: str) -> list[HuntingPlaybook]:
    """Kullanıcının etkin özel playbook'larını DB'den yükler (yalnızca kendisininki)."""
    from sqlalchemy import select

    from app.storage.db import async_session_maker
    from app.storage.models import CustomPlaybook

    async with async_session_maker() as db:
        rows = (await db.execute(
            select(CustomPlaybook)
            .where(CustomPlaybook.user_id == user_id,
                   CustomPlaybook.enabled == True)  # noqa: E712
            .order_by(CustomPlaybook.created_at)
        )).scalars().all()
    return [from_custom_row(r) for r in rows]
