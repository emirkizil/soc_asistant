"""Hazır hunting playbook'ları (v3 Bölüm 16 — Faz 4).

Her playbook: bir güvenlik senaryosunu tespit etmek için SPL sorgusu, MITRE
ATT&CK eşleşmesi, "bulgu sayılan" eşik ve varsayılan şiddet skoru içerir.

Windows/AD odaklı — lab senaryolarına (Kerberoasting, brute force, lateral
movement) doğrudan cevap veren 7 playbook. Yeni playbook eklemek: aşağıdaki
listeye tek entry — sistem otomatik toplar.

Not: playbook SPL'leri de SPL Guard'dan (regex + AST + fail-closed) geçer;
biz yazmış olsak bile defense-in-depth ilkesi ihlal edilmez.
"""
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

    @property
    def spl(self) -> str:
        """Çalıştırılacak SPL — index config'ten çözülmüş hâli.

        Property olarak durur ki `.env`'de `HUNT_INDEX` değiştiğinde yeniden
        başlatma dışında bir işlem gerekmesin ve tüm çağrı yerleri (`scanner`,
        `report`, testler) `p.spl` yazmaya devam edebilsin.
        """
        return self.spl_template.format(index=render_index_clause())


# Playbook kataloğu — her satır bir hunting senaryosu.
# `earliest` değerleri makul default'lar; baseline (Dilim 2) sapmaya bakacak.
PLAYBOOKS: list[HuntingPlaybook] = [
    HuntingPlaybook(
        id="brute_force_4625",
        name="Başarısız Giriş Spike (Brute Force)",
        description="Son 1 saatte 4625 event'i yoğun olan (src_ip, hesap) çiftleri",
        mitre_techniques=["T1110"],
        spl_template=(
            "{index} EventCode=4625 earliest=-1h "
            "| stats count by src_ip, Account_Name "
            "| where count >= 5 | sort - count | head 20"
        ),
        finding_threshold=1,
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
            "| stats count by ServiceName, Account_Name "
            "| where ServiceName!=\"krbtgt\" | sort - count"
        ),
        finding_threshold=1,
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
            "| stats count by Account_Name | sort - count"
        ),
        finding_threshold=1,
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
            "| stats dc(ComputerName) as hosts values(ComputerName) as host_list "
            "by Account_Name | where hosts >= 3 | sort - hosts"
        ),
        finding_threshold=1,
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
            "| stats count by Account_Name "
            "| sort - count | head 20"
        ),
        finding_threshold=1,
        default_severity="düşük",
        escalate_if_over=20,
        escalated_severity="orta",
    ),
]


def by_id(playbook_id: str) -> HuntingPlaybook | None:
    return next((p for p in PLAYBOOKS if p.id == playbook_id), None)
