"""Shape rules — bulguyu VERİ ŞEKLİNDEN deterministik yorumla (v3 §6.4).

Sorun (bulgular_ve_cozum_onerileri.md O-2/O-3/O-4, K-3): alt-teknik, şiddet ve
aksiyon önerileri LLM'in serbest metnine bırakılırsa model yanlış sınıflandırır
(brute force ↔ password spraying), yanlış aksiyon önerir (kurban hesapların
yetkisini incele) ve `src="-"` gibi kritik sinyalleri yorumlamaz.

Çözüm: bunlar sonuç satırının ŞEKLİNDEN kural tabanlı çıkarılır. `denemeler`,
`farkli_hesap` gibi alanlar deterministik bir karar verir; LLM yalnızca bu
yapılandırılmış sonucu akıcı dile çevirir, karar VERMEZ.

Aynı T1110 (brute force) üç farklı alt-tekniğe iner ve müdahalesi tamamen
farklıdır — bu ayrımı veri şekli belirler, model değil.
"""
from dataclasses import dataclass
from typing import Callable, Literal

Severity = Literal["düşük", "orta", "yüksek", "kritik"]


def _num(row: dict, key: str) -> int:
    """Satırdaki string sayıyı int'e çevir (Splunk stats string döndürür)."""
    try:
        return int(str(row.get(key, "0")).strip() or "0")
    except (ValueError, TypeError):
        return 0


@dataclass
class ShapeRule:
    name: str                        # tanımlayıcı ("password_spraying")
    technique: str                   # tam alt-teknik ("T1110.003")
    technique_name: str              # okunur ad ("Password Spraying")
    severity: Severity               # veri şeklinden gelen şiddet
    action_key: str                  # ACTIONS sözlüğüne anahtar
    matches: Callable[[dict], bool]  # bir sonuç satırına bakar


# --- Somut müdahale adımları (O-3: kurban değil, doğru aksiyon) --------------
ACTIONS: dict[str, list[str]] = {
    "spraying": [
        "Kaynağı tespit et: kaynak IP boş/lokal ise saldırı makine üzerinden "
        "üretiliyor — o host'u incele, çalışan süreçleri kontrol et.",
        "Hedeflenen hesaplarda SONRAKI başarılı girişi (4624) kontrol et — "
        "spray başarıya ulaştı mı?",
        "MFA kapsamını doğrula — hesap kilitleme bu saldırıda İŞE YARAMAZ "
        "(hiçbir hesap eşiği aşmaz).",
        "Servis hesaplarını (ör. sonu 'SA'/'svc') ayır — farklı risk sınıfı.",
    ],
    "brute_single": [
        "Hedef hesabı geçici kilitle ve sahibini bilgilendir.",
        "Kaynak IP'yi engelle; aynı kaynaktan başka hedef var mı kontrol et.",
        "Hesapta başarılı giriş (4624) olduysa oturumları sonlandır, parola sıfırla.",
    ],
    "stuffing": [
        "Çok sayıda hesap + çok sayıda kaynak = credential stuffing; kaynak "
        "IP aralıklarını engelle.",
        "Sızmış parola listesi ihtimaline karşı etkilenen hesaplara zorunlu "
        "parola sıfırlama uygula.",
        "MFA'yı kurum genelinde zorunlu kıl.",
    ],
}


# --- Playbook id → shape kuralları (öncelik sırasıyla) ----------------------
SHAPE_RULES: dict[str, list[ShapeRule]] = {
    "brute_force_4625": [
        # Password spraying: çok hesap, hesap başına az deneme.
        ShapeRule(
            name="password_spraying", technique="T1110.003",
            technique_name="Password Spraying", severity="yüksek",
            action_key="spraying",
            matches=lambda r: _num(r, "farkli_hesap") >= 5
                              and _num(r, "denemeler") / max(_num(r, "farkli_hesap"), 1) <= 3,
        ),
        # Klasik brute force: tek hesaba çok deneme.
        ShapeRule(
            name="brute_force_single", technique="T1110.001",
            technique_name="Password Guessing", severity="yüksek",
            action_key="brute_single",
            matches=lambda r: _num(r, "farkli_hesap") == 1
                              and _num(r, "denemeler") >= 10,
        ),
    ],
}


@dataclass
class ShapeMatch:
    rule: ShapeRule
    rows: list[dict]                 # kurala uyan satırlar

    @property
    def actions(self) -> list[str]:
        return list(ACTIONS.get(self.rule.action_key, []))


def _source_of(row: dict) -> str:
    return str(row.get("src") or row.get("IpAddress") or row.get("src_ip") or "").strip()


def local_source_note(rows: list[dict]) -> str | None:
    """O-4: kaynak IP yok/boş ise saldırı ağdan değil lokalden — kritik bağlam."""
    for r in rows:
        s = _source_of(r)
        if s in ("", "-", "::1", "127.0.0.1"):
            return ("Kaynak IP mevcut değil (boş/localhost) — denemeler ağ "
                    "üzerinden değil LOKAL makineden üretiliyor; saldırgan "
                    "muhtemelen zaten host üzerinde. Şiddeti artıran bir bulgu.")
    return None


def classify_shape(playbook_id: str, rows: list[dict]) -> ShapeMatch | None:
    """Sonuç satırlarını playbook'un shape kurallarıyla eşleştir.
    Öncelik sırasıyla ilk uyan kural kazanır; None → shape kuralı yok/uymadı."""
    for rule in SHAPE_RULES.get(playbook_id, []):
        matched = [r for r in rows if rule.matches(r)]
        if matched:
            return ShapeMatch(rule=rule, rows=matched)
    return None
