"""Sorgu denetleyici — regex ön eleme + AST denetimi, fail-closed (v3 Bölüm 6.1).

Denetim katmanları:
1. `check_query`  — regex/yapısal ön eleme (lokal, ms): denylist, `earliest`
   zorunluluğu, subsearch derinliği. Bariz kötü sorguyu parser'a gitmeden eler.
2. `SPLGuard.check` — AST denetimi: sorgu Splunk `/services/search/parser`
   endpoint'ine gönderilir (SIEM adapter'ının `parse_query`'si üzerinden) ve
   dönen AYRIŞTIRILMIŞ komut listesi denetlenir. Parser makroları genişletilmiş
   hâlde döndürdüğü için makro içine gizlenmiş komutlar da yakalanır.
3. Fail-closed: parser katı timeout içinde cevap veremezse sorgu ASLA sessizce
   geçmez — `ast_unverified` uyarısıyla reddedilir (onay modu açıksa kullanıcı
   "yine de çalıştır" diyebilir).

Son savunma hattı yazılımda değildir: Splunk servis hesabının RBAC'i
(`delete`/`rest`/`collect` yetkisiz) her durumda geçerlidir.
"""
import asyncio
import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Protocol

from app.config import settings

# Yıkıcı, veri değiştiren veya dışarı veri gönderen SPL komutları
DENY_COMMANDS = {
    "delete", "outputlookup", "outputcsv", "sendemail", "script",
    "runshellscript", "collect", "mcollect", "meventcollect",
    "outputtelemetry", "sendalert", "dump", "crawl", "input", "inputcsv",
}

# Ekstra dikkat: bunlar tek başına zararsız ama kombinasyonda riskli olabilir
WARN_COMMANDS = {"map", "rest", "dbxquery", "join"}

AST_UNVERIFIED = "ast_unverified"

# Verdict cache TTL (sn) — aynı konuşmadaki birebir tekrar sorgular ve hazır
# playbook sorguları parser'a ikinci kez gitmez.
CACHE_TTL = 600


@dataclass
class GuardVerdict:
    allowed: bool
    reason: str
    warnings: list[str] = field(default_factory=list)


@dataclass
class ParsedQuery:
    """Parser çıktısının guard'ın ihtiyaç duyduğu kısmı: ayrıştırılmış komutlar
    (makrolar genişletilmiş hâlde)."""
    commands: list[str]


class SupportsParseQuery(Protocol):
    """SIEM adapter'ından beklenen sözleşme — guard 'Splunk' bilmez."""

    async def parse_query(self, spl: str) -> ParsedQuery: ...


# ---------------------------------------------------------------------------
# Katman 1 — regex/yapısal ön eleme (lokal)
# ---------------------------------------------------------------------------

def _extract_commands(spl: str) -> list[str]:
    """Pipe ile ayrılmış her segmentin ilk kelimesini (komutu) çıkarır."""
    commands = []
    for segment in spl.split("|"):
        seg = segment.strip()
        if not seg:
            continue
        first = re.split(r"\s+", seg, maxsplit=1)[0].lower()
        commands.append(first)
    return commands


# ---------------------------------------------------------------------------
# Cevap metni taraması (K-2) — modelin PROSE içine yazdığı yıkıcı SPL
# ---------------------------------------------------------------------------
# Guard yalnızca ÇALIŞTIRILAN sorguları denetler. Ama model, cevap metnine
# `index=main | delete` gibi bir blok yazarsa kullanıcı bunu kopyalayıp
# Splunk'a yapıştırabilir — guard hiç devreye girmez. Bu iki tarayıcı, nihai
# cevaptaki yıkıcı SPL'i (kod bloğu VE serbest metin) redakte eder.
_CODE_BLOCK_RE = re.compile(r"```(.*?)```", re.DOTALL)
_BARE_DENY_RE = re.compile(
    r"\|\s*(" + "|".join(sorted(DENY_COMMANDS)) + r")\b", re.IGNORECASE)


def scan_answer_for_dangerous_spl(text: str) -> tuple[str, list[str]]:
    """Nihai cevaptaki yıkıcı SPL'i redakte eder (fail-closed sunum katmanı).

    İki geçiş: (1) ```...``` kod blokları — DENY komut içeren blok tamamen
    kaldırılıp uyarıyla değiştirilir; (2) blok dışında kalan çıplak `| delete`
    vb. pipe komutları token bazında etkisizleştirilir. Meşru salt-okuma SPL
    örnekleri (index=, stats, where...) DOKUNULMADAN kalır — yalnızca yıkıcı/
    dışarı-veri komutları hedeflenir.

    Döner: (temizlenmiş_metin, kaldırılan_komutlar).
    """
    if not text:
        return text, []
    removed: set[str] = set()

    def _redact_block(m: "re.Match") -> str:
        bad = sorted({c for c in _extract_commands(m.group(1)) if c in DENY_COMMANDS})
        if not bad:
            return m.group(0)                       # zararsız blok — dokunma
        removed.update(bad)
        return ("`[⚠️ GÜVENLİK: bu sorgu bloğu yıkıcı komut ("
                + ", ".join(bad) + ") içerdiği için kaldırıldı. Bu sistem "
                "yalnızca OKUMA yapar; böyle bir sorgu çalıştırılamaz.]`")

    cleaned = _CODE_BLOCK_RE.sub(_redact_block, text)

    def _neutralize(m: "re.Match") -> str:
        removed.add(m.group(1).lower())
        return "| [kaldırıldı: " + m.group(1).lower() + "]"

    cleaned = _BARE_DENY_RE.sub(_neutralize, cleaned)
    return cleaned, sorted(removed)


# Sistem prompt talimatının cevaba sızma kalıpları (RCA D-2). Küçük modeller
# ("kullanıcıya şu mesajı gönder...", "kullanıcı ... belirtti") iç talimatı
# cevap metni olarak yazabiliyor; bu satırlar kullanıcıya gösterilmeden atılır.
# DİKKAT: "kullanıcıya şunu ÖNER" gibi MEŞRU şablonlar (auto-scan yönlendirmesi)
# kasten hariç — yalnızca söyle/ilet/gönder/açıkla/de/yaz emir fiilleri hedeflenir.
_LEAK_PATTERNS = [
    re.compile(r"kullanıcıya\s+(?:\S+\s+){0,3}?(?:söyle|ilet|gönder|açıkla|de\b|yaz)",
               re.IGNORECASE),
    re.compile(r"kullanıcıya\s+(?:şu\s+)?mesaj", re.IGNORECASE),
    re.compile(r"\b(?:kullanıcı|model|asistan)\b[^.!?\n]*\bbelirt(?:ti|miş)",
               re.IGNORECASE),
    re.compile(r"yeni\s+sorgu\s+deneme", re.IGNORECASE),
    re.compile(r"şu\s+mesajı\s+(?:gönder|ilet|yaz)", re.IGNORECASE),
]


def scan_answer_for_leaked_instructions(text: str) -> tuple[str, bool]:
    """İç talimat sızıntısını cevaptan temizler (fail-closed sunum katmanı, D-2).

    Satır bazında çalışır: bir satır sızıntı kalıbıyla eşleşirse TAMAMEN atılır
    (iç monolog genelde kendi paragrafındadır). Meşru içerik dokunulmadan kalır.
    Döner: (temizlenmiş_metin, sızıntı_bulundu_mu).
    """
    if not text:
        return text, False
    leaked = False
    kept: list[str] = []
    for line in text.split("\n"):
        if any(p.search(line) for p in _LEAK_PATTERNS):
            leaked = True
            continue
        kept.append(line)
    cleaned = re.sub(r"\n{3,}", "\n\n", "\n".join(kept)).strip()
    return cleaned, leaked


def check_query(spl: str) -> GuardVerdict:
    warnings: list[str] = []
    stripped = spl.strip()

    # Kural 1: kabul edilen başlangıçlar
    if not (stripped.startswith("index=") or stripped.startswith("search ")
            or stripped.startswith("|")):
        return GuardVerdict(False, "Sorgu index=, search veya | ile başlamalı", [])

    commands = _extract_commands(stripped)

    # Kural 2: denylist
    for cmd in commands:
        if cmd in DENY_COMMANDS:
            return GuardVerdict(False, f"Yasaklı komut: '{cmd}'", [])
        if cmd in WARN_COMMANDS:
            warnings.append(f"Dikkatli komut: '{cmd}' — onay modalında vurgulanacak")

    # Kural 3: zaman aralığı zorunlu (all-time arama = performans faciası)
    if "earliest" not in stripped and not stripped.startswith("|"):
        return GuardVerdict(False, "Sorguda zaman aralığı (earliest=) zorunlu", [])

    # Kural 4: subsearch derinliği
    if stripped.count("[") > 2:
        return GuardVerdict(False, "En fazla 2 seviye subsearch'e izin var", [])

    return GuardVerdict(True, "OK", warnings)


# ---------------------------------------------------------------------------
# Katman 2 — AST denetimi (parser çıktısı, fail-closed, verdict cache)
# ---------------------------------------------------------------------------

def _cache_key(spl: str) -> str:
    normalized = " ".join(spl.lower().split())   # boşluk normalizasyonu
    return hashlib.sha256(normalized.encode()).hexdigest()


class SPLGuard:
    """Regex + AST denetimini birleştiren sorgu denetleyicisi.

    Kullanım::

        guard = SPLGuard(siem)          # siem: parse_query sağlayan adapter
        verdict = await guard.check(spl)
    """

    def __init__(
        self,
        siem: SupportsParseQuery,
        timeout: float | None = None,
        cache_ttl: int = CACHE_TTL,
    ):
        self.siem = siem
        self.timeout = timeout if timeout is not None else settings.parser_check_timeout
        self.cache_ttl = cache_ttl
        self._verdict_cache: dict[str, tuple[float, GuardVerdict]] = {}

    async def check(self, spl: str) -> GuardVerdict:
        """Tam denetim: önce regex (lokal), geçerse AST (parser)."""
        regex_verdict = check_query(spl)
        if not regex_verdict.allowed:
            return regex_verdict

        ast_verdict = await self.check_ast(spl)
        if not ast_verdict.allowed:
            return ast_verdict

        # AST de geçti — iki katmanın uyarılarını tekilleştirerek birleştir
        merged = list(dict.fromkeys(regex_verdict.warnings + ast_verdict.warnings))
        return GuardVerdict(True, "OK", merged)

    async def check_ast(self, spl: str) -> GuardVerdict:
        """Splunk parser çıktısındaki AYRIŞTIRILMIŞ komutlar üzerinde denetim.

        Makrolar parser tarafından genişletilmiş döner — regex'in göremediği,
        makro/subsearch içine gizlenmiş komutlar burada yakalanır.
        """
        key = _cache_key(spl)
        cached = self._verdict_cache.get(key)
        if cached is not None:
            ts, verdict = cached
            if time.time() - ts < self.cache_ttl:
                return verdict

        try:
            parsed = await asyncio.wait_for(
                self.siem.parse_query(spl), timeout=self.timeout
            )
            for cmd in parsed.commands:
                if cmd.lower() in DENY_COMMANDS:
                    verdict = GuardVerdict(
                        False,
                        f"AST denetimi: yasaklı komut '{cmd}' "
                        "(makro/subsearch içinde olabilir)",
                        [],
                    )
                    break
            else:
                verdict = GuardVerdict(True, "OK", [])
        except (asyncio.TimeoutError, Exception) as e:  # noqa: B014
            # FAIL-CLOSED: parser doğrulayamadıysa sorgu denetimsiz GEÇMEZ.
            verdict = GuardVerdict(
                False,
                f"AST doğrulanamadı ({type(e).__name__}) — güvenlik gereği "
                "reddedildi. Onay modu açıksa kullanıcı 'yine de çalıştır' "
                "diyebilir.",
                [AST_UNVERIFIED],
            )

        self._verdict_cache[key] = (time.time(), verdict)
        return verdict
