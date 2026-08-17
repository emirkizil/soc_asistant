"""IOC-farkındalıklı maskeleme + subnet-koruyucu anonimleştirme (v3 Bölüm 6.3).

Tasarım ilkesi: **IOC'ler açık kalır, kişisel veri ve iç ağ bilgisi maskelenir.**

Üç veri sınıfı, üç davranış (internal_only modunda):
- IOC (dış/public IP, hash, dış domain, user-agent, komut satırı) → AÇIK gider
- Kişisel veri (isim, e-posta, TCKN, kredi kartı, şifre/token)     → [USER_001] tokenizasyonu
- İç ağ (RFC1918 IP, iç hostname)                                  → subnet-koruyucu token

Subnet-koruyucu anonimleştirme: `10.20.1.5 → [NET_A_5]`, `10.20.1.6 → [NET_A_6]`,
`10.30.7.12 → [NET_B_12]`. Aynı NET etiketi = aynı subnet; lateral movement
çıkarımı korunur, gerçek adresleme dışarı çıkmaz.

Modlar (config `masking_mode`):
- off           → hiçbir şey maskelenmez (lab)
- internal_only → yukarıdaki tablo (kurumsal varsayılan)
- strict        → IOC'ler dahil her şey maskeli (analiz kalitesinden bilinçli feragat)
"""
import ipaddress
import re
import string

PERSONAL_PATTERNS = {
    "EMAIL": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"),
    "TCKN": re.compile(r"\b[1-9]\d{10}\b"),                      # TC kimlik no
    "CC": re.compile(r"\b(?:\d[ -]?){13,16}\b"),                 # kredi kartı
    "SECRET": re.compile(r"(?i)(password|pwd|token|apikey)\s*[=:]\s*\S+"),
}
PERSONAL_FIELDS = {"Account_Name", "user", "src_user", "dest_user", "email"}
HOSTNAME_FIELDS = {"host", "dest_host", "ComputerName", "dvc"}
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class Masker:
    """IOC-farkındalıklı, deterministik, geri çevrilebilir maskeleme.

    Konuşma başına BİR instance — takip sorularında token'lar tutarlı kalır.
    Akış: rows → mask_rows() → LLM → cevap → unmask_text() → kullanıcı.
    """

    def __init__(self, mode: str = "internal_only",
                 internal_domains: list[str] | None = None):
        self.mode = mode                      # off | internal_only | strict
        self.internal_domains = internal_domains or [".corp.local", ".internal"]
        self.forward: dict[str, str] = {}
        self.reverse: dict[str, str] = {}
        self.counters: dict[str, int] = {}
        self.subnet_labels: dict[str, str] = {}   # "10.20.1" -> "NET_A"

    # --- token üretimi ---------------------------------------------------
    def _token(self, kind: str, value: str) -> str:
        if value in self.forward:
            return self.forward[value]
        self.counters[kind] = self.counters.get(kind, 0) + 1
        token = f"[{kind}_{self.counters[kind]:03d}]"
        self.forward[value] = token
        self.reverse[token] = value
        return token

    def _subnet_token(self, ip_str: str) -> str:
        """RFC1918 IP -> subnet ilişkisi korunarak anonimleştirilir.
        10.20.1.5 ve 10.20.1.6 aynı NET etiketini, kendi host oktedini alır."""
        if ip_str in self.forward:
            return self.forward[ip_str]
        prefix, host = ip_str.rsplit(".", 1)           # /24 varsayımı — config'lenebilir
        if prefix not in self.subnet_labels:
            label = string.ascii_uppercase[len(self.subnet_labels) % 26]
            suffix = len(self.subnet_labels) // 26
            self.subnet_labels[prefix] = f"NET_{label}{suffix or ''}"
        token = f"[{self.subnet_labels[prefix]}_{host}]"
        self.forward[ip_str] = token
        self.reverse[token] = ip_str
        return token

    # --- sınıflandırma ---------------------------------------------------
    def _mask_ip(self, ip_str: str) -> str:
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return ip_str                     # IP görünümlü ama geçersiz — dokunma
        if self.mode == "strict":
            return self._token("EXT_IP" if ip.is_global else "INT_IP", ip_str)
        # internal_only: dış IP = IOC, açık kalır; iç IP subnet-koruyucu anonimleşir
        if ip.is_private:
            return self._subnet_token(ip_str)
        return ip_str

    def _mask_hostname(self, value: str) -> str:
        low = value.lower()
        if any(low.endswith(d) or d.strip(".") in low for d in self.internal_domains):
            return self._token("HOST", value)
        return value

    # --- ana giriş -------------------------------------------------------
    def mask_rows(self, rows: list[dict]) -> list[dict]:
        if self.mode == "off":
            return rows
        masked = []
        for row in rows:
            new_row = {}
            for key, val in row.items():
                sval = str(val)
                if key in PERSONAL_FIELDS and sval:
                    sval = self._token("USER", sval)
                else:
                    for kind, pat in PERSONAL_PATTERNS.items():
                        sval = pat.sub(lambda m: self._token(kind, m.group()), sval)
                    sval = IP_PATTERN.sub(lambda m: self._mask_ip(m.group()), sval)
                    if key in HOSTNAME_FIELDS:
                        sval = self._mask_hostname(sval)
                new_row[key] = sval
            masked.append(new_row)
        return masked

    def unmask_text(self, text: str) -> str:
        for token, real in self.reverse.items():
            text = text.replace(token, real)
        return text
