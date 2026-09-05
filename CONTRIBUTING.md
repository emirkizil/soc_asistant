# AI SOC Assistant'a Katkı Rehberi

Bu belge üç en yaygın katkı tipini açıklar:
1. **Yeni SIEM adapter'ı** (Wazuh, QRadar, Chronicle...)
2. **Yeni hunting playbook'u**
3. **Yeni LLM sağlayıcısı**

Genel akış: fork → değişikliği yap → **test yaz** → PR aç. Testsiz PR
şu an 331/331 olan suite'i kırma riski yaratır; kabul edilmez.

## Kurulum

```bash
git clone <fork-url> && cd soc_asistant
cp .env.example .env       # test için değişkenleri doldur
cd backend
python -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pytest -q         # 331/331 yeşil olmalı
```

Frontend değişikliği yapıyorsan:
```bash
cd frontend && npm install
npm run dev                  # localhost:5173, /api'yi backend'e proxy'ler
```

## 1. Yeni SIEM adapter'ı — `WazuhAdapter` yazdığını varsayalım

**Amaç:** `orchestrator.py`'a hiç dokunmadan yeni bir SIEM'i sisteme sokmak.
Elastic adapter'ı bu yaklaşımın canlı kanıtı ([`app/siem/elastic.py`](backend/app/siem/elastic.py)).

### Adım 1 — `SIEMAdapter` interface'ini uygula

```python
# backend/app/siem/wazuh.py
from app.security.spl_guard import GuardVerdict, ParsedQuery
from app.siem.base import QueryProgress, QueryResult, SchemaInfo, SIEMAdapter

class WazuhAdapter(SIEMAdapter):
    name = "wazuh"
    query_language = "WazuhQL"    # sistem prompt'ta LLM'e bildirilir

    async def test_connection(self) -> bool: ...
    def regex_guard(self, query: str) -> GuardVerdict: ...
    async def validate_query(self, query: str) -> tuple[bool, str]: ...
    async def parse_query(self, query: str) -> ParsedQuery: ...
    async def run_query(self, query, timeout):
        yield QueryProgress(...)
        yield QueryResult(rows=..., total_count=..., fields=...)
    async def discover_schema(self) -> SchemaInfo: ...
```

**Kritik:** `regex_guard` senin dilinin denylist/zaman filtresi kurallarını
uygular — orchestrator "SPL" ya da "WazuhQL" bilmez, sadece
`siem.regex_guard(q)` çağırır.

### Adım 2 — Config + registry

```python
# backend/app/config.py
wazuh_base_url: str = ""
wazuh_api_key: str = ""

# backend/app/siem/registry.py
def _wazuh_from_settings(s: Settings) -> SIEMAdapter:
    if not s.wazuh_base_url or not s.wazuh_api_key:
        raise ValueError("Wazuh yapılandırılmamış — WAZUH_BASE_URL ve WAZUH_API_KEY tanımlayın.")
    return WazuhAdapter(base_url=s.wazuh_base_url, api_key=s.wazuh_api_key)

_ADAPTERS["wazuh"] = _wazuh_from_settings
```

Config'te `siem_adapter: Literal[..., "wazuh"]` de güncelle.

### Adım 3 — Test yaz

En kritik test: **abstraction kanıtı** — aynı `run_agent` fonksiyonu senin
adapter'ınla çalışıyor mu. Elastic adapter'ında örnek:
[`test_elastic_adapter.py::TestOrchestratorPolymorphism`](backend/tests/test_elastic_adapter.py).

```python
async def test_run_agent_wazuh_adapter_ile_calisir(monkeypatch):
    # httpx.MockTransport ile sahte Wazuh API'si → adapter enjekte → run_agent koşturur
    # Assert: sistem prompt'ta query_language="WazuhQL", cevap kullanıcıya döndü
```

**Testsiz PR kabul edilmez.** Adapter interface metotlarının her biri en az
1 unit test'e sahip olmalı. Elastic adapter'ının 24 testine bak, benzer
kapsam bekleniyor.

### Adım 4 — Frontend (opsiyonel)

`Settings.jsx` şu an sadece Splunk'ı yapılandırıyor. Farklı adapter için
formu genişletmek istersen frontend Katkı Rehberi (yakında).

## 2. Yeni hunting playbook'u

Bu daha basit — tek dosya, tek entry. Örnek: "PowerShell Empire beacon
tespiti" playbook'u ekleyelim.

### Tek yapılacak

```python
# backend/app/hunting/playbooks.py'ye ekle:
HuntingPlaybook(
    id="powershell_empire_beacon",
    name="PowerShell Empire Beacon Göstergesi",
    description="Sysmon EventCode 1'de -encodedcommand içeren süreçler",
    mitre_techniques=["T1059.001", "T1071.001"],
    # DİKKAT: index adını SABİT YAZMA. `{index}` yer tutucusu kullan —
    # `HUNT_INDEX` ayarından çözülür, böylece playbook her kurulumda çalışır.
    spl_template=(
        "{index} sourcetype=XmlWinEventLog EventCode=1 "
        "CommandLine=\"*-encodedcommand*\" earliest=-1h "
        "| stats count by ComputerName, User, CommandLine | sort - count"
    ),
    finding_threshold=1,
    default_severity="yüksek",
    escalate_if_over=3,
    escalated_severity="kritik",
    # Chat modu yönlendirmesi: bu playbook'a uyan sorularda kullanılacak anahtar
    # kelimeler. Kullanıcı bu terimleri sorunca orchestrator serbest SPL yerine
    # doğrudan bu playbook'u çalıştırır (O-5). Çok-kelimeli ifadeler daha güçlü.
    keywords=["powershell empire", "empire beacon", "encodedcommand", "beacon"],
),
```

Sistem otomatik toplar — hunt endpoint'i, matris, rapor, chat `run_playbook`
tool'u, preroute yönlendirmesi, testler hepsi otomatik tanır (playbook count'u
test ediyorsa güncelle: `test_hunting.py::test_yedi_playbook_var`).

## 3. Yeni LLM sağlayıcısı

`LLMProvider` interface uygula, `deps.get_llm()`'e dispatch ekle. Örnek:
[`ollama_provider.py`](backend/app/llm/ollama_provider.py) — hem `chat()`
uygular hem de Ollama'nın OpenAI-style tool call formatını Anthropic message
formatına çevirir (`_to_ollama_messages`, `_to_ollama_tool` dönüşümleri).

## Kod stili

- Python 3.12, type hints her yerde
- Yeni dosyada docstring: neyi yapıyor + hangi rehber bölümü + tasarım kararı
- Test dosyası adı: `test_<konu>.py`, async testler `async def test_...`
  (pytest-asyncio auto-mode)
- Commit mesajı: `alan: özet` (`hunting: Wazuh adapter eklendi`)

## Test yazma

Konvansiyon:
- **Unit** — module'ün tek fonksiyonu izole test
- **End-to-end** — orchestrator/API seviyesinde tam akış (`test_api.py` örneği)
- **Abstraction kanıtı** — polymorphism testleri (yeni adapter için ZORUNLU)

Sahte fixture'lar `httpx.MockTransport` ve `FakeLLM` sınıflarıyla —
mevcut testlerdeki pattern'i takip et.

## PR süreci

1. Fork → feature branch
2. Değişiklik + testler
3. `pytest -q` → 331+ (senin testlerini de ekleyerek) yeşil
4. PR aç, açıklamada:
   - Ne değişti (1 paragraf)
   - Neden gerekti (1 paragraf)
   - Test kapsamı (hangi senaryolar)

## Sorular

Issue aç ya da PR açıklamasında sor. Katkı için teşekkürler!
