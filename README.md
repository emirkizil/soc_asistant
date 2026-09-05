# AI SOC Assistant

Doğal dilde soru sorulan, SIEM loglarını LLM ile analiz eden,
güvenlik katmanlı, agentic mimarili açık kaynak SOC asistanı.

> *"Son 1 saatte DC01'e brute force var mı?"* → LLM SPL üretir → **SPL Guard**
> (regex + AST + fail-closed) denetler → **onay modu**nda kullanıcı görür →
> Splunk'ta async job olarak koşar → sonuç özetlenir, kişisel veri/iç IP
> maskelenir → LLM MITRE eşleştirmesi + şiddet + aksiyon önerisiyle cevap yazar.

Ya da **Otomatik Tarama Modu** — tek tıkla 7 hunting playbook (Kerberoasting,
brute force, AS-REP, lateral movement, hesap kilitlenme, yeni hesap, ayrıcalık
atama) arka arkaya koşar; baseline sapma tespiti + konsolide SOC brifingi +
MITRE ATT&CK matrisi + indirilebilir Markdown rapor.

## Öne çıkanlar

- **Agentic tool-use döngüsü** — model kaç sorgu gerekirse koşar, kendi
  kararıyla dallanır, sonunda sentezler
- **Dört katmanlı SPL Guard** — regex → AST (parser) → fail-closed → Splunk
  RBAC (defense in depth)
- **IOC-farkındalıklı maskeleme** — dış IP açık (analiz için gerekli),
  RFC1918 subnet-koruyucu tokenize (`10.20.1.5` → `[NET_A_5]`)
- **Rare event detection** — güvenlikte sinyal çoğunlukla azınlıktadır,
  cardinality filtreli allowlist ile yakalanır
- **Baseline sapma tespiti** — nightly biriktirilen playbook normali ile
  bugünkü sonuç kıyaslanır; sapmada şiddet bir kademe yükselir
- **Playbook-first chat** — bilinen tekniklerde (spray, kerberoasting, lateral
  movement...) model sıfırdan SPL yazmaz; deterministik preroute + `run_playbook`
  tool'u ile doğrulanmış playbook'u çalıştırır, MITRE/şiddet oradan gelir
- **SIEM abstraction** — `SplunkAdapter` + `ElasticAdapter` var, `WazuhAdapter`
  yazan biri orchestrator'a hiç dokunmaz (bkz. [CONTRIBUTING](CONTRIBUTING.md))
- **LLM sağlayıcı soyutlaması** — Anthropic Claude *veya* lokal Ollama
- **MCP Server** — aynı çekirdek Claude Desktop'a bağlanabilir
  (bkz. [mcp-server/](mcp-server/README.md))

## SPL üretim doğruluğu

İki katmanlı ölçüm (rehberin §13'ü):

| Ölçüm | Yöntem | Sonuç |
|---|---|---|
| **Statik eval** — 30 soru | `must_contain`/`must_not_contain` denetimi (Splunk gerekmez) | **%70** (21/30) |
| **Execution eval** — 10 soru | Referans SPL vs üretilen SPL Splunk'ta koşulur, anahtar metrik (row_count + must_find_values) karşılaştırılır | **%90** (9/10) |

Her ikisi de `llama3.1:8b` (Ollama). Dosyalar:
- [dataset.jsonl](backend/tests/evals/dataset.jsonl) + [run_evals.py](backend/tests/evals/run_evals.py)
- [execution_dataset.jsonl](backend/tests/evals/execution_dataset.jsonl) + [execution_eval.py](backend/tests/evals/execution_eval.py)

## Hızlı kurulum

```bash
git clone <repo> && cd soc_asistant
cp .env.example .env
# .env içindeki JWT ve Fernet anahtarlarını üret:
python -c "import secrets; print('JWT_SECRET_KEY=' + secrets.token_hex(32))"
python -c "from cryptography.fernet import Fernet; print('SECRET_ENCRYPTION_KEY=' + Fernet.generate_key().decode())"

docker compose up --build
# → Frontend: http://localhost:3000
# → Backend:  http://localhost:8000/health
```

Arayüzden **kayıt ol** → **giriş yap** → **Ayarlar** ile Splunk'ı bağla
(veya `.env`'de doğrudan `SPLUNK_BASE_URL` + `SPLUNK_TOKEN` tanımla) → soru sor.

> **`HUNT_INDEX`'i ayarlamayı unutma.** Hunting playbook'ları bu index'i tarar
> ve varsayılanı `main`'dir. Windows Security logların başka bir index'teyse
> playbook'lar sessizce 0 satır döndürür — "bulgu yok" raporu alırsın ama
> aslında hiç bakılmamıştır. Hangi index olduğunu Splunk'ta şöyle bulursun:
>
> ```
> | tstats count where index=* by index, sourcetype
> ```
>
> Birden fazla index için virgülle ayır: `HUNT_INDEX=winlog,main`

## Mimari

```
┌────────────────────────────────────────────────────────────┐
│                    FRONTEND (React + Vite)                 │
│  Chat · SSE canlı durum · SPL onay modalı                  │
│  MITRE ATT&CK matrisi · Markdown rapor export              │
└──────────────────────────────┬─────────────────────────────┘
                               │ HTTP + SSE
┌──────────────────────────────▼─────────────────────────────┐
│                     API KATMANI (FastAPI)                  │
│  /api/v1/ask (SSE) · /hunt · /approve · /connect · /auth   │
│  JWT auth · rate limit · CORS · X-Process-Time             │
└──────────────────────────────┬─────────────────────────────┘
                               │
┌──────────────────────────────▼─────────────────────────────┐
│                   CORE — AGENT ORCHESTRATOR                │
│  Agentic tool-use döngüsü · Dinamik iterasyon bütçesi      │
│  In-place context pruning · Human-in-the-loop onay         │
│  Sorgu cache · Model routing (fast/smart)                  │
│  Hunting motoru + baseline sapma tespiti                   │
└─────┬──────────────────┬──────────────────┬────────────────┘
      │                  │                  │
┌─────▼─────┐   ┌────────▼────────┐   ┌─────▼──────────────┐
│ SECURITY  │   │  LLM PROVIDER   │   │  SIEM ABSTRACTION  │
│ SPLGuard  │   │  Claude         │   │  SplunkAdapter     │
│  regex+AST│   │  Ollama         │   │  ElasticAdapter    │
│ Masker    │   │  (prompt caching│   │  (async job/ES|QL) │
│  IOC-aware│   │   fast/smart)   │   │                    │
│ Framing   │   └─────────────────┘   └────────────────────┘
└───────────┘
      │
┌─────▼──────────────────────────────────────────────────────┐
│  STORAGE (Postgres) · Audit log · Conversation persist    │
│  SIEMConnection (Fernet) · HuntReport · HuntingBaseline   │
│  APScheduler (nightly schema discovery + baseline job)    │
└────────────────────────────────────────────────────────────┘
```

Ayrıntı: [PROJE_RAPORU.md](PROJE_RAPORU.md) (topoloji + katmanlı diyagram +
uçtan uca sorgu yaşam döngüsü + rehber uyum tablosu).

## Tehdit modeli

| Tehdit | Savunma |
|---|---|
| LLM yıkıcı SPL üretsin (`\|delete`) | SPL Guard katman 1 — regex denylist |
| Makro içine gizlenmiş komut | SPL Guard katman 2 — Splunk parser AST |
| Parser hile ile atlatılsın | Fail-closed (2s timeout → reddet) + client-side pipe-split fallback |
| Guard yazılım seviyesinde atlatılsın | Splunk RBAC — servis hesabı `delete`/`rest`/`collect` yetkisiz |
| Log'a gömülü prompt injection | `<untrusted_log_data>` çerçevesi + sistem prompt ilkesi |
| Kişisel veri dış LLM'e sızsın | `masking_mode=internal_only` (varsayılan) — tokenize |
| İç ağ haritası açılsın | Subnet-koruyucu anonimleştirme — `[NET_A_5]` |
| Splunk token düz metin | Fernet ile şifreli DB saklama |
| LLM çağrı bombası | Kullanıcı başına günlük istek limiti (429) |
| Sorgu spam'i | Konuşma-scope'lu SPL sonuç cache (TTL 5dk) |
| Sahte "hepsi temiz" hunt raporu | Tüm playbook'lar fail ise LLM'e çağrı yapılmaz, kullanıcıya net hata gösterilir |
| Sahte alarm — 0 bulguda "ŞİDDET: YÜKSEK" | Hiç bulgu yoksa LLM'e çağrı yapılmaz, brifing deterministik üretilir; temiz playbook'un varsayılan şiddeti LLM'e hiç gönderilmez |
| Sessiz yanlış-negatif — bozuk sorgu "tehdit yok"a dönsün (chat) | 0 satırda üst-küme kontrol sorgusu çalışır; omurgada (index+EventCode) olay VARSA sonuç "ŞÜPHELİ BOŞ" işaretlenir, model "tehdit yok" DİYEMEZ, doğru alanla tekrar dener (fail-closed sonuç yorumlama). Varlık kontrolü yalnız FİLTRE alanlarını değil `\| stats ... by <alan>` gruplama alanlarını ve `sourcetype` DEĞERİNİ de kapsar — yanlış alan `by`'da ya da uydurma sourcetype'ta olsa bile 0 satır sessizce "temiz"e dönemez |
| Sessiz yanlış-negatif — playbook bozuk ama "temiz" görünsün (hunt) | Aynı kontrol sorgusu her playbook'a uygulanır; 0 satır + omurgada olay VARSA playbook `unverified` (doğrulanamadı) işaretlenir, "hepsi temiz" brifingi yazılmaz |
| Cevap metnindeki yıkıcı SPL (kopyala-yapıştır) | Nihai cevaptaki kod blokları taranır; `\|delete`/`outputlookup`/`sendemail` gibi komut içeren blok redakte edilir — guard sadece çalıştırılan değil, GÖSTERİLEN SPL'i de denetler |
| Uydurma iddia — yanlış alt-teknik / şiddet / aksiyon (halüsinasyon) | Alt-teknik (T1110 → T1110.003), şiddet ve aksiyon önerileri VERİ ŞEKLİNDEN kural tabanlı çıkarılır (`hunting/shapes.py`); LLM yalnızca bu yapılandırılmış sonucu dile çevirir, karar vermez |

## Faz durumu

| Faz | Durum |
|---|---|
| Faz 1 — Güvenli çekirdek (MVP) | ✅ |
| Faz 2 — Akıllı ve güvenilir | ✅ (JWT auth, Postgres persist, Fernet, /connect, MITRE lokal DB, statik eval) |
| Faz 3 — Gizlilik ve esneklik | ✅ (IOC-maskeleme, Ollama, sorgu cache + rate limit, model routing, execution eval %90) |
| Faz 4 — Gelişmiş yetenekler | ✅ (7 hunting playbook + baseline sapma tespiti + Markdown rapor + MITRE matris + Elastic adapter) |
| Faz 5 — Ekosistem ve yayın | ✅ (MCP server + docker compose + tehdit modeli README + CONTRIBUTING) |

## Testler

```bash
cd backend
python -m venv .venv && .venv/Scripts/pip install -r requirements.txt
.venv/Scripts/python -m pytest -v          # 331/331
```

## Katkı

Yeni SIEM adapter'ı, hunting playbook'u ya da tehdit tespit senaryosu eklemek
istersen: [CONTRIBUTING.md](CONTRIBUTING.md).

## Lisans

MIT — bkz. [LICENSE](LICENSE).
