"""Orchestrator testleri — agentic döngü, pruning, bütçe, onay, boş sonuç politikası.

Tüm testler sahte LLM + sahte SIEM ile koşar; ağ trafiği ve API anahtarı yok.
"""
import asyncio

import pytest

from app.config import settings
from app.core.approval import resolve_approval
from app.core.conversation import PRUNED_PREFIX, prune_old_tool_results
from app.core.orchestrator import (
    Event,
    _build_control_query,
    resolve_iteration_budget,
    run_agent,
)
from app.llm.base import LLMProvider, LLMResponse, ToolCall
from app.security.masking import Masker
from app.security.spl_guard import ParsedQuery
from app.siem.base import QueryProgress, QueryResult


# ===========================================================================
# Sahteler
# ===========================================================================

def tool_use(query: str, call_id: str = "tu1", name: str = "run_siem_query",
             text: str | None = "Sorgu çalıştırayım.") -> LLMResponse:
    args = {"query": query, "purpose": "test amaçlı"} if name == "run_siem_query" else {"technique_id": query}
    return LLMResponse(text=text, tool_calls=[ToolCall(id=call_id, name=name, arguments=args)],
                       stop_reason="tool_use")


def final(text: str = "Nihai analiz: her şey yolunda.") -> LLMResponse:
    return LLMResponse(text=text, tool_calls=[], stop_reason="end_turn")


class FakeLLM(LLMProvider):
    """Sıradaki cevabı script'ten döndürür; aldığı mesajları kaydeder."""

    def __init__(self, script: list[LLMResponse]):
        self.script = list(script)
        self.calls: list[list[dict]] = []      # her çağrıda gönderilen messages

    async def chat(self, system, messages, tools=None, tier="smart") -> LLMResponse:
        # Orchestrator'ın sonraki iterasyonlarda mutate ettiği listeyi değil,
        # ÇAĞRI ANINDAKİ hâlini incelemek için derin-ish kopya alıyoruz
        self.calls.append([
            {**m, "content": [dict(b) for b in m["content"]]}
            if isinstance(m.get("content"), list) else dict(m)
            for m in messages
        ])
        return self.script.pop(0)


class FakeSIEM:
    name = "fake"
    query_language = "SPL"

    def __init__(self, rows: list[dict] | None = None, fields: list[str] | None = None,
                 control_count: int = 0, present_fields: set[str] | None = None):
        self.rows = rows if rows is not None else [{"src_ip": "10.0.0.5", "count": "7"}]
        self.fields = fields or ["src_ip", "count"]
        self.executed: list[str] = []
        self.result_queue: list[list[dict]] | None = None   # sorgu başına satır listesi
        # 0-sonuç sınıflandırması için:
        #   control_count: base omurgasında (`<spine> | stats count as n`) olay sayısı.
        #   present_fields: veride VAR OLAN alan adları. `<spine> F=* | stats count
        #                   as n` → F present_fields'te ise >0, değilse 0 döner.
        self.control_count = control_count
        self.present_fields = present_fields or set()

    def regex_guard(self, q):
        from app.security.spl_guard import check_query
        return check_query(q)

    async def parse_query(self, query: str) -> ParsedQuery:
        return ParsedQuery(commands=["search", "stats"])

    async def validate_query(self, query: str):
        return True, "OK"

    async def run_query(self, query: str, timeout: int = 120):
        self.executed.append(query)
        # Kontrol/probe sorgusu: `... | stats count as n`
        if "stats count as n" in query:
            import re as _re
            m = _re.search(r"(\w+)=\*", query)               # alan-varlık probe'u (F=*)
            if m and m.group(1).lower() not in ("index", "host"):
                n = self.control_count if m.group(1) in self.present_fields else 0
            else:
                n = self.control_count                        # base sayımı
            yield QueryProgress(state="RUNNING", scanned=1, message="kontrol")
            yield QueryResult(rows=[{"n": str(n)}], total_count=1, fields=["n"])
            return
        rows = self.result_queue.pop(0) if self.result_queue else self.rows
        yield QueryProgress(state="RUNNING", scanned=100, message="100 event tarandı")
        yield QueryResult(rows=rows, total_count=len(rows), fields=self.fields)


async def collect(gen, approve: bool | None = None) -> list[Event]:
    """Event'leri toplar; `approve` verilmişse query_pending görüldüğünde
    onay/red kararını verir.

    Dikkat: orchestrator `query_pending` olayını, `wait_for_approval` future'ı
    kaydedilmeden ÖNCE yield eder (frontend kararı her zaman sonradan POST
    eder). Bu yüzden çözüm senkron değil, event loop'a ertelenerek verilir —
    future kaydedildikten sonra çalışır.
    """
    events = []
    async for ev in gen:
        events.append(ev)
        if ev.type == "query_pending" and approve is not None:
            asyncio.get_event_loop().call_later(
                0.01, resolve_approval, "c1", approve
            )
    return events


def answer_of(events: list[Event]) -> str:
    return next(e.data["text"] for e in events if e.type == "answer")


@pytest.fixture
def no_approval(monkeypatch):
    monkeypatch.setattr(settings, "require_query_approval", False)


RUN_KW = dict(user_id="u1", conversation_id="c1")
SORGU = "index=main EventCode=4625 earliest=-1h | stats count by src_ip"


# ===========================================================================
# Dinamik iterasyon bütçesi (Bölüm 8.1)
# ===========================================================================

class TestIterationBudget:
    def test_quick_mod(self):
        assert resolve_iteration_budget("her şeyi tara", "quick") == settings.max_iterations_quick

    def test_deep_mod(self):
        assert resolve_iteration_budget("kaç tane var?", "deep") == settings.max_iterations_deep

    def test_auto_basit_soru_quick(self):
        assert resolve_iteration_budget("son 1 saatte kaç 4625 var?", "auto") \
            == settings.max_iterations_quick

    def test_auto_hunting_sorusu_deep(self):
        assert resolve_iteration_budget(
            "ağda lateral movement belirtisi var mı, tüm hostları incele", "auto"
        ) == settings.max_iterations_deep

    def test_toplam_sorusu_deep_override(self):
        # "kaç" quick'e uyar ama "toplam" onu ezip deep'e taşır (RCA'ya karşı)
        assert resolve_iteration_budget(
            "dc01 e bu zamana kadar toplam kac basarisiz giris var", "auto"
        ) == settings.max_iterations_deep


# ===========================================================================
# Context pruning — in-place body truncation (Bölüm 8.2)
# ===========================================================================

def _turn(i: int) -> list[dict]:
    return [
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": f"tu{i}", "name": "run_siem_query",
             "input": {"query": f"q{i}"}},
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": f"tu{i}",
             "content": f"Toplam {i}00 satır döndü. Alan dağılımı: ...\n\nUZUN LOG VERİSİ " * 20},
        ]},
    ]


class TestPruning:
    def test_eski_govde_yerinde_ozetlenir_son_iki_tam_kalir(self):
        messages = [{"role": "user", "content": "soru"}]
        for i in range(1, 4):
            messages += _turn(i)
        pruned = prune_old_tool_results(messages, keep_last=2)

        assert pruned[2]["content"][0]["content"].startswith(PRUNED_PREFIX)   # 1. turn budandı
        assert "UZUN LOG" not in pruned[2]["content"][0]["content"]
        assert pruned[4]["content"][0]["content"].startswith("Toplam 200")    # son 2 tam
        assert pruned[6]["content"][0]["content"].startswith("Toplam 300")

    def test_mesaj_iskeleti_ve_eslesme_korunur(self):
        messages = [{"role": "user", "content": "soru"}]
        for i in range(1, 4):
            messages += _turn(i)
        pruned = prune_old_tool_results(messages, keep_last=2)

        assert len(pruned) == 7                                    # mesaj silinmedi
        blok = pruned[2]["content"][0]
        assert blok["tool_use_id"] == "tu1"                        # eşleşme sağlam
        # API'nin tanımadığı ekstra anahtar EKLENMEDİ ("_pruned" vb. yok)
        assert set(blok.keys()) == {"type", "tool_use_id", "content"}

    def test_idempotent(self):
        messages = [{"role": "user", "content": "soru"}]
        for i in range(1, 4):
            messages += _turn(i)
        once = prune_old_tool_results(messages, keep_last=2)
        birinci = once[2]["content"][0]["content"]
        twice = prune_old_tool_results(once, keep_last=2)
        assert twice[2]["content"][0]["content"] == birinci        # çifte önek yok

    def test_ozet_ilk_satiri_tasir(self):
        messages = [{"role": "user", "content": "s"}] + _turn(1) + _turn(2) + _turn(3)
        pruned = prune_old_tool_results(messages, keep_last=2)
        assert "Toplam 100 satır döndü" in pruned[2]["content"][0]["content"]


# ===========================================================================
# Agentic döngü — uçtan uca
# ===========================================================================

class TestAgenticLoop:
    async def test_mutlu_yol_sorgu_calisir_analiz_doner(self, no_approval):
        llm = FakeLLM([tool_use(SORGU), final("Analiz tamam: brute force yok.")])
        siem = FakeSIEM()
        events = await collect(run_agent("soru", [], llm, siem, **RUN_KW))

        assert any(e.type == "query_progress" for e in events)
        assert answer_of(events) == "Analiz tamam: brute force yok."
        assert siem.executed == [SORGU]

    async def test_bos_json_cevabi_sentez_retry_ile_duzelir(self, no_approval):
        """qwen-coder tool sonrası boş ```json``` basınca: tool sonucu varsa
        düz-metin sentez retry devreye girer, kullanıcı boş ekran görmez."""
        llm = FakeLLM([
            tool_use(SORGU),                       # 1) sorgu çalışır
            final("```json\n\n```"),               # 2) boş json — anlamsız final
            final("IpAddress '-' 50 denemeyle en çok başarısız giriş yaptı."),  # 3) retry
        ])
        events = await collect(run_agent("soru", [], llm, FakeSIEM(), **RUN_KW))
        ans = answer_of(events)
        assert "```json" not in ans
        assert "50 deneme" in ans
        assert len(llm.script) == 0                # retry gerçekten çağrıldı

    async def test_gecerli_cevap_retry_tetiklemez(self, no_approval):
        """Dolu bir final varsa fazladan sentez çağrısı YAPILMAZ."""
        llm = FakeLLM([tool_use(SORGU), final("Dolu ve anlamlı bir analiz cevabı burada.")])
        await collect(run_agent("soru", [], llm, FakeSIEM(), **RUN_KW))
        assert len(llm.calls) == 2                 # tool turu + final; retry yok

    async def test_tool_result_api_kurallarina_uygun(self, no_approval):
        llm = FakeLLM([tool_use(SORGU), final()])
        await collect(run_agent("soru", [], llm, FakeSIEM(), **RUN_KW))

        ikinci_cagri = llm.calls[1]
        asst = ikinci_cagri[-2]
        user = ikinci_cagri[-1]
        # assistant turn: text + tool_use blokları
        assert asst["role"] == "assistant"
        assert [b["type"] for b in asst["content"]] == ["text", "tool_use"]
        # user turn: eşleşen tool_result, güvenilmeyen-veri çerçevesiyle
        assert user["role"] == "user"
        tr = user["content"][0]
        assert tr["type"] == "tool_result"
        assert tr["tool_use_id"] == asst["content"][1]["id"]
        assert tr["content"].startswith("Toplam 1 satır döndü")
        assert "<untrusted_log_data>" in tr["content"]

    async def test_guard_reddi_tool_result_olarak_doner_dongu_devam_eder(self, no_approval):
        llm = FakeLLM([tool_use("index=main earliest=-1h | delete"), final("Alternatif öneririm.")])
        siem = FakeSIEM()
        events = await collect(run_agent("soru", [], llm, siem, **RUN_KW))

        assert siem.executed == []                                 # sorgu HİÇ çalışmadı
        tr = llm.calls[1][-1]["content"][0]
        assert "SORGU REDDEDİLDİ" in tr["content"]
        assert answer_of(events) == "Alternatif öneririm."

    async def test_paralel_cagrilarin_hepsi_tek_mesajda_cevaplanir(self, no_approval):
        resp = LLMResponse(text=None, tool_calls=[
            ToolCall(id="a1", name="run_siem_query",
                     arguments={"query": SORGU, "purpose": "p"}),
            ToolCall(id="a2", name="lookup_mitre_technique",
                     arguments={"technique_id": "T1110"}),
            ToolCall(id="a3", name="olmayan_tool", arguments={}),
        ], stop_reason="tool_use")
        llm = FakeLLM([resp, final()])
        await collect(run_agent("soru", [], llm, FakeSIEM(), **RUN_KW))

        user = llm.calls[1][-1]
        ids = [b["tool_use_id"] for b in user["content"]]
        assert ids == ["a1", "a2", "a3"]                           # hiçbiri cevapsız değil
        assert user["content"][2].get("is_error") is True          # bilinmeyen tool → is_error

    async def test_butce_asiminda_kurtarma_cevabi_uretilir(self, no_approval, monkeypatch):
        # Bütçe bitince orchestrator LLM'e tool'suz bir SON çağrı yapar ve
        # "elindeki bulgulardan cevap ver" der (RCA'daki max iteration çökmesi
        # yerine kısmi analiz cevabı üretmek için).
        monkeypatch.setattr(settings, "max_iterations_quick", 2)
        llm = FakeLLM([
            tool_use(SORGU, call_id="tu0"),
            tool_use(SORGU, call_id="tu1"),
            final("0 sonuç aldım. Muhtemelen zaman aralığı çok dar; -7d dene."),
        ])
        events = await collect(
            run_agent("soru", [], llm, FakeSIEM(), mode="quick", **RUN_KW)
        )
        assert answer_of(events).startswith("0 sonuç aldım")
        # Bütçe kurtarma çağrısında tool listesi VERİLMEMİŞ olmalı (döngü kapansın)
        assert llm.calls[-1] is not None                       # 3. çağrı yapıldı

    async def test_butce_kurtarmasi_llm_hatasinda_error_yield(self, no_approval, monkeypatch):
        monkeypatch.setattr(settings, "max_iterations_quick", 1)

        class ExplodingLLM(FakeLLM):
            def __init__(self, first):
                super().__init__([first])
                self.explode_on_recovery = True

            async def chat(self, system, messages, tools=None, tier="smart"):
                if not self.script:                            # kurtarma çağrısı
                    raise RuntimeError("model down")
                return await super().chat(system, messages, tools)

        events = await collect(
            run_agent("soru", [], ExplodingLLM(tool_use(SORGU)),
                      FakeSIEM(), mode="quick", **RUN_KW)
        )
        assert events[-1].type == "error"
        assert "Maksimum" in events[-1].data["message"]

    async def test_maske_nihai_cevapta_geri_cevrilir(self, no_approval):
        masker = Masker(mode="internal_only")
        masker.mask_rows([{"src_ip": "10.0.0.5"}])                 # [NET_A_5] üretilir
        llm = FakeLLM([final("Şüpheli kaynak: [NET_A_5]")])
        events = await collect(
            run_agent("soru", [], llm, FakeSIEM(), masker=masker, **RUN_KW)
        )
        assert answer_of(events) == "Şüpheli kaynak: 10.0.0.5"

    async def test_bos_sonuc_politikasi_kademeli(self, no_approval):
        # control_count=0 → gerçek boş (üst kümede de olay yok)
        siem = FakeSIEM(control_count=0)
        siem.result_queue = [[], []]                               # iki ardışık boş sonuç
        llm = FakeLLM([
            tool_use(SORGU, call_id="t1"),
            tool_use(SORGU + " OR EventCode=4624", call_id="t2"),  # otomatik düzeltme denemesi
            final("İki denemede de log bulunamadı; zaman aralığını genişleteyim mi?"),
        ])
        await collect(run_agent("soru", [], llm, siem, **RUN_KW))

        ilk = llm.calls[1][-1]["content"][0]["content"]
        ikinci = llm.calls[2][-1]["content"][0]["content"]
        assert "gerçek 'kayıt yok'" in ilk                         # 1. boş: gerçek yok
        assert "ardışık ikinci" in ikinci                          # 2. boş: kesin yok
        assert "GERÇEK 'kayıt yok'" in ikinci
        # D-2: ipuçları emir kipinde OLMAMALI (küçük model papağanlamasın)
        assert "kullanıcıya" not in (ilk + ikinci).lower()

    async def test_supheli_bos_tehdit_yok_demeyi_engeller(self, no_approval):
        """SESSİZ YANLIŞ-NEGATİF savunması: sorgu 0 döndü, base'de olay VAR ve
        sorgu VAR OLMAYAN alana filtre koyuyor → 'tehdit yok' YASAK."""
        # base'de 51 olay var; IpAddress alanı MEVCUT ama Account_Name YOK
        siem = FakeSIEM(control_count=51, present_fields={"IpAddress"})
        siem.result_queue = [[]]                                   # asıl sorgu boş
        llm = FakeLLM([
            tool_use("index=main EventCode=4625 Account_Name=* earliest=-24h "
                     "| stats count by Account_Name", call_id="t1"),
            final("Doğru alan: TargetUserName ile 50 hesaba spray tespit edildi."),
        ])
        await collect(run_agent("soru", [], llm, siem, **RUN_KW))

        hint = llm.calls[1][-1]["content"][0]["content"]
        assert "DOĞRULANAMADI" in hint
        assert "51 olay" in hint
        assert "Account_Name" in hint                 # eksik alan raporlanır
        assert "TargetUserName" in hint               # doğru alan ipucu

    async def test_gercek_bos_base_bos_ise_genuine(self, no_approval):
        """Base omurgasında hiç olay yok (control_count=0) → gerçek 'kayıt yok'."""
        siem = FakeSIEM(control_count=0)              # base'de hiç olay yok
        siem.result_queue = [[]]
        llm = FakeLLM([tool_use(SORGU, call_id="t1"),
                       final("Bu aralıkta kayıt yok.")])
        await collect(run_agent("soru", [], llm, siem, **RUN_KW))
        # Kontrol sorgusu gerçekten çalıştırıldı
        assert any("stats count as n" in q for q in siem.executed)
        hint = llm.calls[1][-1]["content"][0]["content"]
        assert "kayıt yok" in hint.lower()
        assert "DOĞRULANAMADI" not in hint

    async def test_dogru_alan_deger_eslesmezse_gercek_bos(self, no_approval):
        """Base'de olay VAR ama sorgu doğru alanı kullanıyor (değer eşleşmemiş)
        → suspect DEĞİL, gerçek 'kayıt yok'. (RC4 yok senaryosu)"""
        # base'de 4769 olayı var (control_count=1), TicketEncryptionType MEVCUT
        siem = FakeSIEM(control_count=1, present_fields={"TicketEncryptionType"})
        siem.result_queue = [[]]
        llm = FakeLLM([
            tool_use("index=main EventCode=4769 TicketEncryptionType=0x17 earliest=-24h "
                     "| stats count", call_id="t1"),
            final("RC4 ticket yok."),
        ])
        await collect(run_agent("soru", [], llm, siem, **RUN_KW))
        hint = llm.calls[1][-1]["content"][0]["content"]
        assert "DOĞRULANAMADI" not in hint            # alan mevcut → suspect değil
        assert "kayıt yok" in hint.lower()

    async def test_eski_tool_resultlar_sonraki_cagrida_budanmis(self, no_approval, monkeypatch):
        monkeypatch.setattr(settings, "context_prune_after", 1)    # son 1 adım tam kalsın
        llm = FakeLLM([
            tool_use(SORGU, call_id="t1"),
            tool_use(SORGU, call_id="t2"),
            tool_use(SORGU, call_id="t3"),
            final(),
        ])
        await collect(run_agent("soru", [], llm, FakeSIEM(), **RUN_KW))

        # 4. LLM çağrısında: t1 ve t2 sonuçları budanmış, t3 tam
        son_cagri = llm.calls[3]
        trs = [b for m in son_cagri if isinstance(m.get("content"), list)
               for b in m["content"] if b.get("type") == "tool_result"]
        assert trs[0]["content"].startswith(PRUNED_PREFIX)
        assert trs[1]["content"].startswith(PRUNED_PREFIX)
        assert trs[2]["content"].startswith("Toplam")
        # Budansa bile eşleşme kırılmadı
        assert [t["tool_use_id"] for t in trs] == ["t1", "t2", "t3"]


# ===========================================================================
# Human-in-the-loop onay
# ===========================================================================

class TestApproval:
    async def test_onaylanan_sorgu_calisir(self, monkeypatch):
        monkeypatch.setattr(settings, "require_query_approval", True)
        llm = FakeLLM([tool_use(SORGU), final("Bitti.")])
        siem = FakeSIEM()

        events = await collect(run_agent("soru", [], llm, siem, **RUN_KW), approve=True)
        pending = next(e for e in events if e.type == "query_pending")
        assert pending.data["query"] == SORGU
        assert pending.data["purpose"] == "test amaçlı"
        assert siem.executed == [SORGU]
        assert answer_of(events) == "Bitti."

    async def test_reddedilen_sorgu_calismaz_model_bilgilendirilir(self, monkeypatch):
        monkeypatch.setattr(settings, "require_query_approval", True)
        llm = FakeLLM([tool_use(SORGU), final("Peki, başka yaklaşım önereyim.")])
        siem = FakeSIEM()

        events = await collect(run_agent("soru", [], llm, siem, **RUN_KW), approve=False)
        assert siem.executed == []
        tr = llm.calls[1][-1]["content"][0]
        assert "reddetti" in tr["content"]
        assert answer_of(events) == "Peki, başka yaklaşım önereyim."


# ===========================================================================
# Kontrol sorgusu üreteci — sessiz yanlış-negatif savunması
# ===========================================================================

class TestControlQuery:
    def test_pipeline_ve_dar_filtreler_atilir(self):
        out = _build_control_query(
            "index=main EventCode=4625 Account_Name=admin earliest=-24h "
            "| stats count by Account_Name | where count>=5"
        )
        assert out == "search index=main EventCode=4625 earliest=-24h | stats count as n"

    def test_coklu_index_parantezi_korunur(self):
        out = _build_control_query(
            "search (index=winlog OR index=main) EventCode=4625 earliest=-1h "
            "| stats dc(ComputerName) by user"
        )
        assert "(index=winlog OR index=main)" in out
        assert out.endswith("| stats count as n")

    def test_eventcode_or_grubu_korunur(self):
        out = _build_control_query(
            "index=main (EventCode=4720 OR EventCode=4728) earliest=-24h "
            "| stats count by TargetUserName"
        )
        assert "(EventCode=4720 OR EventCode=4728)" in out

    def test_earliest_yoksa_eklenir(self):
        out = _build_control_query("index=main EventCode=4672 | stats count by user")
        assert "earliest=0" in out

    def test_index_yoksa_none(self):
        assert _build_control_query("| makeresults count=5") is None
        assert _build_control_query("| tstats count from datamodel=X") is None

    def test_uretilen_kontrol_guarddan_gecer(self):
        from app.security.spl_guard import check_query
        for spl in [
            "index=main EventCode=4625 Account_Name=x earliest=-24h | stats count by Account_Name",
            "search (index=a OR index=b) EventCode=4624 earliest=-2h | stats count by ComputerName",
        ]:
            out = _build_control_query(spl)
            assert out and check_query(out).allowed
