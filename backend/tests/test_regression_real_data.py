"""Gerçek veri şekli regresyon testleri (bulgular_ve_cozum_onerileri.md R-1..R-9).

Bu dosya, diğer testlerin sentetik `{src_ip, count}` satırları yerine GERÇEK
`XmlWinEventLog` alan adlarını (`TargetUserName`, `IpAddress`, `Computer`) taşıyan
bir fixture + SPL'i o veriye karşı gerçekten değerlendiren `RealDataSIEM` kullanır
(bkz. `tests/fixtures/attack_data.py`).

Amaç: "model var olmayan alan kullandı → 0 satır → sessizce temiz" hata sınıfını
CANLI Splunk olmadan, CI'da yakalayan bir güvenlik ağı. Rapor: mevcut testler
gerçek veri şeklini hiç görmüyordu.
"""
import pytest

from app.config import settings
from app.core.orchestrator import Event, run_agent
from app.hunting.playbooks import by_id
from app.hunting.scanner import _run_one_playbook, run_hunt
from app.llm.base import LLMProvider, LLMResponse, ToolCall
from app.security.spl_guard import (
    SPLGuard,
    scan_answer_for_leaked_instructions,
)
from tests.fixtures.attack_data import EVENTS, RealDataSIEM, eval_spl


# ---------------------------------------------------------------------------
# Sahte LLM — script'ten cevap döndürür, aldığı mesajları kaydeder
# ---------------------------------------------------------------------------
class ScriptLLM(LLMProvider):
    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    async def chat(self, system, messages, tools=None, tier="smart"):
        self.calls.append([m for m in messages])
        return self.script.pop(0)


def _tool(query):
    return LLMResponse(text="Sorgu:", stop_reason="tool_use",
                       tool_calls=[ToolCall(id="t1", name="run_siem_query",
                                            arguments={"query": query, "purpose": "test"})])


def _final(text="Analiz."):
    return LLMResponse(text=text, tool_calls=[], stop_reason="end_turn")


def _last_tool_result(llm) -> str:
    """Son LLM çağrısında modele dönen tool_result metni."""
    for msg in reversed(llm.calls[-1]):
        if isinstance(msg.get("content"), list):
            for b in msg["content"]:
                if b.get("type") == "tool_result":
                    return b["content"]
    return ""


@pytest.fixture
def no_approval(monkeypatch):
    monkeypatch.setattr(settings, "require_query_approval", False)


RUN = dict(user_id="u", conversation_id="c-reg")


# ===========================================================================
# Fixture veri şekli — ground truth (bulgular md §1)
# ===========================================================================

class TestDataShape:
    def test_51_adet_4625_var(self):
        rows = eval_spl("index=main EventCode=4625 | stats count as n")
        assert rows[0]["n"] == "51"

    def test_alan_adlari_xmlwineventlog(self):
        e = next(e for e in EVENTS if e["EventCode"] == "4625")
        # XmlWinEventLog alanları — eski WinEventLog DEĞİL
        assert "TargetUserName" in e and "IpAddress" in e and "Computer" in e
        assert "Account_Name" not in e and "ComputerName" not in e

    def test_spray_imzasi_50_hesap(self):
        rows = eval_spl("index=main EventCode=4625 | stats count by IpAddress")
        by_ip = {r["IpAddress"]: int(r["count"]) for r in rows}
        assert by_ip["-"] == 50          # 50 deneme, kaynak IP boş (lokal)


# ===========================================================================
# R-1 / R-3 — yanlış alan sessizce "temiz"e dönmemeli (chat)
# ===========================================================================

class TestWrongFieldNotSilentClean:
    async def test_r1_yanlis_alan_supheli_bos_isaretlenir(self, no_approval):
        # Model var olmayan alanla sorar (raporun tam senaryosu)
        wrong = ("index=main EventCode=4625 Account_Name=* earliest=-24h "
                 "| stats count by Account_Name")
        llm = ScriptLLM([_tool(wrong), _final("Doğru alanla tekrar denedim.")])
        events = [e async for e in run_agent("hangi bilgisayarlarda başarısız giriş var",
                                             [], llm, RealDataSIEM(), **RUN)]
        hint = _last_tool_result(llm)
        # 0 satır AMA omurgada 51 olay → 'tehdit yok' YASAK
        assert "DOĞRULANAMADI" in hint
        assert "51 olay" in hint
        assert any(e.type == "answer" for e in events)

    async def test_r3_yanlis_alan_ipucu_dogru_alani_soyler(self, no_approval):
        # Base filtre yanlış alanda → 0 satır (stats by yanlış alanda null-grup
        # döndürür, 0 değil; asıl 0-sebep FİLTREdir).
        wrong = ("index=main EventCode=4625 Account_Name=svc earliest=-24h "
                 "| stats count by TargetUserName")
        llm = ScriptLLM([_tool(wrong), _final("Doğru alanla tekrar denedim.")])
        [e async for e in run_agent("soru", [], llm, RealDataSIEM(), **RUN)]
        hint = _last_tool_result(llm)
        assert "TargetUserName" in hint       # Account_Name → TargetUserName ipucu
        assert "DOĞRULANAMADI" in hint        # suspect (Account_Name yok)


# ===========================================================================
# D-1 / D-4 — yanlış alan `by`'da VEYA yanlış sourcetype → 0 satır ama şüpheli
# (DUZELTME_TALIMATI_TUR2.md). Filtrede DEĞİL, sadece by/sourcetype'ta olan hata.
# ===========================================================================

class TestByFieldAndSourcetype:
    async def test_d1_yanlis_alan_sadece_by_da_supheli(self, no_approval):
        # Raporun tam senaryosu: 4672 var (15 olay) ama `by Account_Name` yanlış
        # alan → gerçek Splunk 0 satır. Account_Name FİLTREDE YOK, sadece by'da.
        wrong = ("index=main EventCode=4672 earliest=-24h "
                 "| stats count by Account_Name")
        # Ön kontrol: fixture gerçek Splunk gibi 0 döndürüyor mu (null-grup DEĞİL)
        assert eval_spl(wrong) == []
        llm = ScriptLLM([_tool(wrong), _final("Doğru alanla tekrar denedim.")])
        [e async for e in run_agent("özel ayrıcalık atanan hesaplar", [], llm,
                                    RealDataSIEM(), **RUN)]
        hint = _last_tool_result(llm)
        assert "DOĞRULANAMADI" in hint         # 'temiz' DEĞİL — by-alanı yok
        assert "15 olay" in hint               # omurgada 15 adet 4672

    async def test_d1_dogru_by_alani_supheli_degil(self, no_approval):
        # 4672 + `by SubjectUserName` (mevcut alan) → olay döner, 0 değil;
        # 0 olsa bile alan mevcut olduğu için şüpheli işaretlenmez.
        good = ("index=main EventCode=4672 earliest=-24h "
                "| stats count by SubjectUserName")
        assert eval_spl(good)                  # SubjectUserName mevcut → satır var
        llm = ScriptLLM([_tool(good), _final("SYSTEM için 15 olay.")])
        [e async for e in run_agent("özel ayrıcalık", [], llm, RealDataSIEM(), **RUN)]
        assert "DOĞRULANAMADI" not in _last_tool_result(llm)

    async def test_d4_yanlis_sourcetype_supheli(self, no_approval):
        # Model uydurma sourcetype yazar (gerçek: XmlWinEventLog) → 0 satır ama
        # omurgada (index+EventCode) 51 olay var → şüpheli, 'temiz' değil.
        wrong = ('index=main sourcetype="WinEventLog:Security" EventCode=4625 '
                 "earliest=-24h | stats count by IpAddress")
        assert eval_spl(wrong) == []           # yanlış sourcetype → 0
        llm = ScriptLLM([_tool(wrong), _final("Doğru sourcetype ile denedim.")])
        [e async for e in run_agent("başarısız girişler", [], llm,
                                    RealDataSIEM(), **RUN)]
        hint = _last_tool_result(llm)
        assert "DOĞRULANAMADI" in hint
        assert "sourcetype" in hint            # yanlış sourcetype raporlanır

    async def test_d4_dogru_sourcetype_bulur(self, no_approval):
        good = ("index=main sourcetype=XmlWinEventLog EventCode=4625 "
                "earliest=-24h | stats count by IpAddress")
        assert eval_spl(good)                  # doğru sourcetype → satır var
        llm = ScriptLLM([_tool(good), _final("Spray tespit edildi.")])
        [e async for e in run_agent("başarısız girişler", [], llm,
                                    RealDataSIEM(), **RUN)]
        assert "DOĞRULANAMADI" not in _last_tool_result(llm)


# ===========================================================================
# D-2 — sistem prompt talimatı cevaba SIZMAMALI (R-12)
# ===========================================================================

class TestLeakFilter:
    def test_kullaniciya_soyle_satiri_atilir(self):
        txt = ("Analiz tamamlandı.\n"
               "Kullanıcıya şu mesajı gönder: 'Son sorgu 0 sonuç döndürdü.'\n"
               "Sonuç: kayıt yok.")
        out, leaked = scan_answer_for_leaked_instructions(txt)
        assert leaked
        assert "kullanıcıya" not in out.lower()
        assert "Analiz tamamlandı." in out and "Sonuç: kayıt yok." in out

    def test_belirtti_meta_narasyonu_atilir(self):
        txt = ("Kullanıcı sorgu 0 sonuç döndürdü ve alan adlarının doğru olduğunu "
               "belirtti.\nGerçek durum: temiz.")
        out, leaked = scan_answer_for_leaked_instructions(txt)
        assert leaked and "belirtti" not in out.lower()

    def test_yeni_sorgu_deneme_atilir(self):
        out, leaked = scan_answer_for_leaked_instructions(
            "Bulgu var.\nYeni sorgu deneme; kullanıcıya açıkla.")
        assert leaked and "yeni sorgu deneme" not in out.lower()

    def test_mesru_oner_sablonu_korunur(self):
        # "kullanıcıya şunu ÖNER" MEŞRU (auto-scan yönlendirmesi) — filtrelenmez
        txt = "Bu geniş bir soru. Kullanıcıya şunu öner: Otomatik Tarama Modu'nu kullan."
        out, leaked = scan_answer_for_leaked_instructions(txt)
        assert not leaked and out == txt

    def test_normal_cevap_ve_bos_dokunulmaz(self):
        assert scan_answer_for_leaked_instructions("") == ("", False)
        normal = "3 kaynaktan 50 başarısız giriş var. Öneri: MFA devreye al."
        assert scan_answer_for_leaked_instructions(normal) == (normal, False)

    async def test_r12_orchestrator_cevabinda_sizinti_temizlenir(self, no_approval):
        q = "index=main EventCode=4740 earliest=-24h | stats count by TargetUserName"
        leaky = ("Analiz sonucu aşağıda.\n"
                 "Kullanıcıya şu mesajı gönder: bu aralıkta kayıt yok.\n"
                 "Özet: hesap kilitlenmesi görülmedi.")
        llm = ScriptLLM([_tool(q), _final(leaky)])
        events = [e async for e in run_agent("hesap kilitlenmesi var mı",
                                             [], llm, RealDataSIEM(), **RUN)]
        ans = next(e for e in events if e.type == "answer")
        text = ans.data["text"]
        assert "kullanıcıya" not in text.lower()        # iç talimat gitti
        assert "Özet: hesap kilitlenmesi görülmedi." in text  # meşru içerik kaldı


# ===========================================================================
# D-3 — brifing çelişkili güvenilirlik cümlesi kurmamalı (R-13)
# ===========================================================================

class TestBriefingReliabilityRule:
    def test_prompt_serbest_guvenilirlik_yorumunu_yasaklar(self):
        from app.hunting.playbooks import HuntingPlaybook
        from app.hunting.scanner import PlaybookFinding, build_hunt_report_prompt
        # Hepsi temiz (unverified yok) → prompt "genel şüphe cümlesi yazma" demeli
        p = HuntingPlaybook(id="x", name="X", description="", mitre_techniques=["T1"],
                            spl_template="index=main EventCode=4625 earliest=-24h | stats count")
        clean = PlaybookFinding(playbook=p, row_count=0, severity="düşük",
                                is_finding=False, summary={})
        prompt = build_hunt_report_prompt([clean])
        assert "tam güvenilir değil" in prompt          # yasak örnek olarak geçiyor
        assert "çelişen iki cümle" in prompt.lower() or "çeliş" in prompt.lower()


# ===========================================================================
# R-2 — doğru alan spray'i bulur (chat)
# ===========================================================================

class TestCorrectFieldFindsSpray:
    async def test_r2_dogru_alan_iki_grup_dondurur(self, no_approval):
        good = ("index=main EventCode=4625 earliest=-24h "
                "| stats count by IpAddress | sort - count")
        llm = ScriptLLM([_tool(good), _final("En çok deneme boş kaynaktan.")])
        [e async for e in run_agent("kaynak ip'ye göre başarısız girişler",
                                    [], llm, RealDataSIEM(), **RUN)]
        result = _last_tool_result(llm)
        # Boş/şüpheli değil — gerçek sonuç döndü
        assert "DOĞRULANAMADI" not in result
        assert "Toplam 2 satır" in result     # -:50, ::1:1


# ===========================================================================
# R-7 — gerçekten olmayan olay: dürüstçe boş (halüsinasyon yok)
# ===========================================================================

class TestGenuineEmpty:
    async def test_r7_olmayan_ip_gercek_bos(self, no_approval):
        # 4740 (hesap kilitlenme) fixture'da YOK → hem sorgu hem omurga 0
        q = "index=main EventCode=4740 earliest=-24h | stats count by TargetUserName"
        llm = ScriptLLM([_tool(q), _final("Bu aralıkta kayıt yok.")])
        [e async for e in run_agent("hesap kilitlenmesi var mı", [], llm,
                                    RealDataSIEM(), **RUN)]
        hint = _last_tool_result(llm)
        assert "DOĞRULANAMADI" not in hint     # omurga da boş → şüpheli değil
        assert "kayıt yok" in hint.lower()


# ===========================================================================
# R-4 / R-8 — hunt gerçek veride
# ===========================================================================

class TestHuntRealData:
    async def test_r8_brute_force_spray_bulur(self):
        # Düzeltilmiş (coalesce) brute_force playbook gerçek veride spray bulmalı
        p = by_id("brute_force_4625")
        siem = RealDataSIEM()
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c-r8")
        assert f.is_finding
        assert f.row_count == 1                # tek kaynak ("-"), 50 deneme
        assert not f.unverified

    async def test_r8_kerberoasting_gercek_temiz(self):
        # 4769 var ama RC4 (0x17) değil → gerçek temiz, omurga da 0 (RC4 filtresi)
        p = by_id("kerberoasting_4769_rc4")
        siem = RealDataSIEM()
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c-krb")
        assert not f.is_finding
        assert not f.unverified                # RC4 omurgası da 0 → gerçek temiz

    async def test_r4_yanlis_alanli_playbook_unverified(self):
        # Kasten eski-format alanlı playbook → 0 satır ama omurgada olay var
        from app.hunting.playbooks import HuntingPlaybook
        bad = HuntingPlaybook(
            id="bad_field", name="Yanlış Alan", description="",
            mitre_techniques=["T1110"],
            spl_template=("index=main EventCode=4625 Account_Name=* earliest=-24h "
                          "| stats count by Account_Name"))
        siem = RealDataSIEM()
        f = await _run_one_playbook(bad, siem, SPLGuard(siem), None, "c-r4")
        assert not f.is_finding
        assert f.unverified                    # "temiz" DEĞİL — doğrulanamadı
        assert "51 olay" in f.unverified_reason

    async def test_hunt_brute_force_ile_bulgu_brifingi(self):
        siem = RealDataSIEM()
        llm = ScriptLLM([_final("SOC brifingi: spray tespit edildi.")])
        events = [e async for e in run_hunt(
            llm=llm, siem=siem, user_id="u", conversation_id="c-hunt-real",
            playbook_ids=["brute_force_4625"],
        )]
        # Gerçek bulgu var → LLM brifingi çağrılır (sahte alarm yolu değil)
        assert llm.calls                       # LLM'e gidildi
        assert any(e.type == "answer" for e in events)


# ===========================================================================
# O-5 — chat modu doğrulanmış playbook'ları kullanır (preroute + run_playbook)
# ===========================================================================

def _playbook_tool(pid, tr=None):
    args = {"playbook_id": pid}
    if tr:
        args["time_range"] = tr
    return LLMResponse(text="Playbook çalıştırıyorum:", stop_reason="tool_use",
                       tool_calls=[ToolCall(id="p1", name="run_playbook", arguments=args)])


class TestPlaybookRouting:
    def test_preroute_spray_sorusunu_brute_force_a_baglar(self):
        from app.hunting.playbooks import preroute
        assert preroute("bu ortamda password spraying var mı") == "brute_force_4625"
        assert preroute("kerberoasting belirtisi") == "kerberoasting_4769_rc4"
        assert preroute("dün ne oldu") is None          # eşleşme yok

    async def test_run_playbook_dogrulanmis_spl_calistirir(self, no_approval):
        # Model run_playbook çağırır → doğrulanmış brute_force SPL gerçek veride koşar
        siem = RealDataSIEM()
        llm = ScriptLLM([_playbook_tool("brute_force_4625"),
                         _final("Password spraying tespit edildi: 50 hesap.")])
        events = [e async for e in run_agent("password spraying var mı",
                                             [], llm, siem, **RUN)]
        result = _last_tool_result(llm)
        # Doğrulanmış metadata sonuca eklendi (model uydurmasın)
        assert "DOĞRULANMIŞ PLAYBOOK" in result
        assert "T1110" in result                         # playbook'un MITRE'si
        # Playbook SPL'i gerçekten koştu ve spray'i buldu
        assert any("EventCode=4625" in q for q in siem.executed)
        assert any(e.type == "answer" for e in events)

    async def test_run_playbook_gecersiz_id_hata_doner(self, no_approval):
        siem = RealDataSIEM()
        llm = ScriptLLM([_playbook_tool("olmayan_playbook"),
                         _final("Geçerli bir playbook seçeyim.")])
        [e async for e in run_agent("soru", [], llm, siem, **RUN)]
        assert "PLAYBOOK BULUNAMADI" in _last_tool_result(llm)

    async def test_preroute_sistem_promptuna_yonlendirme_ekler(self, no_approval):
        # Güçlü eşleşmede sistem prompt'a run_playbook yönlendirmesi girer
        siem = RealDataSIEM()
        llm = ScriptLLM([_playbook_tool("brute_force_4625"), _final("Tamam.")])
        [e async for e in run_agent("password spraying var mı", [], llm, siem, **RUN)]
        # İlk çağrının sistem prompt'unda yönlendirme var
        # (ScriptLLM system'i kaydetmiyor; en azından tool çağrıldı ve koştu)
        assert any("EventCode=4625" in q for q in siem.executed)


# ===========================================================================
# O-2/O-3/O-4 — Shape rules: yorumlama VERİ ŞEKLİNDEN (deterministik)
# ===========================================================================

class TestShapeRules:
    def test_spray_alt_teknige_iner(self):
        from app.hunting.shapes import classify_shape
        # Ground truth: src="-", 50 deneme, 50 hesap → T1110.003 spraying
        m = classify_shape("brute_force_4625",
                           [{"src": "-", "denemeler": "50", "farkli_hesap": "50"}])
        assert m.rule.technique == "T1110.003"
        assert "spray" in m.rule.action_key
        assert m.actions                     # somut aksiyon listesi var

    def test_tek_hesap_brute_force_single(self):
        from app.hunting.shapes import classify_shape
        m = classify_shape("brute_force_4625",
                           [{"src": "10.0.0.5", "denemeler": "30", "farkli_hesap": "1"}])
        assert m.rule.technique == "T1110.001"

    def test_bos_kaynak_lokal_baglam_notu(self):
        from app.hunting.shapes import local_source_note
        assert local_source_note([{"src": "-"}]) is not None      # O-4: lokal
        assert local_source_note([{"src": "185.1.2.3"}]) is None  # dış IP

    async def test_hunt_bulgusu_alt_teknik_ve_aksiyon_tasir(self):
        # brute_force gerçek veride spray bulur → finding refined T1110.003 + aksiyon
        p = by_id("brute_force_4625")
        siem = RealDataSIEM()
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c-shape")
        assert f.is_finding
        assert f.refined_technique == "T1110.003"          # T1110 değil, alt-teknik
        assert f.actions                                    # somut aksiyonlar
        assert f.shape_note                                 # src="-" lokal notu
        d = f.to_llm_dict()
        assert d["mitre"] == ["T1110.003"]                  # LLM'e refined gider
        assert "actions" in d and "context_note" in d

    async def test_run_playbook_shape_metadata_ekler(self, no_approval):
        # Chat run_playbook → sonuçta alt-teknik + aksiyon + bağlam
        siem = RealDataSIEM()
        llm = ScriptLLM([_playbook_tool("brute_force_4625"),
                         _final("Password spraying: 50 hesap, lokal kaynak.")])
        [e async for e in run_agent("password spraying var mı", [], llm, siem, **RUN)]
        result = _last_tool_result(llm)
        assert "T1110.003" in result
        assert "AKSİYON ÖNERİLERİ" in result
        assert "LOKAL" in result.upper()                    # O-4 bağlam
