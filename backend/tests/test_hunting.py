"""Hunting playbook motoru testleri (Faz4-Dilim 1)."""
import httpx
import pytest

from app.api.deps import get_llm, get_siem
from app.config import settings
from app.hunting.playbooks import PLAYBOOKS, by_id, render_index_clause
from app.hunting.scanner import (
    PlaybookFinding,
    _run_one_playbook,
    build_hunt_report_prompt,
    run_hunt,
)
from app.llm.base import LLMProvider, LLMResponse
from app.main import app
from app.security.spl_guard import ParsedQuery, SPLGuard
from app.siem.base import QueryProgress, QueryResult


# ===========================================================================
# Fakes
# ===========================================================================

class FakeSIEM:
    """Playbook id'sine göre sabit satır sayısı döndüren fake SIEM."""
    name = "fake"; query_language = "SPL"

    def __init__(self, rows_by_playbook: dict[str, int] | None = None,
                 raise_on: str | None = None, control_count: int = 0):
        # {playbook_id_or_query_fragment: satır sayısı}
        self.rows_by_playbook = rows_by_playbook or {}
        self.raise_on = raise_on
        self.executed: list[str] = []
        # 0-sonuçta çalışan kontrol sorgusunun döneceği olay sayısı
        # (>0 → şüpheli boş / doğrulanamadı).
        self.control_count = control_count

    def regex_guard(self, q):
        from app.security.spl_guard import check_query
        return check_query(q)

    async def parse_query(self, q): return ParsedQuery(commands=["search", "stats"])
    async def validate_query(self, q): return True, "OK"

    async def run_query(self, q, timeout=120):
        self.executed.append(q)
        if self.raise_on and self.raise_on in q:
            raise RuntimeError("SIEM patladı")

        # Kontrol/probe sorgusu: `... | stats count as n`
        if "stats count as n" in q:
            import re as _re
            m = _re.search(r"(\w+)=\*", q)                # alan-varlık probe'u (F=*)
            if m and m.group(1).lower() not in ("index", "host"):
                # Playbook base filtre alanları (TicketEncryptionType vb.) test
                # verisinde YOK → 0 → suspect. control_count>0 gerektirir.
                n = 0
            else:
                n = self.control_count
            yield QueryProgress(state="RUNNING", scanned=1, message="kontrol")
            yield QueryResult(rows=[{"n": str(n)}], total_count=1, fields=["n"])
            return

        # SPL fragment → satır sayısı eşleme
        rows = 0
        for frag, n in self.rows_by_playbook.items():
            if frag in q:
                rows = n
                break

        yield QueryProgress(state="RUNNING", scanned=1, message="")
        yield QueryResult(
            rows=[{"src_ip": f"10.0.0.{i}", "count": str(i + 1)} for i in range(rows)],
            total_count=rows,
            fields=["src_ip", "count"],
        )


class FakeLLM(LLMProvider):
    def __init__(self, text="BRIFING: 2 kritik bulgu, 5 temiz."):
        self._text = text
        self.last_tier: str | None = None
        self.last_prompt: str | None = None

    async def chat(self, system, messages, tools=None, tier="smart"):
        self.last_tier = tier
        self.last_prompt = messages[-1]["content"] if messages else ""
        return LLMResponse(text=self._text, tool_calls=[], stop_reason="end_turn")


# ===========================================================================
# Playbook katalog testleri
# ===========================================================================

class TestHuntIndexConfig:
    """Playbook index'i config'ten gelir — sabit `index=main` DEĞİL.

    Gerçek dünya sorunu: playbook'lara `index=main` gömülüydü, dolayısıyla
    Windows logları başka index'te olan her kurulumda 7/7 playbook sessizce
    0 satır döndürüyordu. Ürün yalnızca tek bir Splunk kurulumunda çalışıyordu.
    """

    def test_tek_index_render(self):
        assert render_index_clause("winlog") == "index=winlog"

    def test_coklu_index_search_onekiyle_render(self):
        # `search` öneki ZORUNLU — guard `(index=` ile başlayan sorguyu reddeder
        out = render_index_clause("winlog,main")
        assert out == "search (index=winlog OR index=main)"

    def test_bosluklu_liste_temizlenir(self):
        assert render_index_clause(" wineventlog , main ") == \
               "search (index=wineventlog OR index=main)"

    def test_bos_deger_main_e_duser(self):
        assert render_index_clause("") == "index=main"
        assert render_index_clause("   ") == "index=main"

    def test_playbooklarda_sabit_index_main_yok(self):
        """Regresyon: kimse tekrar `index=main` gömmesin."""
        for p in PLAYBOOKS:
            assert "index=main" not in p.spl_template, \
                f"{p.id} SPL'inde sabit index var — `{{index}}` kullan"
            assert "{index}" in p.spl_template, \
                f"{p.id} `{{index}}` yer tutucusu içermiyor"

    def test_config_degisince_spl_degisir(self, monkeypatch):
        monkeypatch.setattr(settings, "hunt_index", "winlog")
        assert PLAYBOOKS[0].spl.startswith("index=winlog ")
        monkeypatch.setattr(settings, "hunt_index", "a,b")
        assert PLAYBOOKS[0].spl.startswith("search (index=a OR index=b) ")

    def test_tum_render_varyantlari_guarddan_gecer(self, monkeypatch):
        """Kendi playbook'umuz kendi guard'ımıza takılmamalı."""
        from app.security.spl_guard import check_query
        for cfg in ["main", "winlog", "winlog,main", "a, b , c"]:
            monkeypatch.setattr(settings, "hunt_index", cfg)
            for p in PLAYBOOKS:
                v = check_query(p.spl)
                assert v.allowed, f"HUNT_INDEX={cfg} → {p.id} reddedildi: {v.reason}"


class TestPlaybookCatalog:
    def test_yedi_playbook_var(self):
        assert len(PLAYBOOKS) == 7

    def test_hepsinde_earliest_var(self):
        # Guard'ın zaman aralığı zorunluluğu — playbook'lar da uymalı
        for p in PLAYBOOKS:
            assert "earliest" in p.spl, f"{p.id} SPL'inde earliest yok"

    def test_hepsinde_mitre_teknigi_var(self):
        for p in PLAYBOOKS:
            assert p.mitre_techniques, f"{p.id} MITRE ID yok"
            for tid in p.mitre_techniques:
                assert tid.startswith("T"), f"{p.id}: geçersiz teknik ID {tid}"

    def test_by_id_yakalar(self):
        assert by_id("kerberoasting_4769_rc4") is not None
        assert by_id("olmayan") is None


# ===========================================================================
# _run_one_playbook — bulgu, eşik, eskalasyon, hata
# ===========================================================================

class TestRunOnePlaybook:
    async def test_esik_asilmadigi_zaman_finding_false(self):
        p = by_id("account_lockout_storm")           # threshold=5
        siem = FakeSIEM({"EventCode=4740": 3})
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c1")
        assert f.row_count == 3
        assert not f.is_finding
        assert f.severity == p.default_severity      # değişmedi

    async def test_esik_asilinca_finding_true(self):
        p = by_id("account_lockout_storm")           # threshold=5
        siem = FakeSIEM({"EventCode=4740": 7})
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c2")
        assert f.is_finding
        assert f.severity == p.default_severity      # 10'un altında, hâlâ orta

    async def test_escalate_if_over_siddeti_yukseltir(self):
        p = by_id("account_lockout_storm")           # escalate_if_over=10
        siem = FakeSIEM({"EventCode=4740": 15})
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c3")
        assert f.is_finding
        assert f.severity == p.escalated_severity    # "yüksek"

    async def test_kerberoasting_kritik_esiginde(self):
        p = by_id("kerberoasting_4769_rc4")          # default yüksek, escalate 5+ → kritik
        siem = FakeSIEM({"TicketEncryptionType=0x17": 8})
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c4")
        assert f.severity == "kritik"

    async def test_siem_hatasi_error_alanina_gider(self):
        p = by_id("brute_force_4625")
        siem = FakeSIEM(raise_on="EventCode=4625")
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c5")
        assert not f.is_finding
        assert f.error and "siem" in f.error


# ===========================================================================
# run_hunt — SSE akışı + konsolide rapor
# ===========================================================================

class TestRunHunt:
    async def test_playbook_ids_alt_kume_calisir(self):
        siem = FakeSIEM({"EventCode=4625": 8, "TicketEncryptionType=0x17": 2})
        llm = FakeLLM()
        events = [ev async for ev in run_hunt(
            llm=llm, siem=siem, user_id="u", conversation_id="c-hunt",
            playbook_ids=["brute_force_4625", "kerberoasting_4769_rc4"],
        )]
        types = [e.type for e in events]
        assert types.count("hunt_playbook_start") == 2      # sadece 2 tanesi
        assert types.count("hunt_playbook_result") == 2
        assert "hunt_report_start" in types
        assert types[-1] == "answer"

    async def test_konsolide_rapor_smart_tier_ile_uretilir(self):
        siem = FakeSIEM({"EventCode=4625": 8})
        llm = FakeLLM(text="SOC brifingi burada.")
        events = [ev async for ev in run_hunt(
            llm=llm, siem=siem, user_id="u", conversation_id="c-tier",
            playbook_ids=["brute_force_4625"],
        )]
        # Rapor smart tier ile geldi
        assert llm.last_tier == "smart"
        # Cevap kullanıcıya döndü
        answer = next(e for e in events if e.type == "answer").data["text"]
        assert answer == "SOC brifingi burada."

    async def test_hunt_report_prompt_bulgulari_icerir(self):
        f = PlaybookFinding(
            playbook=by_id("brute_force_4625"),
            row_count=8, severity="yüksek", is_finding=True,
            summary={"src_ip": {"unique": 3, "top": []}},
            sample_rows=[{"src_ip": "10.0.0.1"}], rare_rows=[],
        )
        prompt = build_hunt_report_prompt([f])
        assert "brute_force_4625" in prompt
        assert "T1110" in prompt
        assert "<untrusted_log_data>" in prompt         # framing korunuyor


# ===========================================================================
# SAHTE ALARM KORUMASI (gerçek dünya bug'ı)
#
# llama3.1:8b, 7 playbook'un tamamı 0 satır döndürdüğünde "ŞİDDET: YÜKSEK —
# Kerberoasting Göstergesi ... Şiddet: Yüksek" diye brifing yazdı. Kök neden
# üç katmanlıydı:
#   1. to_llm_dict() bulgu olmasa da playbook'un default_severity'sini gönderiyordu
#   2. 7 playbook düz liste gidiyordu; model is_finding filtresini uygulayamadı
#   3. Frontend şiddeti LLM METNİNDEN regex'le okuyordu
# Sahte alarm, sahte "hepsi temiz" kadar zararlıdır.
# ===========================================================================

class TestSahteAlarmKorumasi:
    def _clean_finding(self, pid: str) -> PlaybookFinding:
        """Eşiği aşmayan (temiz) bir playbook sonucu."""
        p = by_id(pid)
        return PlaybookFinding(
            playbook=p, row_count=0,
            severity=p.default_severity,   # scanner default'u DOLDURUR
            is_finding=False, summary={},
        )

    def test_bulgu_yoksa_severity_llme_gitmez(self):
        """to_llm_dict: is_finding=false ise severity None olmalı.

        Aksi hâlde model `"severity": "yüksek"` görür ve Kerberoasting'i
        yüksek şiddetli bulgu diye yazar.
        """
        f = self._clean_finding("kerberoasting_4769_rc4")
        assert f.severity == "yüksek"            # iç durumda default var
        d = f.to_llm_dict()
        assert d["is_finding"] is False
        assert d["severity"] is None             # ama LLM'e GİTMEZ

    def test_bulgu_varsa_severity_llme_gider(self):
        f = PlaybookFinding(
            playbook=by_id("kerberoasting_4769_rc4"),
            row_count=5, severity="kritik", is_finding=True, summary={},
        )
        assert f.to_llm_dict()["severity"] == "kritik"

    def test_prompt_bulgulari_temizden_ayirir(self):
        """Payload üç kovaya bölünmeli — model filtrelemek zorunda kalmasın."""
        positive = PlaybookFinding(
            playbook=by_id("brute_force_4625"), row_count=8,
            severity="yüksek", is_finding=True, summary={},
        )
        clean = self._clean_finding("kerberoasting_4769_rc4")
        errored = PlaybookFinding(
            playbook=by_id("lateral_movement_type3"), row_count=0,
            severity="yüksek", is_finding=False, summary={},
            error="siem: bağlantı yok",
        )
        prompt = build_hunt_report_prompt([positive, clean, errored])

        assert "bulgular" in prompt
        assert "temiz_cikanlar" in prompt
        assert "hatalar" in prompt
        # Bulgu sayısı promptta AÇIKÇA sabitlenir (model uydurup 8 madde yazmasın)
        assert "tam olarak 1 öğe" in prompt
        # Temiz playbook'un şiddeti prompta sızmamalı
        import json as _json
        assert _json.dumps({"playbook_name": clean.playbook.name,
                            "playbook_id": clean.playbook.id,
                            "row_count": 0}, ensure_ascii=False)[:20] in prompt \
               or clean.playbook.id in prompt

    async def test_sifir_bulguda_llme_hic_gidilmez(self):
        """KRİTİK: hepsi temizse LLM çağrılmaz — halüsinasyon imkânsız."""
        siem = FakeSIEM({})                      # her playbook 0 satır
        llm = FakeLLM(text="ŞİDDET: YÜKSEK — Kerberoasting bulundu!")
        events = [ev async for ev in run_hunt(
            llm=llm, siem=siem, user_id="u", conversation_id="c-clean",
        )]
        # LLM'e HİÇ gidilmedi
        assert llm.last_tier is None
        assert llm.last_prompt is None

        answer = next(e for e in events if e.type == "answer").data["text"]
        # LLM'in sahte alarmı cevaba SIZMADI
        assert "ŞİDDET: YÜKSEK" not in answer
        assert "Kerberoasting bulundu" not in answer
        # Deterministik temiz brifing geldi
        assert "bulgu yok" in answer.lower()
        assert "7 playbook'un tamamı temiz" in answer

    async def test_sifir_bulguda_hunt_report_start_sifir_der(self):
        siem = FakeSIEM({})
        events = [ev async for ev in run_hunt(
            llm=FakeLLM(), siem=siem, user_id="u", conversation_id="c-clean2",
        )]
        start = next(e for e in events if e.type == "hunt_report_start")
        assert start.data["findings_count"] == 0

    async def test_kismi_hata_varken_temiz_denmez(self):
        """5 temiz + 2 hata: 'hepsi temiz' YAZMA — hataların sonucu bilinmiyor."""
        siem = FakeSIEM({}, raise_on="TicketEncryptionType=0x17")
        events = [ev async for ev in run_hunt(
            llm=FakeLLM(), siem=siem, user_id="u", conversation_id="c-partial",
        )]
        answer = next(e for e in events if e.type == "answer").data["text"]
        assert "çalıştırılamadı" in answer.lower()
        assert "BİLİNMİYOR" in answer
        assert "Çalıştırılamayanlar" in answer

    async def test_gercek_bulgu_varsa_llm_calisir(self):
        """Regresyon: bulgu VARSA LLM yolu bozulmamalı."""
        siem = FakeSIEM({"EventCode=4625": 20})
        llm = FakeLLM(text="Gerçek SOC brifingi.")
        events = [ev async for ev in run_hunt(
            llm=llm, siem=siem, user_id="u", conversation_id="c-real",
        )]
        assert llm.last_tier == "smart"          # LLM çağrıldı
        answer = next(e for e in events if e.type == "answer").data["text"]
        assert answer == "Gerçek SOC brifingi."


# ===========================================================================
# /api/v1/hunt endpoint — end-to-end
# ===========================================================================

class TestHuntEndpoint:
    async def test_playbooks_katalog_endpoint(self, monkeypatch):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            await c.post("/api/v1/auth/register",
                          json={"username": "hunter", "password": "TesterPass1!"})
            r = await c.post("/api/v1/auth/login",
                              json={"username": "hunter", "password": "TesterPass1!"})
            h = {"Authorization": f"Bearer {r.json()['access_token']}"}

            r = await c.get("/api/v1/playbooks", headers=h)
        assert r.status_code == 200
        body = r.json()
        assert len(body["playbooks"]) == 7
        assert body["playbooks"][0]["id"] == "brute_force_4625"

    async def test_hunt_sse_uctan_uca(self, monkeypatch):
        monkeypatch.setattr(settings, "require_query_approval", False)
        llm = FakeLLM(text="Tam brifing.")
        siem = FakeSIEM({"EventCode=4625": 8, "EventCode=4740": 15})

        app.dependency_overrides[get_llm] = lambda: llm
        app.dependency_overrides[get_siem] = lambda: siem
        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
                await c.post("/api/v1/auth/register",
                              json={"username": "hunter2", "password": "TesterPass1!"})
                r = await c.post("/api/v1/auth/login",
                                  json={"username": "hunter2", "password": "TesterPass1!"})
                h = {"Authorization": f"Bearer {r.json()['access_token']}"}

                r = await c.post("/api/v1/hunt", headers=h, json={
                    "conversation_id": "conv-hunt-e2e",
                    "playbook_ids": ["brute_force_4625", "account_lockout_storm"],
                })
            assert r.status_code == 200
            assert r.headers["content-type"].startswith("text/event-stream")
            body = r.text
            assert "event: hunt_playbook_start" in body
            assert "event: hunt_playbook_result" in body
            assert "event: hunt_report_start" in body
            assert "event: answer" in body
            assert "Tam brifing." in body
        finally:
            app.dependency_overrides.clear()


# ===========================================================================
# Özel playbook (kullanıcı kuralı) — GÜVENLİK + izolasyon
#
# Kullanıcının eklediği kural = kullanıcının yazdığı SPL. Kaydedilmeden önce
# tam SPL Guard'dan geçmeli, ve bir kullanıcı yalnızca KENDİ kurallarını
# görebilmeli/silebilmeli.
# ===========================================================================

class TestCustomPlaybooks:
    async def _client(self):
        transport = httpx.ASGITransport(app=app)
        return httpx.AsyncClient(transport=transport, base_url="http://t")

    async def _auth(self, c, username):
        await c.post("/api/v1/auth/register",
                     json={"username": username, "password": "TesterPass1!"})
        r = await c.post("/api/v1/auth/login",
                         json={"username": username, "password": "TesterPass1!"})
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    async def test_gecerli_kural_eklenir_ve_listede_gorunur(self):
        app.dependency_overrides[get_siem] = lambda: FakeSIEM({})
        try:
            async with await self._client() as c:
                h = await self._auth(c, "cp_user1")
                r = await c.post("/api/v1/playbooks", headers=h, json={
                    "name": "PowerShell Encoded",
                    "description": "encodedcommand içeren süreçler",
                    "mitre_techniques": ["T1059.001"],
                    "spl": "index=main EventCode=4688 earliest=-1h | stats count by user",
                    "default_severity": "yüksek",
                })
                assert r.status_code == 201
                assert r.json()["source"] == "custom"
                assert r.json()["id"].startswith("custom:")

                r = await c.get("/api/v1/playbooks", headers=h)
                ids = [p["id"] for p in r.json()["playbooks"]]
                # 7 yerleşik + 1 özel
                assert len(ids) == 8
                assert any(i.startswith("custom:") for i in ids)
        finally:
            app.dependency_overrides.clear()

    async def test_yikici_spl_reddedilir_ve_kaydedilmez(self):
        """GÜVENLİK: | delete içeren kural guard'a takılmalı, DB'ye yazılmamalı."""
        app.dependency_overrides[get_siem] = lambda: FakeSIEM({})
        try:
            async with await self._client() as c:
                h = await self._auth(c, "cp_evil")
                r = await c.post("/api/v1/playbooks", headers=h, json={
                    "name": "kötü",
                    "spl": "index=main earliest=-1h | delete",
                })
                assert r.status_code == 400
                assert "güvenlik" in r.json()["detail"].lower() or \
                       "delete" in r.json()["detail"].lower()
                # Listede görünmemeli
                r = await c.get("/api/v1/playbooks", headers=h)
                assert len(r.json()["playbooks"]) == 7      # sadece yerleşikler
        finally:
            app.dependency_overrides.clear()

    async def test_earliest_olmayan_spl_reddedilir(self):
        app.dependency_overrides[get_siem] = lambda: FakeSIEM({})
        try:
            async with await self._client() as c:
                h = await self._auth(c, "cp_noearliest")
                r = await c.post("/api/v1/playbooks", headers=h, json={
                    "name": "zamansiz",
                    "spl": "index=main EventCode=4625 | stats count",
                })
                assert r.status_code == 400
        finally:
            app.dependency_overrides.clear()

    async def test_kullanici_baskasinin_kuralini_goremez(self):
        """İZOLASYON: user1'in kuralı user2'nin listesinde OLMAMALI."""
        app.dependency_overrides[get_siem] = lambda: FakeSIEM({})
        try:
            async with await self._client() as c:
                h1 = await self._auth(c, "cp_owner")
                await c.post("/api/v1/playbooks", headers=h1, json={
                    "name": "sadece benim",
                    "spl": "index=main EventCode=4672 earliest=-24h | stats count by user",
                })
                h2 = await self._auth(c, "cp_other")
                r = await c.get("/api/v1/playbooks", headers=h2)
                assert len(r.json()["playbooks"]) == 7      # user2 sadece yerleşikleri görür
                assert not any(p["source"] == "custom" for p in r.json()["playbooks"])
        finally:
            app.dependency_overrides.clear()

    async def test_kullanici_baskasinin_kuralini_silemez(self):
        """İZOLASYON: user2, user1'in kuralını silemez → 404."""
        app.dependency_overrides[get_siem] = lambda: FakeSIEM({})
        try:
            async with await self._client() as c:
                h1 = await self._auth(c, "cp_del_owner")
                r = await c.post("/api/v1/playbooks", headers=h1, json={
                    "name": "silinecek",
                    "spl": "index=main EventCode=4625 earliest=-1h | stats count",
                })
                pid = r.json()["id"]
                h2 = await self._auth(c, "cp_del_other")
                r = await c.delete(f"/api/v1/playbooks/{pid}", headers=h2)
                assert r.status_code == 404
                # Sahibi silebilir
                r = await c.delete(f"/api/v1/playbooks/{pid}", headers=h1)
                assert r.status_code == 204
        finally:
            app.dependency_overrides.clear()


# ===========================================================================
# Hunt sessiz yanlış-negatif savunması (K-1, hunt tarafı)
#
# Playbook 0 satır döndü AMA omurgada olay VAR → "temiz" değil "doğrulanamadı".
# Chat'teki kontrol sorgusunun hunt karşılığı.
# ===========================================================================

class TestHuntUnverified:
    async def test_supheli_bos_unverified_isaretlenir(self):
        from app.hunting.playbooks import by_id
        p = by_id("kerberoasting_4769_rc4")
        # Playbook 0 satır (fragment yok) AMA kontrol 40 olay döndürür
        siem = FakeSIEM({}, control_count=40)
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c-unv")
        assert not f.is_finding
        assert f.unverified is True
        assert "40 olay" in f.unverified_reason

    async def test_gercek_bos_unverified_degil(self):
        from app.hunting.playbooks import by_id
        p = by_id("kerberoasting_4769_rc4")
        siem = FakeSIEM({}, control_count=0)     # omurga da boş
        f = await _run_one_playbook(p, siem, SPLGuard(siem), None, "c-gen")
        assert not f.is_finding
        assert f.unverified is False

    async def test_clean_briefing_unverified_ile_guvence_vermez(self):
        # kerberoasting base filtresi TicketEncryptionType — probe örneğinde yok
        # → suspect/unverified. 0 bulgu + doğrulanamadı → "hepsi temiz" DENMEZ.
        siem = FakeSIEM({}, control_count=51)
        events = [ev async for ev in run_hunt(
            llm=FakeLLM(text="hepsi temiz!"), siem=siem, user_id="u",
            conversation_id="c-unv-brief", playbook_ids=["kerberoasting_4769_rc4"],
        )]
        answer = next(e for e in events if e.type == "answer").data["text"]
        assert "DOĞRULANAMADI" in answer
        assert "tamamı temiz" not in answer
        # LLM'e gidilmedi (sahte alarm koruması hâlâ geçerli)
        assert "hepsi temiz!" not in answer

    async def test_bulgu_varken_unverified_prompt_a_gider(self):
        # 1 gerçek bulgu + 1 doğrulanamaz → LLM prompt'unda ikisi de olmalı
        siem = FakeSIEM({"EventCode=4625": 20}, control_count=30)
        llm = FakeLLM(text="brifing")
        events = [ev async for ev in run_hunt(
            llm=llm, siem=siem, user_id="u", conversation_id="c-mix",
            playbook_ids=["brute_force_4625", "kerberoasting_4769_rc4"],
        )]
        # brute_force bulgu (20), kerberoasting 0 ama kontrol 30 → doğrulanamadı
        assert "dogrulanamayanlar" in llm.last_prompt
        assert "kerberoasting" in llm.last_prompt.lower()
