"""MITRE lookup testleri — repo'daki mitre_techniques.json ile."""
import pytest

from app.core.orchestrator import lookup_mitre
from app.llm.mitre import lookup


class TestMitreLookup:
    def test_bilinen_teknik_bulunur(self):
        r = lookup("T1558.003")
        assert r["technique_id"] == "T1558.003"
        assert "Kerberoasting" in r["name"]
        assert "Credential Access" in r["tactic"]
        assert len(r["description"]) > 0

    def test_ana_teknik_bulunur(self):
        r = lookup("T1110")
        assert r["technique_id"] == "T1110"
        assert "Brute Force" in r["name"]

    def test_kucuk_harf_normalize_edilir(self):
        r = lookup("t1558.003")
        assert r["technique_id"] == "T1558.003"
        assert "Kerberoasting" in r["name"]

    def test_bilinmeyen_alt_teknik_ana_tekniki_onerir(self):
        r = lookup("T1558.999")
        assert "not_found_but_parent" in r
        assert r["parent_info"]["name"]         # T1558 var

    def test_tamamen_bilinmeyen_teknik_error(self):
        r = lookup("T9999")
        assert "error" in r

    def test_bos_id_error(self):
        r = lookup("")
        assert "error" in r

    def test_orchestrator_lookup_mitre_ayni_sonucu_doner(self):
        # Orchestrator'ın shim'i doğru delege ediyor
        assert lookup_mitre("T1110") == lookup("T1110")

    def test_windows_saldiri_teknikleri_var(self):
        """Eval veri setindeki tekniklerin hepsi katalogda olmalı."""
        for tid in ("T1078", "T1110", "T1558.003", "T1558.004", "T1003", "T1059"):
            r = lookup(tid)
            assert "name" in r and "error" not in r, f"{tid} eksik"
