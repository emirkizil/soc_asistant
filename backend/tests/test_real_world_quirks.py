"""Gerçek dünya llama3.1 8B tuhaflıklarına karşı düzeltmeler.

- Text'e gömülü tool call yakalama (Ollama provider)
- Windows Security log alan adı hataları için 0-satır ipucu
"""
import pytest

from app.core.orchestrator import _detect_field_name_mistakes
from app.llm.ollama_provider import _recover_embedded_tool_calls


# ===========================================================================
# _recover_embedded_tool_calls — text'e gömülü tool call
# ===========================================================================

class TestRecoverEmbeddedToolCalls:
    def test_temiz_text_hicbir_sey_yapmaz(self):
        recovered, cleaned = _recover_embedded_tool_calls(
            "Analiz tamamlandı, kritik bir bulgu yok."
        )
        assert recovered == []
        assert cleaned == "Analiz tamamlandı, kritik bir bulgu yok."

    def test_parameters_alanli_tool_call_yakalanir(self):
        """llama3.1 8B klasik davranışı: 'parameters' anahtarı."""
        text = (
            "Analiz için sorguyu çalıştıralım:\n"
            '{"name": "run_siem_query", "parameters": '
            '{"query": "index=main earliest=-1h | stats count", "purpose": "sayım"}}'
        )
        recovered, cleaned = _recover_embedded_tool_calls(text)
        assert len(recovered) == 1
        assert recovered[0].name == "run_siem_query"
        assert recovered[0].arguments == {
            "query": "index=main earliest=-1h | stats count",
            "purpose": "sayım",
        }
        assert recovered[0].id.startswith("tc-recovered-")
        # JSON, cleaned text'ten çıkarılmış
        assert "run_siem_query" not in cleaned
        assert cleaned.startswith("Analiz için sorguyu çalıştıralım")

    def test_input_alanli_tool_call_da_yakalanir(self):
        text = '{"name": "run_siem_query", "input": {"query": "index=main earliest=-1h", "purpose": "p"}}'
        recovered, _ = _recover_embedded_tool_calls(text)
        assert len(recovered) == 1

    def test_arguments_alanli_tool_call_da_yakalanir(self):
        text = '{"name": "run_siem_query", "arguments": {"query": "index=main earliest=-1h"}}'
        recovered, _ = _recover_embedded_tool_calls(text)
        assert len(recovered) == 1
        assert recovered[0].arguments["query"] == "index=main earliest=-1h"

    def test_bozuk_json_atlanır(self):
        # Kapanmayan tırnaklı bozuk JSON — silently atla
        text = 'Şöyle olmalı: {"name": "run_siem_query", "parameters": {"query": bozuk...}}'
        recovered, cleaned = _recover_embedded_tool_calls(text)
        assert recovered == []

    def test_birden_fazla_tool_call_yakalanir(self):
        text = (
            'Önce: {"name": "run_siem_query", "parameters": {"query": "index=a earliest=-1h", "purpose": "1"}}\n'
            'Sonra: {"name": "run_siem_query", "parameters": {"query": "index=b earliest=-1h", "purpose": "2"}}'
        )
        recovered, cleaned = _recover_embedded_tool_calls(text)
        assert len(recovered) == 2
        assert recovered[0].arguments["query"] == "index=a earliest=-1h"
        assert recovered[1].arguments["query"] == "index=b earliest=-1h"


# ===========================================================================
# _detect_field_name_mistakes — Windows Security log alan adı ipucu
# ===========================================================================

class TestFieldNameMistakes:
    def test_src_ip_yakalanir(self):
        hint = _detect_field_name_mistakes(
            "index=main EventCode=4625 earliest=-1d | stats count by src_ip"
        )
        assert hint is not None
        assert "IpAddress" in hint

    def test_user_yakalanir(self):
        hint = _detect_field_name_mistakes(
            "index=main EventCode=4625 earliest=-1d | stats count by user"
        )
        assert hint is not None
        assert "TargetUserName" in hint or "Account_Name" in hint

    def test_process_name_yakalanir(self):
        hint = _detect_field_name_mistakes(
            "index=main EventCode=4688 earliest=-1d | stats count by process_name"
        )
        assert hint is not None
        assert "NewProcessName" in hint

    def test_dogru_alan_kullanilirsa_ipucu_yok(self):
        # Zaten IpAddress kullanıyorsa ipucu üretme
        hint = _detect_field_name_mistakes(
            "index=main EventCode=4625 earliest=-1d | stats count by IpAddress"
        )
        assert hint is None

    def test_kelime_siniri_farkli_alanlari_yakalanmaz(self):
        # `user_agent` gibi alan `user`'a match etmemeli (word boundary)
        # Ama şu anki regex `\buser\s*=` — kelime sınırında. user_agent farklı, geçer.
        hint = _detect_field_name_mistakes(
            "index=main earliest=-1h | stats count by user_agent"
        )
        # user_agent farklı bir kelime, tetiklemesin
        assert hint is None

    def test_latest_at_d_bugunu_haric_tutar_yakalanir(self):
        """Gerçek dünya bug'ı: earliest=-24h latest=@d → bugünkü olaylar hariç,
        0 sonuç. latest=@d göreli earliest ile birlikte yakalanmalı."""
        hint = _detect_field_name_mistakes(
            "index=main EventCode=4625 earliest=-24h latest=@d | stats count by IpAddress"
        )
        assert hint is not None
        assert "latest=@d" in hint

    def test_latest_yoksa_tetiklenmez(self):
        assert _detect_field_name_mistakes(
            "index=main EventCode=4625 earliest=-24h | stats count by IpAddress"
        ) is None

    def test_bugun_sorgusu_mesru_sayilir(self):
        # "bugün" için earliest=@d latest=@d meşru — göreli earliest DEĞİL
        assert _detect_field_name_mistakes(
            "index=main EventCode=4625 earliest=@d latest=@d | stats count"
        ) is None
