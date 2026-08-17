"""execution_eval.compare() unit testleri (Faz3-Dilim 4).

Runtime kısmı (LLM + Splunk) manuel; ama karşılaştırma mantığı burada test
edilir — kolondan bağımsız değer arama, row_count ± eşitlik, min_row_count.
"""
import pytest

from tests.evals.execution_eval import compare
from app.siem.base import QueryResult


def _qr(rows: list[dict]) -> QueryResult:
    fields = list(rows[0].keys()) if rows else []
    return QueryResult(rows=rows, total_count=len(rows), fields=fields)


class TestCompare:
    def test_row_count_tam_esitlik(self):
        ok, _ = compare(_qr([{"c": "1"}]), {"row_count": 1})
        assert ok
        ok, why = compare(_qr([{"c": "1"}, {"c": "2"}]), {"row_count": 1})
        assert not ok and "row_count" in why

    def test_min_row_count_gecerli(self):
        ok, _ = compare(_qr([{"a": "1"}, {"a": "2"}, {"a": "3"}]), {"min_row_count": 2})
        assert ok

    def test_min_row_count_az_gelirse_fail(self):
        ok, why = compare(_qr([{"a": "1"}]), {"min_row_count": 5})
        assert not ok and "min_row_count" in why

    def test_must_find_values_kolondan_bagimsiz_arar(self):
        # Farklı kolon adı olsa da satırın herhangi bir hücresinde geçerse geçer
        rows = _qr([{"Account_Name": "ahmet.yilmaz", "count": "3"},
                     {"Account_Name": "svc-sql", "count": "1"}])
        ok, _ = compare(rows, {"must_find_values": ["ahmet.yilmaz"]})
        assert ok
        # Case-insensitive
        ok, _ = compare(rows, {"must_find_values": ["AHMET.YILMAZ"]})
        assert ok

    def test_must_find_values_eksikse_fail(self):
        rows = _qr([{"user": "ali"}, {"user": "veli"}])
        ok, why = compare(rows, {"must_find_values": ["hacker.mc"]})
        assert not ok
        assert "hacker.mc" in why

    def test_bos_expected_gecer(self):
        ok, msg = compare(_qr([{"x": "y"}]), {})
        assert ok and msg == "eşleşti"

    def test_row_count_ve_must_find_beraber(self):
        rows = _qr([{"src_ip": "10.1.1.1", "count": "3"},
                     {"src_ip": "10.1.1.2", "count": "1"}])
        ok, _ = compare(rows, {"row_count": 2, "must_find_values": ["10.1.1.1"]})
        assert ok
        ok, why = compare(rows, {"row_count": 5, "must_find_values": ["10.1.1.1"]})
        assert not ok and "row_count" in why       # row_count önce fail eder
