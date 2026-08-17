"""MITRE ATT&CK teknik lookup — repo'daki minimal JSON'dan (v3 Bölüm 7.2).

Kaynak: `app/data/mitre_techniques.json` — `app/data/build_mitre.py` ile bir
kez üretilir, repo'ya commit edilir (yaklaşık 300 KB, 697 teknik).

`orchestrator.lookup_mitre(technique_id)` bunu çağırır; sonuç tool_result
olarak modele döner.
"""
import json
from functools import lru_cache
from pathlib import Path

_DATA_PATH = Path(__file__).parent.parent / "data" / "mitre_techniques.json"


@lru_cache(maxsize=1)
def _catalog() -> dict:
    if not _DATA_PATH.exists():
        return {}
    return json.loads(_DATA_PATH.read_text(encoding="utf-8"))


def lookup(technique_id: str) -> dict:
    """T-ID'ye göre teknik bilgisi döner. Bulunamazsa `error` alanı dolu."""
    tid = technique_id.strip().upper()
    if not tid:
        return {"technique_id": technique_id, "error": "Boş teknik ID"}

    cat = _catalog()
    if not cat:
        return {"technique_id": tid,
                "error": "MITRE veritabanı bulunamadı. build_mitre.py ile üret."}

    hit = cat.get(tid)
    if not hit:
        # Alt-teknik istenmişse ana tekniği de dene (T1558.003 → T1558)
        parent = tid.split(".")[0]
        parent_hit = cat.get(parent)
        if parent_hit:
            return {"technique_id": tid, "not_found_but_parent": parent,
                    "parent_info": {**parent_hit, "technique_id": parent}}
        return {"technique_id": tid,
                "error": f"'{tid}' MITRE kataloğunda bulunamadı."}

    return {"technique_id": tid, **hit}
