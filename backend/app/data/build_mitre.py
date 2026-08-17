"""MITRE ATT&CK STIX 2.1 -> minimal lookup JSON üretici.

Kullanım (repo'da bir kez çalıştırılır, çıktı `mitre_techniques.json` commit edilir):

    python -m app.data.build_mitre

Çıktı formatı:
    {"T1558.003": {"name": "Kerberoasting", "tactic": "Credential Access",
                   "description": "Adversaries may abuse a valid Kerberos ticket-granting..."}, ...}

STIX kaynağı: https://github.com/mitre-attack/attack-stix-data (enterprise-attack.json)
"""
import json
import sys
import urllib.request
from pathlib import Path

STIX_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
            "master/enterprise-attack/enterprise-attack.json")
OUT_PATH = Path(__file__).parent / "mitre_techniques.json"


def main() -> int:
    print(f"STIX verisi indiriliyor: {STIX_URL}")
    with urllib.request.urlopen(STIX_URL, timeout=60) as r:
        bundle = json.load(r)
    print(f"  {len(bundle.get('objects', []))} STIX objesi geldi")

    # 1) Teknikleri (attack-pattern) çıkar
    techniques = {}
    tactic_names_by_shortname: dict[str, str] = {}

    # Önce taktik isimlerini topla (x-mitre-tactic → shortname → name)
    for obj in bundle["objects"]:
        if obj.get("type") == "x-mitre-tactic":
            tactic_names_by_shortname[obj["x_mitre_shortname"]] = obj["name"]

    for obj in bundle["objects"]:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        # ID: external_references içinden mitre-attack kaynağının external_id'si
        tid = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                tid = ref.get("external_id")
                break
        if not tid:
            continue

        # Taktikler: kill_chain_phases içindeki phase_name'ler shortname
        tactics = []
        for ph in obj.get("kill_chain_phases", []):
            if ph.get("kill_chain_name") == "mitre-attack":
                tactics.append(tactic_names_by_shortname.get(ph["phase_name"], ph["phase_name"]))

        # Açıklamayı kısalt (ilk 400 char) — model prompt'unu şişirmesin
        desc = (obj.get("description") or "").split("\n\n")[0]
        if len(desc) > 400:
            desc = desc[:400].rsplit(" ", 1)[0] + "…"

        techniques[tid] = {
            "name": obj["name"],
            "tactic": ", ".join(sorted(set(tactics))) or "",
            "description": desc,
        }

    print(f"  {len(techniques)} teknik toplandı")

    OUT_PATH.write_text(json.dumps(techniques, ensure_ascii=False, sort_keys=True, indent=None),
                        encoding="utf-8")
    print(f"Yazıldı: {OUT_PATH} ({OUT_PATH.stat().st_size / 1024:.1f} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
