// MITRE ATT&CK matris görselleştirmesi (v3 Faz 4).
// Playbook'larımızdaki teknikleri MITRE taktik gruplarına göre grid'e yerleştirir;
// hunt sonucu geldiğinde is_finding=true olan playbook'lar severity'e göre renklenir.

// Bizim playbook'larımızın kapsadığı 4 taktik + teknik metadata.
// Yeni teknik/playbook eklendiğinde bu tablo tek yer güncellenir.
const TECHNIQUE_META = {
  "T1110":       { name: "Brute Force",              tactic: "Credential Access" },
  "T1558.003":   { name: "Kerberoasting",            tactic: "Credential Access" },
  "T1558.004":   { name: "AS-REP Roasting",          tactic: "Credential Access" },
  "T1021":       { name: "Remote Services",          tactic: "Lateral Movement" },
  "T1136.002":   { name: "Domain Account",           tactic: "Persistence" },
  "T1098":       { name: "Account Manipulation",     tactic: "Persistence" },
  "T1078":       { name: "Valid Accounts",           tactic: "Privilege Escalation" },
};

const TACTIC_ORDER = [
  "Credential Access",
  "Privilege Escalation",
  "Persistence",
  "Lateral Movement",
];

const SEVERITY_CLASS = {
  "kritik": "mitre-critical",
  "yüksek": "mitre-high",
  "orta":   "mitre-medium",
  "düşük":  "mitre-low",
};

function mitreLink(tid) {
  return `https://attack.mitre.org/techniques/${tid.replace(".", "/")}/`;
}

export default function MitreMatrix({ findings }) {
  // Teknik → en yüksek şiddet + hangi playbook (bulgu olanlar için)
  const techMap = new Map();
  for (const f of findings || []) {
    if (!f.is_finding || f.error) continue;
    for (const tid of f.mitre || []) {
      const prev = techMap.get(tid);
      // Kritik > yüksek > orta > düşük — daha kötüsünü tut
      const order = { "kritik": 3, "yüksek": 2, "orta": 1, "düşük": 0 };
      if (!prev || (order[f.severity] ?? 0) > (order[prev.severity] ?? 0)) {
        techMap.set(tid, {
          severity: f.severity,
          playbook: f.playbook_name,
          row_count: f.row_count,
          baseline_deviation: f.baseline?.is_deviation,
        });
      }
    }
  }

  // Taktik başına teknikleri grupla — sadece bizim playbook'larımızda geçenler
  const byTactic = {};
  for (const [tid, meta] of Object.entries(TECHNIQUE_META)) {
    if (!byTactic[meta.tactic]) byTactic[meta.tactic] = [];
    byTactic[meta.tactic].push({ id: tid, ...meta });
  }

  return (
    <div className="mitre-matrix">
      <div className="mitre-legend">
        <span className="mitre-cell mitre-critical">Kritik</span>
        <span className="mitre-cell mitre-high">Yüksek</span>
        <span className="mitre-cell mitre-medium">Orta</span>
        <span className="mitre-cell mitre-low">Düşük</span>
        <span className="mitre-cell mitre-none">Tespit yok</span>
      </div>
      <div className="mitre-grid">
        {TACTIC_ORDER.map((tactic) => (
          <div key={tactic} className="mitre-column">
            <h5>{tactic}</h5>
            {(byTactic[tactic] || []).map((t) => {
              const hit = techMap.get(t.id);
              const cls = hit ? SEVERITY_CLASS[hit.severity] : "mitre-none";
              const tooltip = hit
                ? `${hit.playbook} — ${hit.row_count} satır${hit.baseline_deviation ? " (baseline sapması)" : ""}`
                : "Tarama sonucu temiz";
              return (
                <a key={t.id} className={`mitre-cell ${cls}`}
                   href={mitreLink(t.id)} target="_blank" rel="noreferrer"
                   title={tooltip}>
                  <span className="mitre-id">{t.id}</span>
                  <span className="mitre-name">{t.name}</span>
                  {hit?.baseline_deviation && <span className="mitre-dev">Δ</span>}
                </a>
              );
            })}
          </div>
        ))}
      </div>
    </div>
  );
}
