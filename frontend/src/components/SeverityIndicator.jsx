// Cevap metninden şiddet seviyesini yakalayıp renk kodlu rozet basar.
const LEVELS = [
  { key: "kritik", cls: "sev-critical" },
  { key: "yüksek", cls: "sev-high" },
  { key: "orta", cls: "sev-medium" },
  { key: "düşük", cls: "sev-low" },
];

export function detectSeverity(text) {
  const m = text.match(/şiddet[^:\n]*:\s*(kritik|yüksek|orta|düşük)/i);
  return m ? m[1].toLowerCase() : null;
}

// Hunt cevaplarında şiddeti METİNDEN okuma — backend'in verdiği yapısal
// findings'ten hesapla. LLM 0 satırlık temiz playbook'u "Şiddet: Yüksek"
// diye yazdığında metin tabanlı tespit sahte alarm bandı basıyordu.
// is_finding=false olanların severity'si backend'de zaten null.
export function severityFromFindings(findings) {
  if (!Array.isArray(findings)) return null;
  const ranked = ["düşük", "orta", "yüksek", "kritik"];
  let best = -1;
  for (const f of findings) {
    if (!f?.is_finding || f?.error) continue;
    const i = ranked.indexOf(f.severity);
    if (i > best) best = i;
  }
  return best >= 0 ? ranked[best] : null;
}

export default function SeverityIndicator({ level }) {
  const found = LEVELS.find((l) => l.key === level);
  if (!found) return null;
  return <span className={`severity ${found.cls}`}>ŞİDDET: {level.toUpperCase()}</span>;
}
