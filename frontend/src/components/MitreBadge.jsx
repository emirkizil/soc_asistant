// Cevap metnindeki MITRE ATT&CK teknik ID'lerini tıklanabilir rozetlere çevirir.
const MITRE_RE = /\b(T\d{4}(?:\.\d{3})?)\b/g;

export function renderWithMitreBadges(text) {
  const parts = [];
  let last = 0;
  let m;
  while ((m = MITRE_RE.exec(text)) !== null) {
    if (m.index > last) parts.push(text.slice(last, m.index));
    const id = m[1];
    const url = `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
    parts.push(
      <a key={`${id}-${m.index}`} className="mitre-badge" href={url}
         target="_blank" rel="noreferrer">
        {id}
      </a>
    );
    last = m.index + id.length;
  }
  if (last < text.length) parts.push(text.slice(last));
  return parts;
}

export default function MitreBadge({ id }) {
  const url = `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
  return (
    <a className="mitre-badge" href={url} target="_blank" rel="noreferrer">{id}</a>
  );
}
