// SPL onay penceresi (v3 Bölüm 12): query_pending olayı gelince açılır.
// Sorgu + amaç + guard uyarıları gösterilir; karar /api/v1/approve'a gider.
export default function QueryApprovalModal({ pending, onDecision }) {
  if (!pending) return null;
  const astUnverified = pending.warnings?.some((w) => w.includes("AST DOĞRULANAMADI"));

  return (
    <div className="modal-backdrop">
      <div className="modal">
        <h3>AI şu sorguyu çalıştırmak istiyor</h3>
        {pending.purpose && <p className="purpose">Amaç: {pending.purpose}</p>}
        {astUnverified && (
          <div className="warn-band warn-red">
            AST DOĞRULANAMADI — sorgu yalnızca regex denetiminden geçti.
          </div>
        )}
        {pending.warnings
          ?.filter((w) => !w.includes("AST DOĞRULANAMADI"))
          .map((w, i) => (
            <div key={i} className="warn-band warn-yellow">{w}</div>
          ))}
        <pre className="spl">{pending.query}</pre>
        <div className="modal-actions">
          <button className="btn-reject" onClick={() => onDecision(false)}>Reddet</button>
          <button className="btn-approve" onClick={() => onDecision(true)}>Onayla ve Çalıştır</button>
        </div>
      </div>
    </div>
  );
}
