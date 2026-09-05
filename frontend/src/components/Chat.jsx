// Chat arayüzü — sade, emoji yok, minimal tipografi
import { useEffect, useRef, useState } from "react";
import { askQuestion, downloadHuntReport, getHuntReport, sendApproval, startHunt } from "../api/stream.js";
import MitreMatrix from "./MitreMatrix.jsx";
import { renderWithMitreBadges } from "./MitreBadge.jsx";
import SeverityIndicator, { detectSeverity, severityFromFindings } from "./SeverityIndicator.jsx";
import QueryApprovalModal from "./QueryApprovalModal.jsx";

const newId = () =>
  (crypto.randomUUID ? crypto.randomUUID() : `c-${Date.now()}-${Math.random()}`);

export default function Chat() {
  const [conversationId] = useState(newId);
  const [messages, setMessages] = useState([]);
  const [status, setStatus] = useState(null);
  const [pending, setPending] = useState(null);
  const [busy, setBusy] = useState(false);
  const [input, setInput] = useState("");
  const bottomRef = useRef(null);
  const queriesRef = useRef([]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, status, pending]);

  async function send() {
    const question = input.trim();
    if (!question || busy) return;
    setInput("");
    setBusy(true);
    queriesRef.current = [];
    setMessages((m) => [...m, { role: "user", text: question }]);
    setStatus("Sorgu üretiliyor");

    await askQuestion(question, conversationId, {
      status: (d) => setStatus(d.message ?? ""),
      query_pending: (d) => {
        queriesRef.current.push(d.query);
        setStatus("Sorgu onay bekliyor");
        setPending(d);
      },
      query_progress: (d) =>
        setStatus(d.message ?? d.state),
      answer: (d) => {
        setMessages((m) => [
          ...m,
          { role: "assistant", text: d.text, queries: [...queriesRef.current] },
        ]);
      },
      error: (d) =>
        setMessages((m) => [...m, { role: "error", text: d.message }]),
    });

    setStatus(null);
    setBusy(false);
  }

  function decide(approved) {
    setPending(null);
    setStatus(approved ? "Sorgu çalıştırılıyor" : "Sorgu reddedildi");
    sendApproval(conversationId, approved);
  }

  async function runHunt() {
    if (busy) return;
    setBusy(true);
    setMessages((m) => [...m, { role: "user", text: "Otomatik tarama başlatıldı" }]);
    setStatus("Otomatik tarama başlıyor");

    await startHunt(conversationId, null, {
      hunt_playbook_start: (d) =>
        setStatus(`Playbook: ${d.name}`),
      hunt_playbook_result: (d) => {
        let summary;
        if (d.error) {
          summary = `${d.id} — hata: ${d.error}`;
        } else if (d.unverified) {
          summary = `${d.id} — 0 satır ama omurgada olay var (doğrulanamadı)`;
        } else {
          summary = `${d.id} — ${d.row_count} satır${d.is_finding ? ` (${d.severity})` : ""}`;
          if (d.baseline?.is_deviation) {
            const pct = d.baseline.delta_pct;
            summary += pct != null
              ? ` — baseline %${pct - 100 | 0} aşıldı`
              : " — yeni anomali";
          }
        }
        setStatus(summary);
      },
      hunt_report_start: (d) =>
        setStatus(`Rapor yazılıyor (${d.findings_count} bulgu)`),
      answer: async (d) => {
        let report = null;
        try { report = await getHuntReport(conversationId); } catch {}
        setMessages((m) => [...m, {
          role: "assistant", text: d.text,
          huntFindings: report?.findings ?? null,
          huntConversationId: conversationId,
        }]);
      },
      error: (d) =>
        setMessages((m) => [...m, { role: "error", text: d.message }]),
    });

    setStatus(null);
    setBusy(false);
  }

  function downloadReport(cid) {
    downloadHuntReport(cid).catch((e) => {
      setMessages((m) => [...m, { role: "error", text: `İndirme hatası: ${e.message}` }]);
    });
  }

  return (
    <div className="chat">
      <div className="messages">
        {messages.length === 0 && (
          <div className="empty-hint">
            <p className="empty-title">Doğal dilde soru sorun</p>
            <p className="empty-sub">Örn: <span className="mono">Son 1 saatte DC01'e kaç başarısız giriş oldu?</span></p>
            <div className="hunt-cta">
              <button className="btn-hunt" onClick={runHunt} disabled={busy}>
                Otomatik Tarama
              </button>
              <p className="hunt-hint">
                Yedi hunting playbook (brute force, Kerberoasting, lateral movement, hesap kilitlenme, yeni hesap, ayrıcalık atama, AS-REP)
                arka arkaya koşulur ve konsolide bir SOC brifingi üretilir.
              </p>
            </div>
          </div>
        )}
        {messages.map((m, i) => (
          <div key={i} className={`bubble ${m.role}`}>
            {m.role === "assistant" ? (
              <>
                <SeverityIndicator level={
                  // Hunt cevabı ise şiddet yapısal findings'ten gelir (LLM
                  // metnine güvenilmez); normal sohbette metinden okunur.
                  m.huntFindings
                    ? severityFromFindings(m.huntFindings)
                    : detectSeverity(m.text)
                } />
                <div className="bubble-text">{renderWithMitreBadges(m.text)}</div>
                {m.queries?.length > 0 && (
                  <details className="spl-details">
                    <summary>Çalıştırılan sorgular ({m.queries.length})</summary>
                    {m.queries.map((q, j) => (
                      <pre key={j} className="spl">{q}</pre>
                    ))}
                  </details>
                )}
                {m.huntFindings && (
                  <>
                    <div className="hunt-report-actions">
                      <button className="btn-download"
                              onClick={() => downloadReport(m.huntConversationId)}>
                        Markdown raporu indir
                      </button>
                    </div>
                    <details className="mitre-details" open>
                      <summary>MITRE ATT&amp;CK matrisi</summary>
                      <MitreMatrix findings={m.huntFindings} />
                    </details>
                  </>
                )}
              </>
            ) : (
              <div className="bubble-text">{m.text}</div>
            )}
          </div>
        ))}
        {status && (
          <div className="bubble assistant status-line">
            <span className="dot" /> {status}
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      <QueryApprovalModal pending={pending} onDecision={decide} />

      <form
        className="composer"
        onSubmit={(e) => { e.preventDefault(); send(); }}
      >
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Sorgunuzu yazın"
          disabled={busy}
        />
        <button type="submit" disabled={busy || !input.trim()}>
          {busy ? "..." : "Gönder"}
        </button>
      </form>
    </div>
  );
}
