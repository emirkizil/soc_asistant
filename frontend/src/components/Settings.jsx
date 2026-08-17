// Settings sekmesi (v3 Bölüm 12): SIEM connect + backend sağlık + mod bilgisi.
// Token asla UI'ya dönmez (backend response'unda da yok); yeni girildiğinde
// direkt /api/v1/connect'e gönderilir ve Fernet ile şifreli DB'de tutulur.
import { useEffect, useState } from "react";
import { getConnection, getHealth, saveConnection } from "../api/stream.js";

export default function Settings({ onClose }) {
  const [health, setHealth] = useState(null);
  const [conn, setConn] = useState(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState(null);

  const [baseUrl, setBaseUrl] = useState("");
  const [token, setToken] = useState("");
  const [verifySsl, setVerifySsl] = useState(false);
  const [defaultIndex, setDefaultIndex] = useState("main");
  const [saving, setSaving] = useState(false);
  const [saveOk, setSaveOk] = useState(null);

  useEffect(() => { refresh(); }, []);

  async function refresh() {
    setLoading(true);
    setErr(null);
    try {
      const [h, c] = await Promise.all([getHealth(), getConnection()]);
      setHealth(h);
      setConn(c);
      if (c.connected) {
        setBaseUrl(c.base_url);
        setVerifySsl(c.verify_ssl);
        setDefaultIndex(c.default_index);
      }
    } catch (e) {
      setErr(e.message);
    } finally {
      setLoading(false);
    }
  }

  async function save(e) {
    e.preventDefault();
    setSaving(true);
    setSaveOk(null);
    setErr(null);
    try {
      await saveConnection({
        adapter: "splunk",
        base_url: baseUrl,
        token,
        verify_ssl: verifySsl,
        default_index: defaultIndex,
      });
      setToken("");                    // güvenlik: token input'unu temizle
      setSaveOk("Bağlantı kaydedildi. Schema keşfi arka planda başladı — birazdan güncellenecek.");
      setTimeout(refresh, 3000);
    } catch (e) {
      setErr(e.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal settings-modal">
        <div className="settings-head">
          <h3>Ayarlar</h3>
          <button className="btn-close" onClick={onClose}>×</button>
        </div>

        {loading ? (
          <div className="settings-loading">Yükleniyor…</div>
        ) : (
          <>
            <section className="settings-section">
              <h4>Backend durumu</h4>
              {health ? (
                <table className="kv">
                  <tbody>
                    <tr><td>LLM sağlayıcısı</td><td><b>{health.llm_provider}</b></td></tr>
                    <tr><td>Maskeleme modu</td><td><b>{health.masking_mode}</b></td></tr>
                    <tr><td>Sorgu onayı</td><td><b>{health.require_query_approval ? "açık" : "kapalı"}</b></td></tr>
                    <tr><td>SIEM yapılandırıldı</td><td><b>{health.siem_configured ? "evet" : "hayır"}</b></td></tr>
                  </tbody>
                </table>
              ) : <div className="settings-err">Sağlık bilgisi alınamadı</div>}
            </section>

            {conn?.connected && (
              <section className="settings-section">
                <h4>Aktif bağlantı</h4>
                <table className="kv">
                  <tbody>
                    <tr><td>Adaptör</td><td>{conn.adapter}</td></tr>
                    <tr><td>Base URL</td><td>{conn.base_url}</td></tr>
                    <tr><td>SSL doğrulama</td><td>{conn.verify_ssl ? "evet" : "hayır"}</td></tr>
                    <tr><td>Varsayılan index</td><td>{conn.default_index}</td></tr>
                    <tr><td>Keşfedilen index'ler</td><td>{conn.schema_indexes.length > 0 ? conn.schema_indexes.join(", ") : "—"}</td></tr>
                    <tr><td>Bilinen host'lar</td><td>{conn.schema_hosts.length > 0 ? conn.schema_hosts.slice(0, 8).join(", ") + (conn.schema_hosts.length > 8 ? "…" : "") : "—"}</td></tr>
                  </tbody>
                </table>
              </section>
            )}

            <section className="settings-section">
              <h4>{conn?.connected ? "Bağlantıyı Güncelle" : "Splunk'a Bağlan"}</h4>
              <form className="settings-form" onSubmit={save}>
                <label>
                  Base URL
                  <input type="text" placeholder="https://splunk.host:8089"
                         value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)}
                         required />
                </label>
                <label>
                  Splunk Token
                  <input type="password" placeholder="•••••••••••"
                         value={token} onChange={(e) => setToken(e.target.value)}
                         required autoComplete="off" />
                </label>
                <label>
                  Varsayılan index
                  <input type="text" value={defaultIndex}
                         onChange={(e) => setDefaultIndex(e.target.value)} />
                </label>
                <label className="chk">
                  <input type="checkbox" checked={verifySsl}
                         onChange={(e) => setVerifySsl(e.target.checked)} />
                  SSL sertifikasını doğrula
                </label>
                {err && <div className="settings-err">{err}</div>}
                {saveOk && <div className="settings-ok">{saveOk}</div>}
                <button type="submit" disabled={saving || !baseUrl || !token}>
                  {saving ? "Kaydediliyor…" : "Kaydet ve test et"}
                </button>
              </form>
            </section>
          </>
        )}
      </div>
    </div>
  );
}
