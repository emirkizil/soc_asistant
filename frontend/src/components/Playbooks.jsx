// Playbook paneli — yerleşik kuralları listeler, kullanıcının kendi özel
// kurallarını eklemesine/silmesine izin verir.
//
// GÜVENLİK: Eklenen SPL backend'de kaydedilmeden ÖNCE tam SPL Guard'dan
// (regex + AST + fail-closed) geçer. Reddedilirse form net hata gösterir,
// hiçbir şey kaydolmaz. Kurallar kullanıcıya özeldir — herkes yalnızca
// kendininkini görür ve siler.
import { useEffect, useState } from "react";
import { listPlaybooks, createPlaybook, deletePlaybook } from "../api/stream.js";

const SEVERITIES = ["düşük", "orta", "yüksek", "kritik"];

const EMPTY = {
  name: "",
  description: "",
  mitre: "",
  spl: "",
  finding_threshold: 1,
  default_severity: "orta",
};

export default function Playbooks({ onClose }) {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState(null);

  const [form, setForm] = useState(EMPTY);
  const [adding, setAdding] = useState(false);
  const [saving, setSaving] = useState(false);
  const [formErr, setFormErr] = useState(null);

  useEffect(() => { refresh(); }, []);

  async function refresh() {
    setLoading(true);
    setErr(null);
    try {
      const data = await listPlaybooks();
      setItems(data.playbooks || []);
    } catch (e) {
      setErr(e.message);
    } finally {
      setLoading(false);
    }
  }

  function set(k, v) { setForm((f) => ({ ...f, [k]: v })); }

  async function submit(e) {
    e.preventDefault();
    setFormErr(null);
    setSaving(true);
    try {
      const mitre = form.mitre.split(",").map((s) => s.trim()).filter(Boolean);
      await createPlaybook({
        name: form.name,
        description: form.description,
        mitre_techniques: mitre,
        spl: form.spl,
        finding_threshold: Number(form.finding_threshold) || 1,
        default_severity: form.default_severity,
      });
      setForm(EMPTY);
      setAdding(false);
      await refresh();
    } catch (e) {
      setFormErr(e.message);       // guard reddi burada net görünür
    } finally {
      setSaving(false);
    }
  }

  async function remove(id) {
    if (!window.confirm("Bu kuralı silmek istediğine emin misin?")) return;
    try {
      await deletePlaybook(id);
      setItems((xs) => xs.filter((p) => p.id !== id));
    } catch (e) {
      setErr(e.message);
    }
  }

  const builtins = items.filter((p) => p.source === "builtin");
  const customs = items.filter((p) => p.source === "custom");

  return (
    <div className="modal-backdrop">
      <div className="modal playbooks-modal">
        <div className="settings-head">
          <h2>Playbook Kuralları</h2>
          <button className="btn-close" onClick={onClose}>×</button>
        </div>

        {loading ? (
          <div className="settings-loading">Yükleniyor…</div>
        ) : (
          <div className="pb-body">
            {err && <div className="settings-err">{err}</div>}

            {/* Özel kurallar + ekleme */}
            <section className="settings-section">
              <div className="pb-section-head">
                <h3>Kendi kurallarım ({customs.length})</h3>
                {!adding && (
                  <button className="btn-topbar" onClick={() => { setAdding(true); setFormErr(null); }}>
                    + Kural ekle
                  </button>
                )}
              </div>

              {adding && (
                <form className="pb-form" onSubmit={submit}>
                  <label>
                    İsim
                    <input value={form.name} onChange={(e) => set("name", e.target.value)}
                           placeholder="ör. PowerShell Encoded Command" required />
                  </label>
                  <label>
                    Açıklama
                    <input value={form.description} onChange={(e) => set("description", e.target.value)}
                           placeholder="Bu kural neyi arıyor?" />
                  </label>
                  <label>
                    SPL sorgusu
                    <textarea className="mono" rows={3} value={form.spl}
                              onChange={(e) => set("spl", e.target.value)}
                              placeholder="index=main EventCode=4688 earliest=-1h | stats count by user"
                              required />
                  </label>
                  <p className="pb-hint">
                    Zaman aralığı (<span className="mono">earliest=</span>) zorunludur.
                    Yıkıcı komutlar (delete, outputlookup…) güvenlik denetiminde reddedilir.
                  </p>
                  <div className="pb-form-row">
                    <label>
                      MITRE (virgülle)
                      <input value={form.mitre} onChange={(e) => set("mitre", e.target.value)}
                             placeholder="T1059.001" />
                    </label>
                    <label>
                      Şiddet
                      <select value={form.default_severity}
                              onChange={(e) => set("default_severity", e.target.value)}>
                        {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
                      </select>
                    </label>
                    <label>
                      Eşik (satır)
                      <input type="number" min={1} value={form.finding_threshold}
                             onChange={(e) => set("finding_threshold", e.target.value)} />
                    </label>
                  </div>
                  {formErr && <div className="settings-err">{formErr}</div>}
                  <div className="pb-form-actions">
                    <button type="button" className="btn-topbar"
                            onClick={() => { setAdding(false); setForm(EMPTY); setFormErr(null); }}>
                      Vazgeç
                    </button>
                    <button type="submit" className="btn-hunt" disabled={saving}>
                      {saving ? "Denetleniyor…" : "Kaydet"}
                    </button>
                  </div>
                </form>
              )}

              {customs.length === 0 && !adding && (
                <p className="pb-empty">Henüz özel kural yok. "+ Kural ekle" ile başla.</p>
              )}
              {customs.map((p) => (
                <PlaybookRow key={p.id} p={p} onDelete={() => remove(p.id)} />
              ))}
            </section>

            {/* Yerleşik kurallar (salt-okunur) */}
            <section className="settings-section">
              <h3>Yerleşik kurallar ({builtins.length})</h3>
              {builtins.map((p) => (
                <PlaybookRow key={p.id} p={p} />
              ))}
            </section>
          </div>
        )}
      </div>
    </div>
  );
}

function PlaybookRow({ p, onDelete }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="pb-row">
      <div className="pb-row-head">
        <div>
          <span className="pb-name">{p.name}</span>
          {p.mitre_techniques?.length > 0 && (
            <span className="pb-mitre">{p.mitre_techniques.join(" · ")}</span>
          )}
        </div>
        <div className="pb-row-actions">
          <span className={`pb-sev pb-sev-${sevClass(p.default_severity)}`}>{p.default_severity}</span>
          {p.spl && (
            <button className="btn-link" onClick={() => setOpen((o) => !o)}>
              {open ? "gizle" : "SPL"}
            </button>
          )}
          {onDelete && <button className="btn-link pb-del" onClick={onDelete}>sil</button>}
        </div>
      </div>
      {p.description && <p className="pb-desc">{p.description}</p>}
      {open && p.spl && <pre className="spl">{p.spl}</pre>}
    </div>
  );
}

function sevClass(s) {
  return { "düşük": "low", "orta": "medium", "yüksek": "high", "kritik": "critical" }[s] || "medium";
}
