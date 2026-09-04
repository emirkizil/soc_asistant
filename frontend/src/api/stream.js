// SSE istemcisi (v3 Bölüm 10) — POST ile SSE için fetch + ReadableStream.
// handlers: { status, query_progress, query_pending, answer, error }

const TOKEN_KEY = "soc.jwt";

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token) {
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

function authHeaders(extra = {}) {
  const t = getToken();
  return { ...extra, ...(t ? { Authorization: `Bearer ${t}` } : {}) };
}

export async function askQuestion(question, conversationId, handlers) {
  const resp = await fetch("/api/v1/ask", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ question, conversation_id: conversationId }),
  });

  if (!resp.ok) {
    if (resp.status === 401) {
      clearToken();
      handlers.error?.({ message: "Oturum süresi doldu — lütfen tekrar giriş yapın." });
      window.dispatchEvent(new Event("soc:auth-expired"));
      return;
    }
    let detail = `HTTP ${resp.status}`;
    try {
      detail = (await resp.json()).detail ?? detail;
    } catch { /* gövde JSON değilse durum kodu yeter */ }
    handlers.error?.({ message: detail });
    return;
  }

  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    buffer = buffer.replace(/\r\n/g, "\n");

    const events = buffer.split("\n\n");
    buffer = events.pop(); // yarım kalan parçayı sakla

    for (const raw of events) {
      const typeMatch = raw.match(/^event: (.+)$/m);
      const dataMatch = raw.match(/^data: (.+)$/m);
      if (!typeMatch || !dataMatch) continue;
      const type = typeMatch[1].trim();
      let data;
      try {
        data = JSON.parse(dataMatch[1]);
      } catch {
        continue;
      }
      handlers[type]?.(data);
    }
  }
}

export async function sendApproval(conversationId, approved) {
  await fetch("/api/v1/approve", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ conversation_id: conversationId, approved }),
  });
}

export async function login(username, password) {
  const r = await fetch("/api/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(body.detail || `Giriş başarısız (HTTP ${r.status})`);
  }
  const { access_token } = await r.json();
  setToken(access_token);
  return access_token;
}

export async function getHuntReport(conversationId) {
  const r = await fetch(`/api/v1/hunt/${encodeURIComponent(conversationId)}/report`,
                        { headers: authHeaders() });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`Rapor alınamadı (HTTP ${r.status})`);
  return r.json();                                    // {findings, has_markdown, created_at}
}

export function downloadHuntReport(conversationId) {
  // Ayrı bir fetch + Blob yerine <a> tıklaması: browser doğal indirme + Auth header için
  // fetch + blob URL yaklaşımı (nginx SPA'da Authorization header gerekli)
  const url = `/api/v1/hunt/${encodeURIComponent(conversationId)}/report.md`;
  return fetch(url, { headers: authHeaders() }).then(async (r) => {
    if (!r.ok) throw new Error(`İndirme başarısız (HTTP ${r.status})`);
    const blob = await r.blob();
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objectUrl;
    a.download = `soc-hunt-report-${conversationId.slice(0, 8)}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(objectUrl);
  });
}

export async function startHunt(conversationId, playbookIds, handlers) {
  const resp = await fetch("/api/v1/hunt", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({
      conversation_id: conversationId,
      playbook_ids: playbookIds ?? null,
    }),
  });
  if (!resp.ok) {
    if (resp.status === 401) {
      clearToken();
      window.dispatchEvent(new Event("soc:auth-expired"));
    }
    let detail = `HTTP ${resp.status}`;
    try { detail = (await resp.json()).detail ?? detail; } catch {}
    handlers.error?.({ message: detail });
    return;
  }
  const reader = resp.body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    buf = buf.replace(/\r\n/g, "\n");
    const events = buf.split("\n\n");
    buf = events.pop();
    for (const raw of events) {
      const t = raw.match(/^event: (.+)$/m);
      const d = raw.match(/^data: (.+)$/m);
      if (!t || !d) continue;
      try { handlers[t[1].trim()]?.(JSON.parse(d[1])); } catch {}
    }
  }
}

export async function getConnection() {
  const r = await fetch("/api/v1/connect", { headers: authHeaders() });
  if (r.status === 401) { clearToken(); throw new Error("Oturum süresi doldu."); }
  if (!r.ok) throw new Error(`Bağlantı bilgisi alınamadı (HTTP ${r.status})`);
  return r.json();
}

export async function saveConnection(payload) {
  const r = await fetch("/api/v1/connect", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(payload),
  });
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(body.detail || `Bağlantı kaydedilemedi (HTTP ${r.status})`);
  }
  return r.json();
}

export async function getHealth() {
  const r = await fetch("/health");
  if (!r.ok) throw new Error("health endpoint kapalı");
  return r.json();
}

// --- Playbook (hunting kuralları) -----------------------------------------
export async function listPlaybooks() {
  const r = await fetch("/api/v1/playbooks", { headers: authHeaders() });
  if (r.status === 401) { clearToken(); throw new Error("Oturum süresi doldu."); }
  if (!r.ok) throw new Error(`Playbook listesi alınamadı (HTTP ${r.status})`);
  return r.json();
}

export async function createPlaybook(payload) {
  const r = await fetch("/api/v1/playbooks", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(payload),
  });
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    const msg = Array.isArray(body.detail)
      ? body.detail.map((e) => e.msg).join(", ")
      : body.detail || `Kural eklenemedi (HTTP ${r.status})`;
    throw new Error(msg);
  }
  return r.json();
}

export async function deletePlaybook(id) {
  const r = await fetch(`/api/v1/playbooks/${encodeURIComponent(id)}`, {
    method: "DELETE",
    headers: authHeaders(),
  });
  if (r.status === 401) { clearToken(); throw new Error("Oturum süresi doldu."); }
  if (r.status !== 204) {
    const body = await r.json().catch(() => ({}));
    throw new Error(body.detail || `Kural silinemedi (HTTP ${r.status})`);
  }
}

export async function register(username, password) {
  const r = await fetch("/api/v1/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    const msg = Array.isArray(body.detail)
      ? body.detail.map((e) => e.msg).join(", ")
      : body.detail || `Kayıt başarısız (HTTP ${r.status})`;
    throw new Error(msg);
  }
}
