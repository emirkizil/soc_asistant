// Login / Register — sade, minimal
import { useState } from "react";
import { login, register } from "../api/stream.js";

export default function LoginForm({ onAuthenticated }) {
  const [mode, setMode] = useState("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);

  async function submit(e) {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      if (mode === "register") await register(username, password);
      await login(username, password);
      onAuthenticated();
    } catch (e) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login">
      <h2>{mode === "login" ? "Giriş" : "Kayıt"}</h2>
      <p className="sub">{mode === "login" ? "Hesabınızla devam edin" : "Yeni hesap oluşturun"}</p>
      <form onSubmit={submit}>
        <label>
          Kullanıcı adı
          <input type="text" value={username}
                 onChange={(e) => setUsername(e.target.value)}
                 autoFocus autoComplete="username" required />
        </label>
        <label>
          Şifre
          <input type="password" value={password}
                 onChange={(e) => setPassword(e.target.value)}
                 autoComplete={mode === "login" ? "current-password" : "new-password"}
                 required />
        </label>
        {err && <div className="login-err">{err}</div>}
        <button type="submit" disabled={busy || !username || !password}>
          {busy ? "..." : mode === "login" ? "Giriş yap" : "Kayıt ol"}
        </button>
      </form>
      <div className="login-switch">
        {mode === "login" ? (
          <>Hesabınız yok mu? <a onClick={() => { setMode("register"); setErr(null); }}>Kayıt olun</a></>
        ) : (
          <>Zaten hesabınız var mı? <a onClick={() => { setMode("login"); setErr(null); }}>Giriş yapın</a></>
        )}
      </div>
    </div>
  );
}
