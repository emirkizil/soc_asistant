import { useEffect, useState } from "react";
import Chat from "./components/Chat.jsx";
import LoginForm from "./components/LoginForm.jsx";
import Settings from "./components/Settings.jsx";
import Playbooks from "./components/Playbooks.jsx";
import { clearToken, getToken } from "./api/stream.js";

export default function App() {
  const [authed, setAuthed] = useState(!!getToken());
  const [showSettings, setShowSettings] = useState(false);
  const [showPlaybooks, setShowPlaybooks] = useState(false);

  useEffect(() => {
    const on = () => setAuthed(false);
    window.addEventListener("soc:auth-expired", on);
    return () => window.removeEventListener("soc:auth-expired", on);
  }, []);

  function logout() {
    clearToken();
    setAuthed(false);
  }

  if (!authed) {
    return (
      <div className="app">
        <header className="topbar">
          <h1>AI Assistant</h1>
        </header>
        <LoginForm onAuthenticated={() => setAuthed(true)} />
      </div>
    );
  }

  return (
    <div className="app">
      <header className="topbar">
        <h1>AI Assistant</h1>
        <nav className="topbar-actions">
          <button className="btn-topbar" onClick={() => setShowPlaybooks(true)}>Playbook</button>
          <button className="btn-topbar" onClick={() => setShowSettings(true)}>Ayarlar</button>
          <button className="btn-topbar" onClick={logout}>Çıkış</button>
        </nav>
      </header>
      <Chat />
      {showPlaybooks && <Playbooks onClose={() => setShowPlaybooks(false)} />}
      {showSettings && <Settings onClose={() => setShowSettings(false)} />}
    </div>
  );
}
