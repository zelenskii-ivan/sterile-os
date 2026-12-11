import { useEffect, useState } from "react";
import { initToken, setToken } from "./api";
import { Audit, Cryptography, Dashboard, Hardware, Network, Planned, Workspaces } from "./pages";

const NAV: { id: string; label: string }[] = [
  { id: "dashboard", label: "Dashboard" },
  { id: "workspaces", label: "Workspaces" },
  { id: "network", label: "Network" },
  { id: "crypto", label: "Cryptography" },
  { id: "ai", label: "AI Agents" },
  { id: "inspector", label: "Security Inspector" },
  { id: "modules", label: "Modules" },
  { id: "audit", label: "Audit" },
  { id: "hardware", label: "Hardware" },
  { id: "settings", label: "Settings" },
];

export default function App() {
  const [token, setTok] = useState<string | null>(null);
  const [ready, setReady] = useState(false);
  useEffect(() => { void initToken().then((t) => { setTok(t); setReady(true); }); }, []);
  const [page, setPage] = useState(() => (location.search.match(/p=(\w+)/)?.[1] ?? "dashboard"));
  useEffect(() => { document.title = `STERILE · ${NAV.find((n) => n.id === page)?.label ?? ""}`; }, [page]);

  if (!ready) return null;
  if (!token) return <Login onToken={(t) => { setToken(t); setTok(t); }} />;

  return (
    <div className="shell">
      <nav className="side">
        <div className="brand"><span className="mark" />STERILE<small>Control Center</small></div>
        {NAV.map((n) => (
          <button key={n.id} className={`nav ${page === n.id ? "active" : ""}`} onClick={() => setPage(n.id)}>{n.label}</button>
        ))}
        <div className="side-foot">v0.1.0-m1 · экспериментальная</div>
      </nav>
      <main className="main">
        <h1>{NAV.find((n) => n.id === page)?.label}</h1>
        {page === "dashboard" && <Dashboard go={setPage} />}
        {page === "workspaces" && <Workspaces />}
        {page === "network" && <Network />}
        {page === "crypto" && <Cryptography />}
        {page === "hardware" && <Hardware />}
        {page === "audit" && <Audit />}
        {page === "ai" && <Planned title="AI Agents" what={["Запуск Claude Code внутри изолированной среды с авторизацией пользователя", "Отдельная политика сети для агента (только API-эндпоинты)", "Учёт действий агента в аудите"]} />}
        {page === "inspector" && <Planned title="Security Inspector" what={["Developer Mode — анализ исходного кода", "Red Team Mode — испытания на стенде с синтетическими данными", "Privacy Inspector — что видит приложение внутри среды", "Сверка выводов агента с независимыми журналами"]} />}
        {page === "modules" && <Planned title="Modules" what={["Реестр модулей с проверкой подписи (ML-DSA-65)", "Запрет самостоятельного изменения политики модулями", "Интерфейс интеграции Language Gateway"]} />}
        {page === "settings" && <Planned title="Settings" what={["Резолвер DNS по умолчанию", "Канареечные цели активной проверки", "Интервал сторожа политики"]} />}
      </main>
    </div>
  );
}

function Login({ onToken }: { onToken: (t: string) => void }) {
  const [t, setT] = useState("");
  return (
    <div className="login">
      <div className="panel">
        <div className="brand"><span className="mark" />STERILE<small>Control Center</small></div>
        <p>Откройте панель командой <span className="mono">sterile-control</span> или из меню приложений — вход произойдёт автоматически по одноразовому тикету.</p>
        <p className="muted small">Или вставьте токен из <span className="mono">/var/lib/sterile/api.token</span> (доступен группе sterile):</p>
        <form className="row" onSubmit={(e) => { e.preventDefault(); if (t.trim()) onToken(t); }}>
          <input className="mono" style={{ flex: 1 }} value={t} onChange={(e) => setT(e.target.value)} placeholder="токен" autoComplete="off" />
          <button>Войти</button>
        </form>
      </div>
    </div>
  );
}
