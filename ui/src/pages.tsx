import { useState } from "react";
import {
  api, type AuditEvent, type CryptoReport, type EgressRule, type HwReport, type Policy,
  type ProbeReport, type StaticReport, type Status, type Workspace,
} from "./api";
import { Badge, Empty, ErrorLine, Panel, ProbeView, StaticView, hwTone } from "./components";
import { fmtTime, useApi } from "./hooks";

// ------------------------------------------------------------------ Dashboard
export function Dashboard({ go }: { go: (p: string) => void }) {
  const s = useApi<Status>("/api/status", 10000);
  const hw = useApi<HwReport>("/api/hardware");
  const d = s.data;
  const failingHw = hw.data?.checks.filter((c) => c.status === "fail").length ?? null;
  return (
    <>
      <ErrorLine error={s.error} />
      <div className="tiles">
        <Tile label="Сетевая политика в ядре" onClick={() => go("network")}
          value={d?.network_static ? (d.network_static.ok ? "совпадает" : `${d.network_static.differences} расхождений`) : "нет данных"}
          tone={d?.network_static ? (d.network_static.ok ? "pass" : "fail") : "muted"}
          sub={d?.network_static ? `проверено ${fmtTime(d.network_static.at)}` : ""} />
        <Tile label="Рабочие среды" onClick={() => go("workspaces")}
          value={d ? `${d.running} из ${d.workspaces} запущено` : "—"} tone="muted" sub="" />
        <Tile label="Журнал аудита" onClick={() => go("audit")}
          value={d ? (d.audit_chain.ok ? "цепочка цела" : `нарушена с #${d.audit_chain.first_bad_seq}`) : "—"}
          tone={d ? (d.audit_chain.ok ? "pass" : "fail") : "muted"} sub={d ? `${d.audit_chain.records} записей` : ""} />
        <Tile label="Оборудование" onClick={() => go("hardware")}
          value={failingHw === null ? "проверка…" : failingHw === 0 ? "критичных проблем нет" : `${failingHw} критичных проблем`}
          tone={failingHw === null ? "muted" : failingHw === 0 ? "pass" : "fail"} sub={hw.data ? `${hw.data.arch} · ${hw.data.cpus} CPU · ${hw.data.mem_total_mib} MiB` : ""} />
      </div>
      <Panel title="Последние активные проверки сетей">
        {d && Object.keys(d.probes).length === 0 && <Empty>Активных проверок ещё не было. Они запускаются автоматически при старте среды и смене политики.</Empty>}
        {d && Object.entries(d.probes).map(([ws, p]) => (
          <p key={ws}><Badge tone={p.ok ? "pass" : "fail"}>{p.ok ? "PASS" : "FAIL"}</Badge> <b>{ws}</b> <span className="muted">· {fmtTime(p.at)}</span></p>
        ))}
      </Panel>
      {hw.data && hw.data.unavailable.length > 0 && (
        <Panel title="Недоступные функции защиты на этом компьютере">
          <ul>{hw.data.unavailable.map((u, i) => <li key={i}>{u}</li>)}</ul>
        </Panel>
      )}
      <p className="muted small">STERILE OS {d?.version ?? ""} — экспериментальная сборка. Не является сертифицированной или абсолютно защищённой системой.</p>
    </>
  );
}

function Tile({ label, value, tone, sub, onClick }: { label: string; value: string; tone: "pass" | "fail" | "warn" | "muted"; sub: string; onClick: () => void }) {
  return (
    <button className={`tile tile-${tone}`} onClick={onClick}>
      <span className="tile-label">{label}</span>
      <span className="tile-value">{value}</span>
      <span className="tile-sub">{sub}</span>
    </button>
  );
}

// ------------------------------------------------------------------ Workspaces
export function Workspaces() {
  const ws = useApi<Workspace[]>("/api/workspaces", 8000);
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [created, setCreated] = useState<{ name: string; password: string } | null>(null);

  async function act(label: string, fn: () => Promise<unknown>) {
    setBusy(label); setErr(null);
    try { await fn(); } catch (e) { setErr((e as Error).message); } finally { setBusy(null); void ws.reload(); }
  }

  return (
    <>
      <CreateForm busy={!!busy} onCreate={(name, vcpus, memory_mib, disk_gib) => act(`create:${name}`, async () => {
        const r = await api<{ console_password: string }>("/api/workspaces", { method: "POST", body: JSON.stringify({ name, vcpus, memory_mib, disk_gib }) });
        setCreated({ name, password: r.console_password });
      })} />
      {created && (
        <div className="notice">
          <b>Среда «{created.name}» создана.</b> Пользователь консоли: <span className="mono">sterile</span>, пароль:{" "}
          <span className="mono secret">{created.password}</span>
          <br />Пароль показан один раз и нигде не сохраняется — запишите его в надёжное место.
          <button className="link" onClick={() => setCreated(null)}>Скрыть</button>
        </div>
      )}
      <ErrorLine error={err ?? ws.error} />
      {busy && <p className="muted">Выполняется: {busy}…</p>}
      {ws.data?.length === 0 && <Empty>Сред пока нет. Создайте первую — по умолчанию у неё нет доступа ни к сети, ни к хосту.</Empty>}
      {ws.data?.map((w) => <WorkspaceCard key={w.name} w={w} busy={!!busy} act={act} />)}
    </>
  );
}

function CreateForm({ busy, onCreate }: { busy: boolean; onCreate: (n: string, c: number, m: number, d: number) => void }) {
  const [name, setName] = useState("work");
  const [vcpus, setVcpus] = useState(2);
  const [mem, setMem] = useState(2048);
  const [disk, setDisk] = useState(20);
  return (
    <Panel title="Новая изолированная среда">
      <form className="row" onSubmit={(e) => { e.preventDefault(); onCreate(name, vcpus, mem, disk); }}>
        <label>Имя<input value={name} onChange={(e) => setName(e.target.value)} pattern="[a-z][a-z0-9\-]{0,23}" required /></label>
        <label>vCPU<input type="number" min={1} max={64} value={vcpus} onChange={(e) => setVcpus(+e.target.value)} /></label>
        <label>RAM, MiB<input type="number" min={512} step={256} value={mem} onChange={(e) => setMem(+e.target.value)} /></label>
        <label>Диск, GiB<input type="number" min={5} max={500} value={disk} onChange={(e) => setDisk(+e.target.value)} /></label>
        <button disabled={busy}>Создать</button>
      </form>
      <p className="muted small">Своя файловая система (overlay-диск), свой сетевой мост и подсеть, без доступа к файлам хоста, USB, камере, микрофону и другим средам.</p>
    </Panel>
  );
}

function WorkspaceCard({ w, busy, act }: { w: Workspace; busy: boolean; act: (l: string, f: () => Promise<unknown>) => Promise<void> }) {
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [verify, setVerify] = useState<{ static: StaticReport; probe: ProbeReport | null; probe_skipped_reason: string | null } | null>(null);
  const running = w.state.domain === "running";
  const base = `/api/workspaces/${encodeURIComponent(w.name)}`;
  return (
    <Panel
      title={w.name}
      actions={
        <>
          <Badge tone={running ? "pass" : "muted"}>{w.state.domain}</Badge>
          {!running && <button disabled={busy} onClick={() => act(`start:${w.name}`, () => api(`${base}/start`, { method: "POST" }))}>Запустить</button>}
          {running && <button disabled={busy} onClick={() => act(`stop:${w.name}`, () => api(`${base}/stop`, { method: "POST", body: JSON.stringify({ force: false }) }))}>Остановить</button>}
          {running && <button disabled={busy} onClick={() => act(`stop:${w.name}`, () => api(`${base}/stop`, { method: "POST", body: JSON.stringify({ force: true }) }))}>Выключить принудительно</button>}
          <button disabled={busy} onClick={() => act(`verify:${w.name}`, async () => setVerify(await api(`${base}/verify`, { method: "POST" })))}>Проверить сеть</button>
          {!confirmDelete
            ? <button className="danger" disabled={busy} onClick={() => setConfirmDelete(true)}>Удалить…</button>
            : <>
                <span className="warn-text">Диск, снимки и сеть будут удалены безвозвратно.</span>
                <button className="danger" disabled={busy} onClick={() => act(`delete:${w.name}`, () => api(base, { method: "DELETE" }))}>Удалить окончательно</button>
                <button onClick={() => setConfirmDelete(false)}>Отмена</button>
              </>}
        </>
      }
    >
      <dl className="facts">
        <dt>Ресурсы</dt><dd>{w.vcpus} vCPU · {w.memory_mib} MiB · диск {w.disk_gib} GiB</dd>
        <dt>Сеть</dt><dd className="mono">{w.bridge} · {w.subnet} · гость {w.guest_ip} · {w.state.network_active ? "активна" : "не активна"}</dd>
        <dt>Консоль</dt><dd className="mono">{w.console}</dd>
        <dt>Создана</dt><dd>{fmtTime(w.created_at)}</dd>
      </dl>
      <PolicyEditor w={w} busy={busy} act={act} />
      {verify && (
        <div className="sub">
          <h3>Результат проверки</h3>
          <StaticView r={verify.static} />
          {verify.probe ? <ProbeView r={verify.probe} /> : <p className="muted">Активная проверка не выполнена: {verify.probe_skipped_reason}</p>}
        </div>
      )}
      {!verify && w.last_probe && (
        <div className="sub"><h3>Последняя активная проверка</h3><ProbeView r={w.last_probe.report} at={w.last_probe.at} /></div>
      )}
    </Panel>
  );
}

const PRESETS: { label: string; rules: EgressRule[] }[] = [
  { label: "DNS через Quad9 (9.9.9.9)", rules: [
    { dest: "9.9.9.9/32", proto: "udp", port_from: 53, port_to: 53, note: "DNS" },
    { dest: "9.9.9.9/32", proto: "tcp", port_from: 53, port_to: 53, note: "DNS/TCP" },
  ] },
  { label: "HTTPS в интернет (без LAN)", rules: [{ dest: "0.0.0.0/0", proto: "tcp", port_from: 443, port_to: 443, note: "HTTPS" }] },
];

function PolicyEditor({ w, busy, act }: { w: Workspace; busy: boolean; act: (l: string, f: () => Promise<unknown>) => Promise<void> }) {
  const [rules, setRules] = useState<EgressRule[]>(w.policy.egress);
  const [draft, setDraft] = useState<EgressRule>({ dest: "", proto: "tcp", port_from: 443, port_to: 443, note: "" });
  const dirty = JSON.stringify(rules) !== JSON.stringify(w.policy.egress);
  const save = () => act(`policy:${w.name}`, () => api<unknown>(`/api/workspaces/${encodeURIComponent(w.name)}/policy`, { method: "PUT", body: JSON.stringify({ egress: rules } satisfies Policy) }));
  return (
    <div className="sub">
      <h3>Исходящий доступ <span className="muted small">(всё, что не перечислено, запрещено; LAN, хост, другие среды и 169.254.0.0/16 закрыты, если не указаны явно)</span></h3>
      {rules.length === 0 && <p className="muted">Правил нет — среда полностью отрезана от сети.</p>}
      {rules.length > 0 && (
        <table className="grid">
          <thead><tr><th>Назначение</th><th>Протокол</th><th>Порты</th><th>Заметка</th><th /></tr></thead>
          <tbody>
            {rules.map((r, i) => (
              <tr key={i}>
                <td className="mono">{r.dest}</td><td>{r.proto}</td>
                <td className="mono">{r.port_from === r.port_to ? r.port_from : `${r.port_from}-${r.port_to}`}</td>
                <td>{r.note}</td>
                <td><button className="link" onClick={() => setRules(rules.filter((_, j) => j !== i))}>убрать</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="row">
        <input className="mono" placeholder="203.0.113.0/24" value={draft.dest} onChange={(e) => setDraft({ ...draft, dest: e.target.value })} />
        <select value={draft.proto} onChange={(e) => setDraft({ ...draft, proto: e.target.value as "tcp" | "udp" })}><option>tcp</option><option>udp</option></select>
        <input type="number" min={1} max={65535} value={draft.port_from} onChange={(e) => setDraft({ ...draft, port_from: +e.target.value, port_to: Math.max(+e.target.value, draft.port_to) })} />
        <input type="number" min={1} max={65535} value={draft.port_to} onChange={(e) => setDraft({ ...draft, port_to: +e.target.value })} />
        <input placeholder="заметка" value={draft.note} onChange={(e) => setDraft({ ...draft, note: e.target.value })} />
        <button disabled={!draft.dest} onClick={() => { setRules([...rules, draft]); setDraft({ ...draft, dest: "", note: "" }); }}>Добавить</button>
        {PRESETS.map((p) => <button key={p.label} className="ghost" onClick={() => setRules([...rules, ...p.rules])}>+ {p.label}</button>)}
      </div>
      {dirty && <p><button disabled={busy} onClick={save}>Применить и проверить</button> <button className="ghost" onClick={() => setRules(w.policy.egress)}>Отменить изменения</button></p>}
    </div>
  );
}

// ------------------------------------------------------------------ Network
export function Network() {
  const n = useApi<{ static: StaticReport; ruleset: string }>("/api/network");
  const ws = useApi<Workspace[]>("/api/workspaces");
  return (
    <>
      <Panel title="Ruleset в ядре против ожидаемого" actions={<button onClick={() => void n.reload()}>Перепроверить</button>}>
        <ErrorLine error={n.error} />
        {n.data && <StaticView r={n.data.static} />}
        <p className="muted small">Ожидаемый ruleset загружается во временную таблицу, ядро приводит его к канонической форме, затем обе таблицы сравниваются поэлементно. Любое лишнее, пропавшее или изменённое правило — расхождение. Сторож перепроверяет каждые 10 с; при дрейфе приостанавливает среды, восстанавливает политику и сбрасывает conntrack (события пишутся в аудит). Активная проверка засчитывает «заблокировано» только после позитивного контроля пути зонда.</p>
      </Panel>
      <Panel title="Активные проверки по средам">
        {ws.data?.length === 0 && <Empty>Нет сред.</Empty>}
        {ws.data?.map((w) => (
          <div key={w.name} className="sub">
            <h3>{w.name}</h3>
            {w.last_probe ? <ProbeView r={w.last_probe.report} at={w.last_probe.at} /> : <p className="muted">Ещё не проверялась (сеть среды не активна).</p>}
          </div>
        ))}
      </Panel>
      <Panel title="Применённая конфигурация nftables (inet sterile)">
        <pre className="code">{n.data?.ruleset ?? ""}</pre>
      </Panel>
    </>
  );
}

// ------------------------------------------------------------------ Crypto
export function Cryptography() {
  const c = useApi<CryptoReport>("/api/crypto");
  return (
    <Panel title="Возможности системной криптобиблиотеки">
      <ErrorLine error={c.error} />
      {c.data && (
        <>
          <p>
            <Badge tone={c.data.meets_minimum ? "pass" : "fail"}>{c.data.meets_minimum ? "OpenSSL ≥ 3.5" : "OpenSSL < 3.5"}</Badge>{" "}
            <span className="mono">{c.data.openssl_version ?? "openssl не найден"}</span>
          </p>
          <table className="grid">
            <thead><tr><th>Алгоритм</th><th>Назначение</th><th>Заявлен библиотекой</th><th>Самотест (генерация ключа)</th></tr></thead>
            <tbody>
              {c.data.algorithms.map((a) => (
                <tr key={a.name}>
                  <td className="mono">{a.name}</td><td>{a.role}</td>
                  <td><Badge tone={a.listed ? "pass" : "fail"}>{a.listed ? "да" : "нет"}</Badge></td>
                  <td>{a.self_test === null ? <span className="muted">—</span> : <Badge tone={a.self_test ? "pass" : "fail"}>{a.self_test ? "успешно" : "ошибка"}</Badge>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted small">{c.data.note}</p>
        </>
      )}
    </Panel>
  );
}

// ------------------------------------------------------------------ Hardware
export function Hardware() {
  const h = useApi<HwReport>("/api/hardware");
  return (
    <Panel title="Аппаратная и системная диагностика" actions={<button onClick={() => void h.reload()}>Повторить</button>}>
      <ErrorLine error={h.error} />
      {h.data && (
        <table className="grid">
          <thead><tr><th>Компонент</th><th>Состояние</th><th>Подробности</th><th>От чего зависит</th></tr></thead>
          <tbody>
            {h.data.checks.map((c) => (
              <tr key={c.id}>
                <td>{c.title}</td>
                <td><Badge tone={hwTone(c.status)}>{c.status.toUpperCase()}</Badge></td>
                <td className="small">{c.detail}</td>
                <td className="small muted">{c.protects}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Panel>
  );
}

// ------------------------------------------------------------------ Audit
export function Audit() {
  const ev = useApi<AuditEvent[]>("/api/audit?limit=300", 15000);
  const chain = useApi<Status["audit_chain"]>("/api/audit/verify", 15000);
  return (
    <>
      <Panel title="Целостность журнала" actions={<button onClick={() => { void chain.reload(); void ev.reload(); }}>Проверить цепочку</button>}>
        {chain.data && (
          <p>
            <Badge tone={chain.data.ok ? "pass" : "fail"}>{chain.data.ok ? "ЦЕПОЧКА ЦЕЛА" : `НАРУШЕНА С ЗАПИСИ #${chain.data.first_bad_seq}`}</Badge>{" "}
            {chain.data.records} записей · вершина <span className="mono small">{chain.data.head.slice(0, 16)}…</span>
          </p>
        )}
        <p className="muted small">Каждая запись содержит SHA-256 от предыдущей; изменение, удаление или перестановка любой записи обнаруживается. Копия событий пишется в системный журнал (journalctl -u sterile-core).</p>
      </Panel>
      <Panel title="События">
        <ErrorLine error={ev.error} />
        <table className="grid">
          <thead><tr><th>#</th><th>Время</th><th>Источник</th><th>Событие</th><th>Подробности</th></tr></thead>
          <tbody>
            {ev.data?.map((e) => (
              <tr key={e.seq} className={/fail|refused|drift|mismatch/.test(e.kind) ? "row-alert" : ""}>
                <td>{e.seq}</td><td className="small">{fmtTime(e.ts)}</td><td>{e.actor}</td>
                <td className="mono">{e.kind}</td><td className="mono small detail">{JSON.stringify(e.detail)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
    </>
  );
}

// ------------------------------------------------------------------ Not yet implemented
export function Planned({ title, what }: { title: string; what: string[] }) {
  return (
    <Panel title={title}>
      <p><Badge tone="muted">НЕ РЕАЛИЗОВАНО В v0.1-M1</Badge></p>
      <p>Раздел зарезервирован. Здесь не показываются никакие индикаторы защиты, пока функция не реализована и не проверена.</p>
      <p className="muted">Запланировано:</p>
      <ul>{what.map((w) => <li key={w}>{w}</li>)}</ul>
    </Panel>
  );
}
