import type { ReactNode } from "react";
import type { Check, HwStatus, ProbeReport, StaticReport, Verdict } from "./api";
import { fmtTime } from "./hooks";

type Tone = "pass" | "fail" | "warn" | "muted";

export function Badge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

export const verdictTone = (v: Verdict): Tone =>
  v === "pass" ? "pass" : v === "fail" ? "fail" : v === "inconclusive" ? "warn" : "muted";
export const verdictLabel: Record<Verdict, string> = {
  pass: "PASS", fail: "FAIL", inconclusive: "НЕ ОПРЕДЕЛЕНО", skipped: "ПРОПУЩЕНО",
};
export const hwTone = (s: HwStatus): Tone => (s === "ok" ? "pass" : s === "fail" ? "fail" : s === "warn" ? "warn" : "muted");

export function Panel({ title, actions, children }: { title: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="panel">
      <header className="panel-head">
        <h2>{title}</h2>
        {actions && <div className="panel-actions">{actions}</div>}
      </header>
      <div className="panel-body">{children}</div>
    </section>
  );
}

export function ErrorLine({ error }: { error: string | null }) {
  if (!error) return null;
  return <p className="error">Ошибка: {error}</p>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}

export function StaticView({ r }: { r: StaticReport }) {
  return (
    <div>
      <p>
        <Badge tone={r.ok ? "pass" : "fail"}>{r.ok ? "СОВПАДАЕТ" : "РАСХОЖДЕНИЕ"}</Badge>{" "}
        Ruleset в ядре: {r.table_present ? `${r.live_items} элементов` : "таблица отсутствует"}, ожидалось {r.expected_items}.
        {" "}IP forwarding: {r.ip_forward === null ? "не прочитан" : r.ip_forward ? "включён" : "выключен"}.
      </p>
      {r.differences.length > 0 && (
        <ul className="diff">{r.differences.map((d, i) => <li key={i} className="mono">{d}</li>)}</ul>
      )}
      {r.warnings?.length > 0 && (
        <div className="small">
          <p className="warn-text">Хуки вне таблицы STERILE, видящие трафик сред (netdev-хуки на устройствах сред блокируют запуск VM; таблицы bridge создаёт nwfilter libvirt):</p>
          <ul>{r.warnings.map((w, i) => <li key={i} className="mono">{w}</li>)}</ul>
        </div>
      )}
      {r.drop_counters.length > 0 && (
        <p className="muted small">
          Отброшено пакетов: {r.drop_counters.map(([c, n]) => `${c}=${n}`).join(" · ")}
        </p>
      )}
    </div>
  );
}

export function ProbeView({ r, at }: { r: ProbeReport; at?: string }) {
  return (
    <div>
      <p>
        <Badge tone={r.ok ? "pass" : "fail"}>{r.ok ? "ПОЛИТИКА СОБЛЮДАЕТСЯ" : "ЕСТЬ НАРУШЕНИЯ"}</Badge>{" "}
        <span className="muted small">активная проверка {at ? fmtTime(at) : ""} · {r.duration_ms} мс</span>
      </p>
      <table className="grid">
        <thead><tr><th>Проверка</th><th>Цель</th><th>Ожидание</th><th>Результат</th><th>Наблюдение</th></tr></thead>
        <tbody>
          {r.checks.map((c: Check, i) => (
            <tr key={i}>
              <td>{c.name}</td>
              <td className="mono">{c.target}</td>
              <td>{c.expect === "blocked" ? "заблокировано" : c.expect === "control" ? "контроль пути" : "разрешено"}</td>
              <td><Badge tone={verdictTone(c.verdict)}>{verdictLabel[c.verdict]}</Badge></td>
              <td className="mono small">{c.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
