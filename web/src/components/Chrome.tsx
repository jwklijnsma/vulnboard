import { useState } from "react";
import type { Status, Summary } from "../types";
import { ago, fmtNum, href, sum, type Route } from "../util";
import { SEV } from "../types";

export function TopBar({ st, onRescan }: { st: Status | null; onRescan: () => void }) {
  return (
    <header className="topbar">
      <div className="brand">
        <img src="/favicon.svg" alt="" /> vulnboard <small>{st ? "v" + st.version : ""}</small>
      </div>
      <div className="status-pills">
        {st && (
          <>
            <span className="pill" title={st.source === "demo" ? "synthetic data" : `every ${Math.round(st.scan_interval / 3600)} h`}>
              <span className={"dot " + (st.running ? "run" : st.errors ? "warn" : st.ready ? "ok" : "warn")} />
              {st.running ? "Scanning…" : st.ready ? `Scanned ${ago(st.last_run)}` : "First scan running"}
              {st.source === "demo" && " (demo)"}
            </span>
            <span className="pill" title={st.trivy_server ? `server mode: ${st.trivy_server}` : "standalone"}>
              <span className={"dot " + (st.trivy ? "ok" : "bad")} />
              {st.trivy === "demo" ? "Trivy: demo" : st.trivy ? `Trivy ${st.trivy}` : "Trivy missing"}
            </span>
            <span className="pill" title={st.ollama_error || st.ollama_host}>
              <span className={"dot " + (st.ollama ? "ok" : "bad")} />
              {st.ollama ? `Ollama ${st.ollama} · ${st.model}` : "Ollama unreachable"}
            </span>
            {st.advice_queue.length > 0 && (
              <span className="pill"><span className="dot run" />Advice: {st.advice_queue.length} in queue</span>
            )}
          </>
        )}
        <button className="btn small" onClick={onRescan} disabled={!st || st.running || st.source === "demo"} title="Start a scan cycle now">
          Rescan
        </button>
      </div>
    </header>
  );
}

function sevbar(counts: Record<string, number>) {
  const t = SEV.reduce((a, s) => a + (counts[s] || 0), 0);
  if (!t) return null;
  return (
    <div className="sevbar">
      {SEV.filter((s) => counts[s]).map((s) => (
        <span key={s} style={{ width: `${(100 * counts[s]) / t}%`, background: `var(--sev-${s.toLowerCase()})` }} />
      ))}
    </div>
  );
}

export function Sidebar({ s, route }: { s: Summary | null; route: Route }) {
  const [q, setQ] = useState("");
  const nav: [Route, string, number | undefined][] = [
    [{ page: "overview" }, "Overview", undefined],
    [{ page: "bases" }, "Base images", s?.totals.base_images],
    [{ page: "apps" }, "Apps", s?.totals.apps],
    [{ page: "cves" }, "CVEs", s?.totals.unique_cves],
  ];
  const cur = (r: Route) =>
    r.page === route.page || (r.page === "bases" && route.page === "base") || (r.page === "apps" && route.page === "app");
  const bases = (s?.base_images ?? []).filter((b) => !q || b.name.toLowerCase().includes(q.toLowerCase()));
  return (
    <aside className="sidebar">
      <ul className="nav">
        {nav.map(([r, label, n]) => (
          <li key={label}>
            <a href={href(r)} aria-current={cur(r) ? "page" : undefined}>
              {label} {n !== undefined && <span className="count">{fmtNum(n)}</span>}
            </a>
          </li>
        ))}
      </ul>
      <h2>Base images</h2>
      <input className="search" placeholder="Filter…" value={q} onChange={(e) => setQ(e.target.value)} />
      <ul className="repo-list">
        {bases.map((b) => (
          <li key={b.name}>
            <a href={href({ page: "base", name: b.name })} aria-current={route.page === "base" && route.name === b.name ? "true" : undefined}>
              <div className="repo-name mono" style={{ fontSize: 12.5 }}>{b.name}</div>
              <div className="repo-meta">
                {b.app_count} apps · {sum(b.fixable_cves)} fixable
              </div>
              {sevbar(b.unique_cves)}
            </a>
          </li>
        ))}
      </ul>
    </aside>
  );
}
