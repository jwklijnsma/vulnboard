import { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import { SEV, type App, type AppDetail, type Status, type Summary } from "../types";
import { cveUrl, fmtNum, href, matches, sum, total } from "../util";
import { AdvicePanel, QuickPlan } from "./Advice";
import { Card, Legend, Num, SevBadge, Stack, useTip } from "./Common";

type Col = { k: string; label: string; num?: boolean; v: (a: App) => number | string };
const COLS: Col[] = [
  { k: "app", label: "App", v: (a) => a.app },
  { k: "namespace", label: "Namespace", v: (a) => a.namespace },
  { k: "team", label: "Team", v: (a) => a.team },
  { k: "base", label: "Base image", v: (a) => a.base_images.join(", ") },
  { k: "open", label: "Open (base + app)", v: (a) => sum(total(a)) },
  { k: "crit", label: "Crit", num: true, v: (a) => total(a).CRITICAL },
  { k: "high", label: "High", num: true, v: (a) => total(a).HIGH },
  { k: "fix", label: "Fixable", num: true, v: (a) => sum(a.fixable) },
  { k: "sla", label: "SLA ▲", num: true, v: (a) => sum(a.sla_breaches) },
  { k: "age", label: "Oldest fixable C/H", num: true, v: (a) => Math.max(a.oldest_fixable_days.CRITICAL, a.oldest_fixable_days.HIGH) },
  { k: "risk", label: "Risk", num: true, v: (a) => a.risk },
];

export function AppsPage({ s, initialQuery }: { s: Summary; initialQuery?: string }) {
  const [q, setQ] = useState(initialQuery ?? "");
  const [team, setTeam] = useState("");
  const [only, setOnly] = useState("");
  const [sort, setSort] = useState({ k: "risk", d: -1 });
  const tip = useTip();
  const teams = useMemo(() => [...new Set(s.apps.map((a) => a.team).filter(Boolean))].sort(), [s.apps]);
  const max = Math.max(1, ...s.apps.map((a) => sum(total(a))));
  const col = COLS.find((c) => c.k === sort.k)!;
  const list = s.apps
    .filter((a) => matches(a, q) && (!team || a.team === team) &&
      (!only || (only === "sla" && sum(a.sla_breaches) > 0) || (only === "crit" && total(a).CRITICAL > 0) || (only === "err" && a.scan_error)))
    .sort((x, y) => {
      const a = col.v(x), b = col.v(y);
      return (a > b ? 1 : a < b ? -1 : 0) * sort.d;
    });
  return (
    <>
      <div className="page-head">
        <div>
          <h1>Apps</h1>
          <div className="sub">Counts split into <b>base</b> (OS packages, fixed by bumping the base image) and <b>app</b> (dependencies, fixed by the team).</div>
        </div>
      </div>
      <Card title={`${list.length} of ${s.apps.length} apps`}>
        <div className="filters">
          <input placeholder="Filter app, namespace, team, base image…" size={34} value={q} onChange={(e) => setQ(e.target.value)} />
          <select value={team} onChange={(e) => setTeam(e.target.value)}>
            <option value="">All teams</option>
            {teams.map((t) => <option key={t}>{t}</option>)}
          </select>
          <select value={only} onChange={(e) => setOnly(e.target.value)}>
            <option value="">All apps</option>
            <option value="sla">With SLA breaches</option>
            <option value="crit">With critical</option>
            <option value="err">Scan errors</option>
          </select>
        </div>
        <Legend />
        <div className="scroll">
          <table className="data">
            <thead>
              <tr>
                {COLS.map((c) => (
                  <th key={c.k} className={"sortable" + (c.num ? " num" : "")} onClick={() => setSort({ k: c.k, d: sort.k === c.k ? -sort.d : -1 })}>
                    {c.label}{sort.k === c.k ? (sort.d > 0 ? " ↑" : " ↓") : ""}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {list.map((a) => {
                const t = total(a);
                const age = COLS[9].v(a) as number;
                return (
                  <tr key={a.key} className="link" onClick={() => (location.hash = href({ page: "app", key: a.key }))}>
                    <td><b>{a.app}</b>{a.scan_error && <span className="warn-text" title="scan error"> ⚠</span>}</td>
                    <td>{a.namespace}</td>
                    <td>{a.team || <span className="zero">–</span>}</td>
                    <td className="mono">{a.base_images.join(", ")}</td>
                    <td><Stack counts={t} max={max} label={`${a.app} · base ${sum(a.base)} / app ${sum(a.app_layer)}`} tip={tip} /></td>
                    <td className="num"><Num n={t.CRITICAL} /></td>
                    <td className="num"><Num n={t.HIGH} /></td>
                    <td className="num"><Num n={sum(a.fixable)} /></td>
                    <td className="num"><Num n={sum(a.sla_breaches)} warn /></td>
                    <td className="num">{age ? `${age} d` : <span className="zero">–</span>}</td>
                    <td className="num"><b>{a.risk}</b></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
      {tip.el}
    </>
  );
}

export function AppPage({ appKey, status, sla }: { appKey: string; status: Status | null; sla: Record<string, number> }) {
  const [d, setD] = useState<AppDetail | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    setD(null);
    setErr("");
    api<AppDetail>("apps/" + appKey.split("/").map(encodeURIComponent).join("/")).then(setD, (e) => setErr(e.message));
  }, [appKey]);
  if (err) return <p className="errors">{err}</p>;
  if (!d) return <p className="muted">Loading…</p>;
  const a = d.app;
  const now = Date.now() / 1000;
  return (
    <>
      <div className="page-head">
        <div>
          <h1>{a.app}</h1>
          <div className="sub">
            <span>{a.namespace}</span>
            {a.team && <span>team {a.team}</span>}
            <span>risk <b>{a.risk}</b></span>
            {a.base_images.map((b) => (
              <a key={b} className="chip" href={href({ page: "base", name: b })}>{b}</a>
            ))}
          </div>
          <div className="sub mono">{a.images.join("  ")}</div>
        </div>
      </div>
      <div className="tiles">
        {SEV.map((s) => (
          <div className="tile" key={s}>
            <div className="label"><SevBadge sev={s} /></div>
            <div className="value">{fmtNum(a.base[s] + a.app_layer[s])}</div>
            <div className="sub">base {a.base[s]} · app {a.app_layer[s]} · {a.sla_breaches[s] ? <span className="warn-text">{a.sla_breaches[s]} past SLA</span> : `${a.fixable[s]} fixable`}</div>
          </div>
        ))}
      </div>
      <div className="grid2">
        <QuickPlan plan={d.plan} />
        <AdvicePanel kind="app" target={a.key} initial={d.advice} status={status} />
      </div>
      <Card title={`Open findings (${d.findings.length})`}>
        <div className="scroll">
          <table className="data">
            <thead>
              <tr><th>Severity</th><th>CVE</th><th>Package</th><th>Layer</th><th>Fixed in</th><th className="num">Age</th><th className="num">SLA</th></tr>
            </thead>
            <tbody>
              {d.findings.map((f) => {
                const age = (now - (f.fix_since || f.first_seen || now)) / 86400;
                const limit = sla[f.severity];
                const over = f.fixed && limit !== undefined && age > limit;
                return (
                  <tr key={f.cve + f.pkg}>
                    <td><SevBadge sev={f.severity} /></td>
                    <td><a href={cveUrl(f.cve)} target="_blank" rel="noopener noreferrer">{f.cve}</a></td>
                    <td className="mono">{f.pkg}</td>
                    <td>{f.layer}</td>
                    <td className="mono">{f.fixed || <span className="zero">no fix</span>}</td>
                    <td className="num">{age.toFixed(0)} d</td>
                    <td className="num">{!f.fixed ? "–" : over ? <span className="warn-text">▲ {(age - limit).toFixed(0)} d over</span> : <span className="ok-text">✓</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}
