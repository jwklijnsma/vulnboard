import { useState } from "react";
import type { Summary } from "../types";
import { cveUrl, href } from "../util";
import { Card, SevBadge } from "./Common";

export function CvesPage({ s }: { s: Summary }) {
  const [q, setQ] = useState("");
  const [layer, setLayer] = useState("");
  const list = s.top_cves.filter((c) => (!layer || c.layer === layer) &&
    (!q || `${c.cve} ${c.pkgs.join(" ")}`.toLowerCase().includes(q.toLowerCase())));
  return (
    <>
      <div className="page-head">
        <div>
          <h1>Most widespread CVEs</h1>
          <div className="sub">Sorted by severity, then by the number of affected apps.</div>
        </div>
      </div>
      <Card title={`${list.length} CVEs`}>
        <div className="filters">
          <input placeholder="Filter CVE or package…" value={q} onChange={(e) => setQ(e.target.value)} />
          <select value={layer} onChange={(e) => setLayer(e.target.value)}>
            <option value="">Both layers</option>
            <option value="base">Base (OS)</option>
            <option value="app">App (dependencies)</option>
          </select>
        </div>
        <div className="scroll">
          <table className="data">
            <thead>
              <tr><th>CVE</th><th>Severity</th><th className="num">Apps</th><th>Layer</th><th>Package(s)</th><th>Fixed in</th><th className="num">First seen</th><th>Apps affected</th></tr>
            </thead>
            <tbody>
              {list.map((c) => (
                <tr key={c.cve}>
                  <td><a href={cveUrl(c.cve)} target="_blank" rel="noopener noreferrer">{c.cve}</a></td>
                  <td><SevBadge sev={c.severity} /></td>
                  <td className="num"><b>{c.app_count}</b></td>
                  <td>{c.layer}</td>
                  <td className="mono wrap">{c.pkgs.join(", ")}</td>
                  <td className="mono">{c.fixed || <span className="zero">no fix</span>}</td>
                  <td className="num">{c.age_days} d ago</td>
                  <td className="wrap">
                    <div className="chips">
                      {c.apps.slice(0, 6).map((a) => <a key={a} className="chip" href={href({ page: "app", key: a })}>{a}</a>)}
                      {c.apps.length > 6 && <span className="muted">+{c.apps.length - 6}</span>}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}
