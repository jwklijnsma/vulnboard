import { SEV, type Summary } from "../types";
import { SEV_LABEL, fmtNum, href, sum } from "../util";
import { Card, Legend, Num, SevBadge, Stack, useTip } from "./Common";
import { TrendChart } from "./TrendChart";

export function Overview({ s }: { s: Summary }) {
  const t = s.totals;
  const tip = useTip();
  const sla = sum(t.sla_breaches);
  const mttr = t.mttr_days_30d.CRITICAL;
  const tiles: [React.ReactNode, React.ReactNode, React.ReactNode][] = [
    ["Apps", fmtNum(t.apps), `${fmtNum(t.images)} images`],
    ["Base images", fmtNum(t.base_images), `${fmtNum(t.unique_cves)} distinct CVEs`],
    [<><SevBadge sev="CRITICAL" /> fixable</>, fmtNum(t.fixable.CRITICAL), `${fmtNum(t.open.CRITICAL)} open in total`],
    [<><SevBadge sev="HIGH" /> fixable</>, fmtNum(t.fixable.HIGH), `${fmtNum(t.open.HIGH)} open in total`],
    ["SLA breaches", fmtNum(sla), sla ? <span className="warn-text">▲ {t.sla_breaches.CRITICAL} critical, {t.sla_breaches.HIGH} high</span> : <span className="ok-text">✓ none</span>],
    ["MTTR critical", mttr == null ? "–" : `${mttr} d`, `SLA ${s.sla_days.CRITICAL} d · ${t.resolved_30d.CRITICAL} fixed in 30 d`],
  ];
  const top = s.base_images.slice(0, 6);
  const maxB = Math.max(1, ...top.map((b) => sum(b.unique_cves)));
  return (
    <>
      <div className="tiles">
        {tiles.map(([l, v, sub], i) => (
          <div className="tile" key={i}>
            <div className="label">{l}</div>
            <div className="value">{v}</div>
            <div className="sub">{sub}</div>
          </div>
        ))}
      </div>
      <div className="grid2">
        <Card title="Open findings over time" hint="Findings = app × CVE × package.">
          <Legend />
          <TrendChart points={s.trend} />
        </Card>
        <Card title="Remediation, last 30 days" hint="MTTR counts from when a fix became available to when the finding disappeared. The SLA applies to fixable findings only.">
          <table className="data">
            <thead>
              <tr><th>Severity</th><th className="num">SLA</th><th className="num">Breaches</th><th className="num">Fixed</th><th className="num">MTTR</th><th className="num">vs SLA</th></tr>
            </thead>
            <tbody>
              {SEV.map((sev) => {
                const m = t.mttr_days_30d[sev];
                const slaD = s.sla_days[sev];
                return (
                  <tr key={sev}>
                    <td><SevBadge sev={sev} /></td>
                    <td className="num">{slaD} d</td>
                    <td className="num"><Num n={t.sla_breaches[sev]} warn /></td>
                    <td className="num"><Num n={t.resolved_30d[sev]} /></td>
                    <td className="num">{m == null ? "–" : `${m} d`}</td>
                    <td className="num">{m == null ? "" : m <= slaD ? <span className="ok-text">✓ within</span> : <span className="warn-text">▲ over</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </Card>
      </div>
      <Card title="Where a base image bump pays off most" hint={<>Upgrade impact = weighted fixable OS-layer CVEs × apps on that base. <a href={href({ page: "bases" })}>All base images</a></>}>
        <table className="data">
          <thead>
            <tr><th>Base image</th><th className="num">Apps</th><th>Distinct OS-layer CVEs</th><th className="num">Fixable C+H</th><th className="num">Upgrade impact</th></tr>
          </thead>
          <tbody>
            {top.map((b) => (
              <tr key={b.name} className="link" onClick={() => (location.hash = href({ page: "base", name: b.name }))}>
                <td className="mono">{b.name}</td>
                <td className="num">{b.app_count}</td>
                <td><Stack counts={b.unique_cves} max={maxB} label={b.name} tip={tip} /></td>
                <td className="num"><Num n={b.fixable_cves.CRITICAL + b.fixable_cves.HIGH} /></td>
                <td className="num"><b>{fmtNum(b.impact)}</b></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      {s.scan.errors.length > 0 && (
        <Card title={`Scan errors (${s.scan.errors.length})`} hint="These images keep their last known findings; a failed scan never counts as a fix.">
          <div className="errors">
            {s.scan.errors.slice(0, 30).map((e, i) => (
              <div key={i}><span className="mono">{e.image}</span>: {e.error}</div>
            ))}
          </div>
        </Card>
      )}
      {tip.el}
      <p className="muted" style={{ fontSize: 12 }}>Severity colours: {SEV.map((x) => SEV_LABEL[x]).join(", ")}. Prometheus metrics on <a href="/metrics">/metrics</a>.</p>
    </>
  );
}
