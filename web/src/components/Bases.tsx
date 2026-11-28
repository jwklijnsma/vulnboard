import { useEffect, useState } from "react";
import { api, enc } from "../api";
import type { BaseDetail, Status, Summary } from "../types";
import { cveUrl, fmtNum, href, sum } from "../util";
import { AdvicePanel, QuickPlan } from "./Advice";
import { Card, Legend, Num, SevBadge, Stack, useTip } from "./Common";

export function BasesPage({ s }: { s: Summary }) {
  const tip = useTip();
  const max = Math.max(1, ...s.base_images.map((b) => sum(b.unique_cves)));
  return (
    <>
      <div className="page-head">
        <div>
          <h1>Base images</h1>
          <div className="sub">Distinct CVEs in the OS layer of each base image, sorted by upgrade impact.</div>
        </div>
      </div>
      <Card title={`${s.base_images.length} base images`} hint="Upgrade impact = weighted fixable OS-layer CVEs × apps on that base: bumping the top row clears the most risk.">
        <Legend />
        <div className="scroll">
          <table className="data">
            <thead>
              <tr><th>Base image</th><th>OS</th><th className="num">Apps</th><th>Distinct CVEs</th><th className="num">Critical</th><th className="num">High</th><th className="num">Fixable C+H</th><th className="num">Upgrade impact</th></tr>
            </thead>
            <tbody>
              {s.base_images.map((b) => (
                <tr key={b.name} className="link" onClick={() => (location.hash = href({ page: "base", name: b.name }))}>
                  <td className="mono">{b.name}</td>
                  <td className="muted">{b.os}</td>
                  <td className="num">{b.app_count}</td>
                  <td><Stack counts={b.unique_cves} max={max} label={b.name} tip={tip} /></td>
                  <td className="num"><Num n={b.unique_cves.CRITICAL} /></td>
                  <td className="num"><Num n={b.unique_cves.HIGH} /></td>
                  <td className="num"><Num n={b.fixable_cves.CRITICAL + b.fixable_cves.HIGH} /></td>
                  <td className="num"><b>{fmtNum(b.impact)}</b></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
      {tip.el}
    </>
  );
}

export function BasePage({ name, status }: { name: string; status: Status | null }) {
  const [d, setD] = useState<BaseDetail | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    setD(null);
    setErr("");
    api<BaseDetail>("base/" + enc(name)).then(setD, (e) => setErr(e.message));
  }, [name]);
  if (err) return <p className="errors">{err}</p>;
  if (!d) return <p className="muted">Loading…</p>;
  const b = d.base;
  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="mono">{d.name}</h1>
          <div className="sub">
            <span>{d.os}</span>
            <span>{b.app_count} apps</span>
            <span>{d.images.length} images</span>
            <span>upgrade impact <b>{fmtNum(b.impact)}</b></span>
          </div>
        </div>
      </div>
      <div className="tiles">
        {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const).map((s) => (
          <div className="tile" key={s}>
            <div className="label"><SevBadge sev={s} /></div>
            <div className="value">{fmtNum(b.unique_cves[s])}</div>
            <div className="sub">{fmtNum(b.fixable_cves[s])} fixable</div>
          </div>
        ))}
      </div>
      <div className="grid2">
        <QuickPlan plan={d.plan} />
        <AdvicePanel kind="base" target={d.name} initial={d.advice} status={status} />
      </div>
      <Card title={`OS-layer findings (${d.findings.length})`}>
        <div className="scroll">
          <table className="data">
            <thead>
              <tr><th>Severity</th><th>CVE</th><th>Package</th><th>Installed</th><th>Fixed in</th><th className="num">Apps</th></tr>
            </thead>
            <tbody>
              {d.findings.map((f) => (
                <tr key={f.cve + f.pkg}>
                  <td><SevBadge sev={f.severity} /></td>
                  <td><a href={cveUrl(f.cve)} target="_blank" rel="noopener noreferrer">{f.cve}</a></td>
                  <td className="mono">{f.pkg}</td>
                  <td className="mono">{Array.isArray(f.installed) ? f.installed.join(", ") : f.installed}</td>
                  <td className="mono">{f.fixed || <span className="zero">no fix</span>}</td>
                  <td className="num">{f.apps}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
      <Card title={`Apps on this base (${d.apps.length})`}>
        <div className="chips">
          {d.apps.map((a) => (
            <a key={a} className="chip" href={href({ page: "app", key: a })}>{a}</a>
          ))}
        </div>
      </Card>
    </>
  );
}
