import { useEffect, useState } from "react";
import { api, enc } from "../api";
import type { Advice, Plan, Status } from "../types";
import { ago } from "../util";
import { Card, Prio } from "./Common";

export function QuickPlan({ plan }: { plan: Plan }) {
  return (
    <Card title="Quick plan" right={<Prio p={plan.priority} />} hint="Straight from the scan data, no model involved.">
      <div className="plan">
        <ol>
          {plan.steps.map((s, i) => (
            <li key={i}>{s}</li>
          ))}
        </ol>
        {plan.upgrades.length > 0 && (
          <>
            <h4>Packages with a fix</h4>
            <div className="scroll" style={{ maxHeight: 260 }}>
              <table className="data">
                <thead>
                  <tr><th>Package</th><th>Fixed in</th><th className="num">CVEs</th></tr>
                </thead>
                <tbody>
                  {plan.upgrades.map((u) => (
                    <tr key={u.pkg}>
                      <td className="mono">{u.pkg}</td>
                      <td className="mono wrap">{u.fixed.join(", ")}</td>
                      <td className="num">{u.cves}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
        {plan.sla_note && <p className="muted">{plan.sla_note}</p>}
      </div>
    </Card>
  );
}

/** Advice from the local Ollama model: ask, wait (polled), show. */
export function AdvicePanel({ kind, target, initial, status }: { kind: "base" | "app"; target: string; initial: Advice | null; status: Status | null }) {
  const [adv, setAdv] = useState<Advice | null>(initial);
  const [err, setErr] = useState("");
  useEffect(() => setAdv(initial), [initial, target]);
  const busy = adv && (adv.status === "queued" || adv.status === "running");
  useEffect(() => {
    if (!busy) return;
    const t = setInterval(async () => {
      try {
        const r = await api<{ advice: Advice | null }>(`advice?kind=${kind}&target=${enc(target)}`);
        setAdv(r.advice);
      } catch {
        /* next tick */
      }
    }, 2000);
    return () => clearInterval(t);
  }, [busy, kind, target]);

  async function ask() {
    setErr("");
    try {
      await api("advise", { method: "POST", body: { kind, target } });
      const r = await api<{ advice: Advice | null }>(`advice?kind=${kind}&target=${enc(target)}`);
      setAdv(r.advice);
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  const ollamaOk = !!status?.ollama;
  const r = adv?.result;
  return (
    <Card
      title="Advice from Ollama"
      right={
        <button className="btn small primary" onClick={ask} disabled={!!busy || !ollamaOk} title={ollamaOk ? `Ask ${status?.model}` : status?.ollama_error}>
          {busy ? (adv?.status === "queued" ? "Queued…" : "Thinking…") : adv ? "Ask again" : "Ask " + (status?.model ?? "the model")}
        </button>
      }
      hint={ollamaOk ? `Runs on ${status?.ollama_host}; nothing leaves your network.` : `Ollama is not reachable (${status?.ollama_error || status?.ollama_host}); the quick plan still works.`}
    >
      <div className="advice">
        {err && <p className="errors">{err}</p>}
        {!adv && <p className="muted">No advice yet for this {kind === "base" ? "base image" : "app"}.</p>}
        {adv?.status === "failed" && <p className="errors">Failed: {adv.error}</p>}
        {r && (
          <>
            <p>
              <Prio p={r.priority} /> <span className="muted">{adv!.model} · {ago(adv!.finished || adv!.created)}</span>
            </p>
            <p>{r.summary}</p>
            {r.recommended_base && (
              <p>
                Recommended base: <code>{r.recommended_base}</code>
              </p>
            )}
            <ol>
              {r.steps.map((s, i) => (
                <li key={i}>
                  <b>{s.title}</b>
                  <br />
                  {s.detail}
                </li>
              ))}
            </ol>
            {r.dockerfile && (
              <>
                <h4>Dockerfile</h4>
                <pre>{r.dockerfile.trim()}</pre>
              </>
            )}
            {r.risks && r.risks.length > 0 && (
              <>
                <h4>Watch out for</h4>
                <ul>{r.risks.map((x, i) => <li key={i}>{x}</li>)}</ul>
              </>
            )}
          </>
        )}
      </div>
    </Card>
  );
}
