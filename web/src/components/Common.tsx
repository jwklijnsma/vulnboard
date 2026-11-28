import { useState, type ReactNode } from "react";
import { SEV, type SevCounts } from "../types";
import { SEV_LABEL, fmtNum, sum } from "../util";

export function SevBadge({ sev }: { sev: string }) {
  return <span className={"sev sev-" + sev.toLowerCase()}>{SEV_LABEL[sev] ?? sev}</span>;
}

export function Legend() {
  return (
    <div className="legend">
      {SEV.map((s) => (
        <SevBadge key={s} sev={s} />
      ))}
    </div>
  );
}

export function Num({ n, warn }: { n: number | null | undefined; warn?: boolean }) {
  if (!n) return <span className="zero">0</span>;
  return <span className={warn ? "warn-text" : undefined}>{fmtNum(n)}</span>;
}

export function Card({ title, hint, right, children }: { title: string; hint?: ReactNode; right?: ReactNode; children: ReactNode }) {
  return (
    <section className="card">
      <div className="card-head">
        <h3>{title}</h3>
        {right && <div className="actions">{right}</div>}
      </div>
      <div className="card-body">
        {hint && <p className="hint">{hint}</p>}
        {children}
      </div>
    </section>
  );
}

/** Hover tooltip that follows the pointer. */
export function useTip() {
  const [tip, setTip] = useState<{ x: number; y: number; body: ReactNode } | null>(null);
  const el = tip ? (
    <div className="tip" style={{ left: Math.min(tip.x + 14, window.innerWidth - 230), top: Math.min(tip.y + 14, window.innerHeight - 160) }}>
      {tip.body}
    </div>
  ) : null;
  return { el, show: (e: { clientX: number; clientY: number }, body: ReactNode) => setTip({ x: e.clientX, y: e.clientY, body }), hide: () => setTip(null) };
}

export function SevRows({ title, counts }: { title: string; counts: Partial<SevCounts> }) {
  return (
    <>
      <b>{title}</b>
      {SEV.map((s) => (
        <div className="row" key={s}>
          <SevBadge sev={s} />
          <span>{fmtNum(counts[s] || 0)}</span>
        </div>
      ))}
    </>
  );
}

/** Thin stacked bar of severity counts; width scales with the total against `max`. */
export function Stack({ counts, max, label, tip }: { counts: Partial<SevCounts>; max: number; label: string; tip: ReturnType<typeof useTip> }) {
  const t = sum(counts);
  if (!t) return <span className="zero">none</span>;
  const w = Math.max(6, (180 * t) / Math.max(1, max));
  return (
    <div className="stack" style={{ width: w }} onMouseMove={(e) => tip.show(e, <SevRows title={label} counts={counts} />)} onMouseLeave={tip.hide} role="img" aria-label={`${label}: ${t} findings`}>
      {SEV.filter((s) => counts[s]).map((s) => (
        <span key={s} className={"sev-" + s.toLowerCase()} style={{ flex: counts[s] }} />
      ))}
    </div>
  );
}

export function Prio({ p }: { p: string }) {
  return <span className={"prio " + p.replace(" ", "-")}>{p}</span>;
}
