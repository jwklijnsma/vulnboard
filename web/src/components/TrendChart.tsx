import { useEffect, useRef, useState } from "react";
import { SEV, type TrendPoint } from "../types";
import { SEV_LABEL, fmtNum, niceMax } from "../util";
import { SevBadge, useTip } from "./Common";

/** Open findings per severity over time: one thin line per severity, direct labels at the end. */
export function TrendChart({ points }: { points: TrendPoint[] }) {
  const box = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(640);
  const [hover, setHover] = useState<TrendPoint | null>(null);
  const tip = useTip();
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setW(Math.max(320, el.clientWidth)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  if (!points.length) return <p className="muted">No history yet: the trend starts after the first scan.</p>;
  const H = 230, L = 44, R = 104, T = 10, B = 26;
  const x0 = points[0].ts, x1 = points[points.length - 1].ts;
  const top = niceMax(Math.max(1, ...points.flatMap((p) => SEV.map((s) => p[s] || 0))));
  const X = (t: number) => L + (x1 === x0 ? 0 : ((t - x0) / (x1 - x0)) * (w - L - R));
  const Y = (v: number) => T + (1 - v / top) * (H - T - B);
  const last = points[points.length - 1];
  const labels = SEV.map((s) => ({ s, y: Y(last[s] || 0) })).sort((a, b) => a.y - b.y);
  for (let i = 1; i < labels.length; i++) if (labels[i].y - labels[i - 1].y < 13) labels[i].y = labels[i - 1].y + 13;
  const date = (t: number) => new Date(t * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" });

  function move(e: React.MouseEvent<SVGRectElement>) {
    const r = (e.target as SVGRectElement).ownerSVGElement!.getBoundingClientRect();
    const mx = e.clientX - r.left;
    let best = points[0];
    for (const p of points) if (Math.abs(X(p.ts) - mx) < Math.abs(X(best.ts) - mx)) best = p;
    setHover(best);
    tip.show(e, (
      <>
        <b>{new Date(best.ts * 1000).toLocaleString()}</b>
        {SEV.map((s) => (
          <div className="row" key={s}>
            <SevBadge sev={s} />
            <span>
              {fmtNum(best[s] || 0)} <span className="zero">({fmtNum(best[s + "_fixable"] || 0)} fixable)</span>
            </span>
          </div>
        ))}
      </>
    ));
  }

  return (
    <div className="chart" ref={box}>
      <svg width={w} height={H} role="img" aria-label="Open findings by severity over time">
        {[0, 1, 2, 3, 4].map((i) => {
          const v = (top * i) / 4;
          return (
            <g key={i}>
              <line className="grid" x1={L} x2={w - R} y1={Y(v)} y2={Y(v)} />
              <text x={L - 6} y={Y(v) + 4} textAnchor="end">{fmtNum(Math.round(v))}</text>
            </g>
          );
        })}
        {[0, 1, 2, 3].map((i) => {
          const t = x0 + ((x1 - x0) * i) / 3;
          return <text key={i} x={X(t)} y={H - 6} textAnchor="middle">{date(t)}</text>;
        })}
        {[...SEV].reverse().map((s) => (
          <polyline key={s} fill="none" stroke={`var(--sev-${s.toLowerCase()})`} strokeWidth={2} strokeLinejoin="round"
            points={points.map((p) => `${X(p.ts)},${Y(p[s] || 0)}`).join(" ")} />
        ))}
        {labels.map((l) => (
          <text key={l.s} x={w - R + 6} y={l.y + 4} style={{ fill: "var(--text)" }}>{SEV_LABEL[l.s]} {fmtNum(last[l.s] || 0)}</text>
        ))}
        {hover && <line x1={X(hover.ts)} x2={X(hover.ts)} y1={T} y2={H - B} stroke="var(--muted)" strokeDasharray="3 3" />}
        <rect x={L} y={T} width={w - L - R} height={H - T - B} fill="transparent" onMouseMove={move} onMouseLeave={() => { setHover(null); tip.hide(); }} />
      </svg>
      {tip.el}
    </div>
  );
}
