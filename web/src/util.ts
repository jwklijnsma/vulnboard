import { SEV, type App, type SevCounts } from "./types";

export const SEV_LABEL: Record<string, string> = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", UNKNOWN: "Unknown" };

export function sum(c: Partial<SevCounts> | undefined): number {
  if (!c) return 0;
  return SEV.reduce((a, s) => a + (c[s] || 0), 0);
}

export function total(a: App): SevCounts {
  const out = {} as SevCounts;
  for (const s of SEV) out[s] = (a.base[s] || 0) + (a.app_layer[s] || 0);
  return out;
}

export function ago(ts: number, now = Date.now() / 1000): string {
  if (!ts) return "never";
  const m = Math.round((now - ts) / 60);
  if (m < 1) return "just now";
  if (m < 60) return `${m} min ago`;
  if (m < 1440) return `${Math.round(m / 60)} h ago`;
  return `${Math.round(m / 1440)} d ago`;
}

export function fmtNum(n: number | null | undefined): string {
  if (n === null || n === undefined) return "–";
  return n.toLocaleString("en-US");
}

/** Round an axis maximum up to 1, 2 or 5 x 10^n. */
export function niceMax(v: number): number {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

export function cveUrl(cve: string): string {
  if (cve.startsWith("GHSA-")) return `https://github.com/advisories/${cve}`;
  return `https://avd.aquasec.com/nvd/${cve.toLowerCase()}`;
}

export function matches(a: App, q: string): boolean {
  if (!q) return true;
  const hay = `${a.key} ${a.team} ${a.base_images.join(" ")} ${a.images.join(" ")}`.toLowerCase();
  return q.toLowerCase().split(/\s+/).every((w) => hay.includes(w));
}

/** Hash routes: #/, #/bases, #/base/<name>, #/apps, #/app/<ns>/<app>, #/cves */
export type Route =
  | { page: "overview" }
  | { page: "bases" }
  | { page: "base"; name: string }
  | { page: "apps" }
  | { page: "app"; key: string }
  | { page: "cves" };

export function parseRoute(hash: string): Route {
  const h = hash.replace(/^#\/?/, "");
  const [head, ...rest] = h.split("/");
  const tail = decodeURIComponent(rest.join("/"));
  switch (head) {
    case "bases":
      return { page: "bases" };
    case "base":
      return tail ? { page: "base", name: tail } : { page: "bases" };
    case "apps":
      return { page: "apps" };
    case "app":
      return tail ? { page: "app", key: tail } : { page: "apps" };
    case "cves":
      return { page: "cves" };
    default:
      return { page: "overview" };
  }
}

export function href(r: Route): string {
  switch (r.page) {
    case "base":
      return "#/base/" + encodeURIComponent(r.name);
    case "app":
      return "#/app/" + encodeURIComponent(r.key);
    case "overview":
      return "#/";
    default:
      return "#/" + r.page;
  }
}
