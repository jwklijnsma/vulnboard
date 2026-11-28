export const SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
export type Sev = (typeof SEV)[number];
export type SevCounts = Record<Sev, number> & { UNKNOWN?: number };

export interface Status {
  version: string;
  ready: boolean;
  source: string;
  running: boolean;
  last_run: number;
  duration: number;
  scan_interval: number;
  errors: number;
  trivy: string;
  trivy_server: string;
  model: string;
  ollama_host: string;
  ollama: string;
  ollama_error: string;
  models: string[];
  auth: boolean;
  advice_queue: { id: string; kind: string; target: string; status: string }[];
}

export interface App {
  key: string;
  namespace: string;
  app: string;
  team: string;
  images: string[];
  base_images: string[];
  scan_error: boolean;
  base: SevCounts;
  app_layer: SevCounts;
  fixable: SevCounts;
  sla_breaches: SevCounts;
  oldest_fixable_days: SevCounts;
  risk: number;
}

export interface BaseImage {
  name: string;
  os: string;
  apps: string[];
  app_count: number;
  images: number;
  unique_cves: SevCounts;
  fixable_cves: SevCounts;
  impact: number;
}

export interface TopCve {
  cve: string;
  severity: Sev;
  apps: string[];
  app_count: number;
  pkgs: string[];
  layer: "base" | "app";
  fixable: boolean;
  fixed: string;
  age_days: number;
}

export interface TrendPoint {
  ts: number;
  [k: string]: number;
}

export interface Summary {
  ready: boolean;
  generated_at: number;
  scan: { last_run: number; duration_seconds: number; images: number; errors: { image: string; error: string }[]; running: boolean };
  sla_days: Record<string, number>;
  totals: {
    apps: number;
    base_images: number;
    images: number;
    unique_cves: number;
    open: SevCounts;
    fixable: SevCounts;
    sla_breaches: SevCounts;
    mttr_days_30d: Record<string, number | null>;
    resolved_30d: SevCounts;
  };
  base_images: BaseImage[];
  apps: App[];
  top_cves: TopCve[];
  trend: TrendPoint[];
}

export interface Finding {
  cve: string;
  pkg: string;
  severity: Sev;
  layer?: string;
  fixed: string;
  installed?: string | string[];
  first_seen?: number;
  fix_since?: number | null;
  apps?: number;
  title?: string;
}

export interface Plan {
  priority: string;
  steps: string[];
  upgrades: { pkg: string; fixed: string[]; cves: number; worst: Sev }[];
  fixable?: number;
  unfixed?: number;
  sla_note?: string;
}

export interface Advice {
  id: string;
  kind: string;
  target: string;
  model: string;
  status: "queued" | "running" | "done" | "failed";
  created: number;
  finished: number | null;
  error: string | null;
  result: {
    summary: string;
    priority: string;
    recommended_base?: string;
    steps: { title: string; detail: string }[];
    dockerfile?: string;
    risks?: string[];
  } | null;
}

export interface AppDetail {
  app: App;
  findings: Finding[];
  plan: Plan;
  advice: Advice | null;
}

export interface BaseDetail {
  base: BaseImage;
  name: string;
  os: string;
  apps: string[];
  images: string[];
  findings: Finding[];
  plan: Plan;
  advice: Advice | null;
}
