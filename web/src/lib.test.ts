import { describe, expect, it } from "vitest";
import { ago, href, matches, niceMax, parseRoute, sum, total } from "./util";
import type { App } from "./types";

const zero = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
const app: App = {
  key: "shop/orders-api", namespace: "shop", app: "orders-api", team: "payments",
  images: ["registry.local/shop/orders-api:1.4"], base_images: ["alpine:3.19"], scan_error: false,
  base: { ...zero, CRITICAL: 1, HIGH: 2 }, app_layer: { ...zero, HIGH: 3 }, fixable: zero,
  sla_breaches: zero, oldest_fixable_days: zero, risk: 12,
};

describe("util", () => {
  it("sums severities", () => {
    expect(sum({ CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4 })).toBe(10);
    expect(total(app).HIGH).toBe(5);
  });
  it("rounds axis maxima", () => {
    expect(niceMax(0)).toBe(1);
    expect(niceMax(7)).toBe(10);
    expect(niceMax(1430)).toBe(2000);
    expect(niceMax(120)).toBe(200);
  });
  it("formats ages", () => {
    expect(ago(0)).toBe("never");
    expect(ago(1000, 1000 + 30 * 60)).toBe("30 min ago");
    expect(ago(1000, 1000 + 3 * 86400)).toBe("3 d ago");
  });
  it("filters apps on every word", () => {
    expect(matches(app, "payments alpine")).toBe(true);
    expect(matches(app, "payments debian")).toBe(false);
  });
  it("round-trips routes, also with slashes and colons", () => {
    for (const r of [{ page: "base", name: "registry.access.redhat.com/ubi9:9.4" }, { page: "app", key: "shop/orders-api" }, { page: "cves" }] as const) {
      expect(parseRoute(href(r))).toEqual(r);
    }
    expect(parseRoute("")).toEqual({ page: "overview" });
  });
});
