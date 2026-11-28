# Scan from the command line

`vulnboard scan` runs one scan cycle and exits: for CI, cron, or a quick look.

```bash
vulnboard scan                                  # current kube context
vulnboard scan --namespaces shop,portal --fail-on critical
vulnboard scan --source static --config images.yml
```

It writes `.vulnboard/report.md` (totals, base images, top apps, top CVEs, scan errors)
and `.vulnboard/report.json` (everything the dashboard shows), and keeps its history in
the same SQLite file as `serve` (`--db`), so SLA ages and MTTR work between runs.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | no **fixable** finding at or above `--fail-on` (default `high`) |
| 1 | at least one; the count is printed |
| 2 | the tool failed (bad config, no cluster access) |

Findings without a fix never fail the run: there is nothing to do yet.

## Images that don't run in a cluster

`source: static` scans a fixed list, for example every image in a registry project:

```yaml
source: static
static_images:
  - {app: orders-api, namespace: shop, team: payments, image: registry.example.local/shop/orders-api:1.4.0}
  - {app: portal, namespace: portal, team: portal, image: registry.example.local/portal/web:2.1.3}
```
