# How it works

## A scan cycle

1. **Discover.** List the pods in the watched namespaces (Running and Pending), with
   every container and init container. The app name comes from `app_label`, then
   `app`, `k8s-app`, or the owner (a ReplicaSet's hash is stripped, so it's the
   Deployment name). The team comes from `team_label`.
2. **Deduplicate.** The pod status has the image digest; each unique digest is scanned
   once, however many pods run it.
3. **Scan.** `trivy image --scanners vuln --format json` per digest, `concurrency` at a
   time, against a Trivy server when `trivy_server` is set. A digest scanned less than
   `rescan_after` ago comes from the cache.
4. **Attribute.** Trivy's `os-pkgs` results are the **base layer**, its language
   package results the **app layer**.
5. **Record.** For each app, findings are matched with the open ones in SQLite: new
   ones get a first-seen time (and a fix-available time once there is a fix), ones that
   are gone are marked fixed.
6. **Summarise.** Totals, base images, apps, top CVEs and a trend point, for the UI,
   the API and `/metrics`.

## Base image detection

The first that applies:

1. A `base_overrides` rule: a regex on the image reference and the base name to use.
2. The OCI label `org.opencontainers.image.base.name`. Set it in your shared Dockerfile
   templates and grouping is exact:
   `LABEL org.opencontainers.image.base.name="registry.access.redhat.com/ubi9/ubi-minimal:9.4"`
3. Red Hat UBI labels: `com.redhat.component` and `version` (e.g. `ubi9-minimal:9.4`).
4. The OS Trivy found, trimmed for grouping: `alpine:3.19`, `debian:12`, `ubuntu:22.04`,
   `redhat:9.4`.
5. `unknown/distroless` when there is no OS at all.

## The finding lifecycle

| Event | What happens |
|---|---|
| A finding shows up | first seen = now; fix available = now if it has a fix |
| A fix appears later | fix available = now; the SLA clock starts |
| It disappears from the app | fixed; counts for MTTR |
| The scan of an image fails | nothing changes: a registry 401 never counts as a fix |
| The app is removed from the cluster | closed as *gone*; not counted for MTTR |

So the SLA measures how long a team takes once it **can** fix something, and MTTR
measures real fixes, not deleted apps.

## Storage

One SQLite file (`db_path`): the scan cache per digest, every finding with its
timestamps, a trend point per severity per cycle (kept 180 days), and the advice. It
holds no secrets. Losing it loses the history, not the current state: the next cycle
rebuilds that.
