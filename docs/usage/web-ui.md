# Web UI

`vulnboard serve` (the default command) starts the dashboard, the JSON API and
`/metrics` on port 8080, and runs a scan cycle every `scan_interval` (6 hours by
default). **Rescan** in the top bar starts one now.

The top bar shows when the last scan finished, the Trivy version (or server) and
whether Ollama is reachable, with the model advice uses.

## Overview

[![Overview](../assets/screenshots/overview.png){ loading=lazy }](../assets/screenshots/overview.png)

- **Tiles**: apps and images, base images and distinct CVEs, fixable critical and high
  findings, SLA breaches and the mean time to fix criticals.
- **Open findings over time**: one line per severity; hover for the numbers and how
  many were fixable at that moment.
- **Remediation, last 30 days**: per severity the SLA, the breaches now, what was fixed
  and the mean time to remediate, against the SLA.
- **Where a base image bump pays off most**: the top base images by upgrade impact.

## Base images

[![Base images](../assets/screenshots/bases.png){ loading=lazy }](../assets/screenshots/bases.png)

Every base image with its OS, the number of apps on it, the distinct OS-layer CVEs by
severity and the **upgrade impact**: the weighted fixable OS-layer CVEs times the
apps using it. Bump the top row first.

A base image page has the findings with the installed and fixed package versions,
the apps on it, a **quick plan** and the **advice from Ollama**:

[![A base image with its plan and advice](../assets/screenshots/base.png){ loading=lazy }](../assets/screenshots/base.png)

## Apps

[![Apps](../assets/screenshots/apps.png){ loading=lazy }](../assets/screenshots/apps.png)

Filter on any word (app, namespace, team, base image), on a team, or on apps with SLA
breaches, criticals or scan errors. Click a column to sort. The bar shows base and app
layer together; hover for the split.

An app page lists every open finding with its layer, the fixed version, its age (since
a fix became available) and how far past the SLA it is:

[![An app](../assets/screenshots/app.png){ loading=lazy }](../assets/screenshots/app.png)

## CVEs

[![CVEs](../assets/screenshots/cves.png){ loading=lazy }](../assets/screenshots/cves.png)

The most widespread CVEs, critical first, then by the number of apps they hit. Filter
on the layer to separate "bump the base image" from "bump the dependency".

## Access

The UI and `/api` need the access token: from `--token`, `VULNBOARD_WEB_TOKEN`, or a
random one printed at start-up. Open the link with `?token=…` once; it becomes an
`HttpOnly` cookie and drops out of the address bar. `/metrics` and `/healthz` stay
open for Prometheus and probes, unless `VULNBOARD_METRICS_TOKEN` is set.

`--no-auth` is only accepted on `127.0.0.1`. Like helmreview, the server is standard
library only, loads nothing from a CDN, sends a strict Content-Security-Policy and
refuses cross-site POSTs.

Light and dark follow your system setting:

[![Dark mode](../assets/screenshots/dark.png){ loading=lazy }](../assets/screenshots/dark.png)

## Single sign-on (OIDC)

With an OpenID Connect provider such as authentik, the browser logs in there instead of with
the access token. Create an OAuth2/OIDC application (confidential client, redirect URI
`<public URL>/auth/callback`, scopes `openid profile email`) and set:

| Variable | Value |
|---|---|
| `VULNBOARD_OIDC_ISSUER` | issuer URL, e.g. `https://auth.example.com/application/o/vulnboard/` |
| `VULNBOARD_OIDC_CLIENT_ID` | client ID |
| `VULNBOARD_OIDC_CLIENT_SECRET` | client secret, or `VULNBOARD_OIDC_CLIENT_SECRET_FILE` with a path |
| `VULNBOARD_PUBLIC_URL` | the URL users open, e.g. `https://vulnboard.example.com` |
| `VULNBOARD_OIDC_ALLOWED_GROUPS` | optional: comma-separated groups (`groups` claim) that may log in |
| `VULNBOARD_OIDC_SESSION_HOURS` | optional, default 12 |

A browser without a session goes to `/auth/login` and comes back logged in (HttpOnly,
SameSite=Lax session cookie); `/auth/logout` ends it. The access token keeps working for
scripts (`Authorization: Bearer`) and the `/?token=` link; `/?local=1` shows the token form.
Sessions live in memory, so after a restart the next visit logs in again. The login is the
authorization code flow with PKCE, `state` and `nonce`; issuer, audience, expiry and nonce of
the ID token are checked.

### Token login off with single sign-on
While single sign-on (OIDC) is on, the login page shows only the SSO button: the token box, the `?token=` link and the
token cookie are off. Scripts and CI keep working with `Authorization: Bearer <token>`.

### Limit where the token works
| Variable | Default | Meaning |
|---|---|---|
| `VULNBOARD_API_ALLOWED_IPS` | *(empty: any address)* | Comma-separated IPs/CIDRs, e.g. `192.168.1.10, 10.0.0.0/8`. When set, a request that authenticates with the token from any other address is refused. An entry that is not an address or network is ignored and logged; a list with only such entries lets nobody in. A single sign-on session is not checked. |
| `VULNBOARD_TRUST_PROXY` | `0` | `1` behind a reverse proxy: the client address is then the **last** `X-Forwarded-For` entry (the one your proxy added). Only set it when every request passes through such a proxy. |
