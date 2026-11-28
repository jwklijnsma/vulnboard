# API

All `/api` calls need the access token, as the `vulnboard_token` cookie or an
`Authorization: Bearer` header. POSTs also need the header `X-Vulnboard: 1`.

| Method and path | |
|---|---|
| `GET /api/status` | version, scan state, Trivy and Ollama status, the advice queue |
| `GET /api/summary` | everything the dashboard shows: totals, base images, apps, top CVEs, trend |
| `GET /api/apps/{namespace}/{app}` | the app, its open findings, the quick plan, the last advice |
| `GET /api/base/{name}` | a base image (URL-encode the name), its findings and apps, the quick plan, the last advice |
| `GET /api/advice?kind=base\|app&target=…` | the latest advice and its state |
| `POST /api/advise` `{"kind": "base", "target": "alpine:3.19", "model": ""}` | queue advice; `202 {"id": …}` |
| `POST /api/scan` | start a scan cycle now |
| `POST /api/login` `{"token": …}` | set the cookie |
| `GET /metrics` | Prometheus; open unless `VULNBOARD_METRICS_TOKEN` is set |
| `GET /healthz` | `{"ok": true, "ready": …}`; always open |

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/summary \
  | jq '.base_images[] | {name, app_count, impact}'
```
