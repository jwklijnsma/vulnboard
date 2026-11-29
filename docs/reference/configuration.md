# Configuration

Settings come from, later winning: the defaults, the config file, environment
variables, and command-line flags. The config file is the first that exists of
`--config`, `$VULNBOARD_CONFIG`, `./.vulnboard.yml` and `~/.vulnboard.yml`;
`vulnboard init` writes one with every setting. The Helm chart writes it from
`values.yaml`.

| Setting | Environment | Default | |
|---|---|---|---|
| `source` | `VULNBOARD_SOURCE`, `VULNBOARD_DEMO=1` | `kubernetes` | `kubernetes`, `static` or `demo` |
| `namespaces` | `VULNBOARD_NAMESPACES` | all | comma-separated in the environment |
| `exclude_namespaces` | `VULNBOARD_EXCLUDE_NAMESPACES` | none | regexes, matched on the whole name |
| `app_label` | `VULNBOARD_APP_LABEL` | `app.kubernetes.io/name` | then `app`, `k8s-app`, the owner (Deployment) name |
| `team_label` | `VULNBOARD_TEAM_LABEL` | `app.kubernetes.io/part-of` | ownership; label on every per-app metric |
| `static_images` | | `[]` | `[{app, namespace, team, image}]` for `source: static` |
| `trivy_bin` | `VULNBOARD_TRIVY_BIN` | `trivy` | |
| `trivy_server` | `VULNBOARD_TRIVY_SERVER` | | client/server mode |
| `trivy_extra_args` | | `[]` | e.g. `["--db-repository", "registry.local/aquasec/trivy-db:2"]` |
| `scan_interval` | `VULNBOARD_SCAN_INTERVAL` | `21600` | seconds between cycles in `serve` |
| `rescan_after` | `VULNBOARD_RESCAN_AFTER` | `43200` | rescan an unchanged digest after this (new CVEs) |
| `scan_timeout` | | `600` | seconds per image |
| `concurrency` | `VULNBOARD_CONCURRENCY` | `4` | images scanned at once |
| `severities` | | `[CRITICAL, HIGH, MEDIUM, LOW]` | add `UNKNOWN` to keep those |
| `ignore_unfixed` | `VULNBOARD_IGNORE_UNFIXED` | `false` | drop findings without a fix |
| `base_overrides` | | `[]` | `[{match: regex, base: name}]`, see [How it works](../how-it-works.md#base-image-detection) |
| `sla_days` | `VULNBOARD_SLA_CRITICAL` … `_LOW` | 7 / 30 / 90 / 180 | days after a fix is available |
| `risk_weights` | | 10 / 5 / 2 / 0.5 | for the risk score and the upgrade impact |
| `top_cves` | | `50` | CVEs on the CVE page and in `vulnboard_cve_affected_apps` |
| `fail_on` | `VULNBOARD_FAIL_ON` | `HIGH` | `vulnboard scan` exit code |
| `ollama_host` | `OLLAMA_HOST` | `http://127.0.0.1:11434` | |
| `model` | `VULNBOARD_MODEL` | `qwen2.5-coder:14b` | |
| `num_ctx` | `VULNBOARD_NUM_CTX` | `16384` | |
| `language` | `VULNBOARD_LANGUAGE` | `en` | advice language: `en` or `nl` |
| `db_path` | `VULNBOARD_DB` | `~/.cache/vulnboard/vulnboard.db` | SQLite: scan cache, history, advice |

Only for `serve`: `VULNBOARD_WEB_TOKEN` (access token), `VULNBOARD_METRICS_TOKEN`
(Bearer token for `/metrics`), `VULNBOARD_BIND`, `VULNBOARD_PORT`.

## Behind an OpenAI-compatible gateway (LiteLLM)

Point `ollama_host` at a URL that **ends in `/v1`** and vulnboard speaks the OpenAI API instead of
Ollama's own: `/v1/models` and a streamed `/v1/chat/completions`
with `response_format: json_schema`. That is
how it runs behind [LiteLLM](https://docs.litellm.ai/) in front of one or more Ollama servers,
with a key per app, failover between servers and usage per key.

```bash
OLLAMA_HOST=https://aigw.example.org/v1
VULNBOARD_API_KEY=sk-...          # the gateway key for this app (Bearer token)
```

- Model names are the gateway's model names; with LiteLLM in front of Ollama use the Ollama tags
  (`qwen3-coder:30b`) as `model_name`, with the `ollama_chat/` provider.
- `num_ctx` and `keep_alive` are sent along; LiteLLM's `ollama_chat` provider hands them to Ollama.
- What only Ollama itself can tell (loaded models, VRAM share) is not available through a gateway.
- Without `/v1` nothing changes: vulnboard talks to Ollama directly, and `api_key` stays an optional
  Bearer token for an auth proxy.

