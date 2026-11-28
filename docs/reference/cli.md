# Commands

`vulnboard` without a command is `vulnboard serve`.

| Command | |
|---|---|
| `vulnboard serve` | Web UI, API and `/metrics` on port 8080; scans every `scan_interval` |
| `vulnboard scan` | One scan cycle, reports in `.vulnboard/`, [exit code](../usage/scan.md#exit-codes) for CI |
| `vulnboard advise` | Remediation advice from a local Ollama model |
| `vulnboard doctor` | Check Trivy, cluster access and Ollama |
| `vulnboard init` | Write a sample `.vulnboard.yml` |

## Options every command takes

| Option | |
|---|---|
| `--config FILE` | config file (default: `./.vulnboard.yml`, then `~/.vulnboard.yml`) |
| `--demo` | synthetic cluster with 90 apps; no cluster or Trivy needed |
| `--source kubernetes\|static\|demo` | where the images come from |
| `--db FILE` | SQLite file with the history (default `~/.cache/vulnboard/vulnboard.db`) |
| `--namespaces a,b` | only these namespaces (default: all) |
| `--exclude 'kube-.*,openshift-.*'` | namespace regexes to skip |
| `--trivy-server URL` | Trivy in client/server mode |
| `--host URL` | Ollama server (default `$OLLAMA_HOST` or `http://127.0.0.1:11434`) |
| `--model NAME` | Ollama model for advice |
| `-v` | debug logging, request log |

## serve

| Option | |
|---|---|
| `--bind ADDR` | default `127.0.0.1` (`$VULNBOARD_BIND`); the container uses `0.0.0.0` |
| `--port N` | default 8080 (`$VULNBOARD_PORT`) |
| `--token T` | access token (default `$VULNBOARD_WEB_TOKEN`, else a random one) |
| `--no-auth` | no token; only with a localhost bind |
| `--interval S` | seconds between scan cycles |
| `--open` | open the browser |

## scan

| Option | |
|---|---|
| `--out DIR` | report folder (default `.vulnboard`) |
| `--fail-on critical\|high\|medium\|low\|none` | exit 1 on a fixable finding at or above this (default `high`) |
| `--json` | also print the JSON summary to stdout |

## advise

One of `--base NAME` (as shown in the dashboard, e.g. `alpine:3.19`), `--app NAMESPACE/APP`
or `--top N` (the N base images with the highest upgrade impact). Prints the quick plan
and the model's advice.
