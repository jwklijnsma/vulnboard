# Advice from Ollama

Every base image and app page has two plans next to each other.

**Quick plan** comes straight from the scan data, without a model: rebuild on a newer
tag of the base, which apps need a rebuild, which packages have a fixed version, and
which CVEs have none.

**Advice from Ollama** is written by a local model from the same facts: a summary, a
priority, the base image to move to, the steps, a Dockerfile snippet and what to watch
out for.

[![A base image with its plan and advice](../assets/screenshots/base.png){ loading=lazy }](../assets/screenshots/base.png)

## How it stays honest

- The model gets the scan facts only: base image and OS, the apps on it, and up to 60
  findings with CVE, package, installed and fixed version, worst first.
- It is told to use only those CVEs and versions, to say when there is no fix instead
  of promising one, and to answer in a fixed JSON schema.
- It never sees your cluster, your registry or your source code, and Ollama runs on
  your own hardware: nothing leaves your network.
- The priority rule is fixed: **now** with fixable criticals or SLA breaches, **this
  sprint** with fixable highs, otherwise **planned**.

Treat it as a first draft for the team, not as a change to apply blindly; the quick plan
beside it shows the facts it was given.

## Settings

| Setting | Default | |
|---|---|---|
| `OLLAMA_HOST` / `ollama_host` | `http://127.0.0.1:11434` | Ollama server; never settable from the browser |
| `VULNBOARD_MODEL` / `model` | `qwen2.5-coder:14b` | any instruction model works; `qwen3-coder:30b` gives better plans |
| `VULNBOARD_LANGUAGE` / `language` | `en` | `en` or `nl` |
| `num_ctx` | 16384 | context size |

Requests go through one worker, so a GPU box gets one at a time; more are queued (the
top bar shows the queue). The last advice per base image and app is kept in the
database and shown again later.

## From the terminal

```bash
vulnboard advise --base ubi8:8.10
vulnboard advise --app shop/orders-api
vulnboard advise --top 3 --host http://gpu-box:11434 --model qwen3-coder:30b
```
