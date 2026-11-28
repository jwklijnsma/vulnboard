# Contributing

## Tests

```bash
pip install -e ".[dev]"
pytest
```

Tests use a mock Ollama server (`tests/mock_ollama.py`) and fake scans, so they need
no GPU, no cluster and no Trivy. `make helm-lint` checks the chart (needs `helm`).

## Web UI

The React app is in `web/` (Vite, TypeScript). `src/vulnboard/web/static/` is
its build output and is committed, so after changing `web/src/` run `make web`
and commit both. CI rebuilds it and fails when they differ (for Renovate and
Dependabot PRs it pushes the rebuilt bundle itself).

```bash
make demo        # API on :8080 with demo data (in one terminal)
make web-dev     # http://localhost:5173 with hot reload, /api proxied to :8080
make web-test     # typecheck + vitest
make web          # production build into src/vulnboard/web/static/
```

## Documentation

This site is built with [Zensical](https://zensical.org) from `docs/` and
`zensical.toml`.

```bash
pip install -r requirements-docs.txt
zensical serve            # preview on http://localhost:8000
zensical build --strict   # what CI runs
```

The `Docs` workflow builds the site on every pull request that touches the docs
and fails on links to missing pages or anchors. Pushes to `main` publish it to
GitHub Pages.

## Layout

| Path | |
|---|---|
| `src/vulnboard/cli.py` | Commands and flags |
| `src/vulnboard/config.py` | Settings, defaults, environment variables |
| `src/vulnboard/discovery.py` | Pods → apps and images |
| `src/vulnboard/scanner.py` | Trivy, base image detection, base/app layer |
| `src/vulnboard/store.py` | SQLite: scan cache, finding lifecycle, trend, advice |
| `src/vulnboard/collector.py` | A scan cycle and the summary |
| `src/vulnboard/metrics.py` | `/metrics` |
| `src/vulnboard/advisor.py`, `ollama.py` | Quick plan, Ollama advice, Ollama client |
| `src/vulnboard/report.py` | `scan` reports |
| `src/vulnboard/demo.py` | Demo data |
| `src/vulnboard/web/` | `serve` and the built UI |
| `web/` | UI source |
| `deploy/helm/vulnboard/` | Helm chart, Grafana dashboard, alerts |
| `deploy/systemd/` | Service units and `install.sh` |
| `docs/`, `zensical.toml` | This site |
