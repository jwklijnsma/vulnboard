# CI

`vulnboard scan` gives an exit code, so a pipeline can fail on fixable findings, and
the reports can be kept as artifacts.

## GitLab CI: nightly cluster report

```yaml
vulnboard:
  image: ghcr.io/jwklijnsma/vulnboard:latest
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
  variables:
    KUBECONFIG: $VULNBOARD_KUBECONFIG          # a File variable with read-only access
    VULNBOARD_TRIVY_SERVER: http://trivy.trivy-system:4954
  script:
    - vulnboard scan --exclude 'kube-.*,openshift-.*' --fail-on critical --db .vulnboard/history.db
  cache:
    key: vulnboard-history
    paths: [.vulnboard/history.db]             # SLA ages and MTTR across runs
  artifacts:
    when: always
    paths: [.vulnboard/report.md, .vulnboard/report.json]
```

## GitHub Actions: images from a list

```yaml
- run: pip install https://github.com/jwklijnsma/vulnboard/releases/download/vX.Y.Z/vulnboard-X.Y.Z-py3-none-any.whl
- uses: aquasecurity/setup-trivy@v0.2.6      # pin a version you checked
- run: vulnboard scan --source static --config images.yml --fail-on high
- run: cat .vulnboard/report.md >> "$GITHUB_STEP_SUMMARY"
  if: always()
```

For a running cluster the metrics and alerts of the [Helm chart](kubernetes.md) are
usually the better fit; `scan` is for reports and gates.
