# DevSecCode

DevSecCode is a Docker-based GitHub Action that scans your PRs locally (in the GitHub runner) and posts findings back to the PR. Code is not uploaded anywhere.

## What’s included (v1)

- Secrets scanning: `gitleaks`
- SAST: `semgrep`
- IaC misconfig + dependency vulns: `trivy`

## Quick start

This repo includes a ready-to-run workflow at `.github/workflows/devseccode-scan.yml`.

The workflow uses these permissions:

- `issues: write` (PR comment)
- `security-events: write` (SARIF upload)

To use this Action from another repo, publish it and then reference it like:

```yaml
- uses: your-org/devseccode@v0.1.0
  with:
    github_token: ${{ secrets.GITHUB_TOKEN }}
    mode: changed
    comment: "true"
    upload_sarif: "true"
```

## Inputs (high level)

- `command`: `scan` (default) or `fix`
- `pr_number`: optional override (needed for `workflow_dispatch`)
- `mode`: `changed` (default) or `full`
- `fail_on_secrets`: `true`/`false` (default `true`)
- `fail_on_sast` / `fail_on_iac` / `fail_on_deps`: `off|low|medium|high|critical`
- `comment`: post a sticky PR comment
- `upload_sarif`: upload SARIF to GitHub code scanning

## Config file

If you commit `.devseccode.yml` (or `.devseccode.yaml`) to your repo, the Action will pick it up automatically.

## Auto-fix (admins only)

This repo includes a manual workflow at `.github/workflows/devseccode-autofix.yml` that:

- Requires the triggering actor to be a repo **admin**
- Refuses to run on forked PRs
- Runs Semgrep auto-fix (best-effort), commits, pushes, then re-scans
