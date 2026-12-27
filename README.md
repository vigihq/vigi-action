# Vigilance Action v2

GitHub Action from **Phended Security Inc.** that scans pull requests and repositories for risky dependency changes, unpinned GitHub workflow actions, and unsafe repository autorun files using a cryptographically verified `vigi-seat` binary.

## What It Checks

1. **Verified Binary Execution:** Fetches `https://check.vigihq.com/v1/keys`, `https://check.vigihq.com/v1/control`, and the signed release `manifest.json`, verifying Ed25519 / Ed25519ph signatures against Vigilance's pinned root key (`root-2026-1`) plus SHA-256 checksums before running `vigi-seat check --json`.
2. **Changed Lockfiles (11 formats):** Audits added or updated dependencies across `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `requirements*.txt`, `go.sum`, `Cargo.lock`, `composer.lock`, and `Gemfile.lock` for remote non-registry sources and Vigilance package verdicts (`/v1/badge`).
3. **Modified Workflows:** Inspects changed `.github/workflows/*.yml` files for mutable action references (requiring 40-character commit SHA pins), `curl | sh` / `irm | iex` pipes, and unsafe `pull_request_target` checkouts.
4. **SARIF 2.1.0 + Single PR Summary:** Emits OASIS SARIF 2.1.0 for GitHub Code Scanning and maintains one idempotent PR comment summary (`<!-- vigilance-pr-summary -->`).

## Quick Start

See [`examples/pr-scan.yml`](examples/pr-scan.yml) for standard private and internal PR workflows, and [`examples/fork-safe-sarif.yml`](examples/fork-safe-sarif.yml) for public OSS repositories receiving fork PRs.

```yaml
name: Vigilance Supply-Chain Check
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  vigilance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          fetch-depth: 0
      - uses: vigihq/vigi-action@v2
```

## Fork Pull Request Security

Public repositories using `pull_request` run fork PRs with read-only tokens and no repository secrets:

- Never run untrusted PR code under `pull_request_target`.
- This action strips sensitive runner environment variables (including `GITHUB_TOKEN` and `VIGI_KEY`) before spawning `vigi-seat`.
- On fork PRs (`github.event.pull_request.head.repo.fork == true`), PR commenting and `upload-sarif` automatically skip API writes while still outputting `vigi.sarif` and gating CI if findings occur.
- Optional org CI token: pass `VIGI_KEY` in `env:` on trusted branches or internal PRs. Public repositories require zero tokens or accounts.

## Inputs

| Input | Default | Description |
|---|---|---|
| `version` | `latest` | `vigi-seat` release version or `latest` (from signed `/v1/control`) |
| `path` | `.` | Repository directory to scan |
| `base-ref` | `""` | Optional git base commit or ref for diff scoping |
| `scan-scope` | `changed` | `changed` for PR/commit diff scope, or `all` for full scan |
| `fail-on-findings` | `true` | Fail the job when error-severity findings are detected |
| `upload-sarif` | `true` | Upload `sarif-file` to GitHub Code Scanning (auto-skipped on fork PRs) |
| `comment-pr` | `true` | Create or update the single Vigilance PR summary comment |
| `sarif-file` | `vigi.sarif` | Output path for the SARIF 2.1.0 report |

## Outputs

| Output | Description |
|---|---|
| `findings-count` | Total SARIF results emitted |
| `errors-count` | High/error-severity findings count |
| `sarif-file` | Path to generated SARIF 2.1.0 file |
| `vigi-version` | Verified `vigi-seat` version executed |

## Running Tests

```bash
node tests/run-tests.js
```
