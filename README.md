# Vigilance Action v2.1

GitHub Action from **Phended Security Inc.** that scans pull requests and repositories for risky dependency changes, unpinned GitHub workflow actions, and unsafe repository autorun files using a cryptographically verified `vigi-seat` binary. Learn more at [vigihq.com/github-action](https://vigihq.com/github-action).

## Public Free vs Private Repositories

| Repository Type | Pricing & Key | Endpoint & Features |
|---|---|---|
| Public Open-Source | **100% Free forever** (zero key, zero signup) | Edge-cached `/v1/badge`, full workflow/lockfile/`vigi-seat` checks, SARIF 2.1.0 |
| Private Repositories | **Included at $0 extra** with Standard, Managed, or Enterprise | Requires org `VIGI_KEY` (`app.vigihq.com -> Settings -> CI Keys`), respects Portal version overrides, sends zero-source block events to Portal Activity & Slack/Teams/HMAC alerts |

One org `VIGI_KEY` covers unlimited private repositories under your company account. You can create up to 2 active keys for zero-downtime key rotation.

## What It Checks

1. **Verified Binary Execution:** Fetches `https://check.vigihq.com/v1/keys`, `https://check.vigihq.com/v1/control`, and the signed release `manifest.json`, verifying Ed25519 / Ed25519ph signatures against Vigilance's pinned root key (`root-2026-1`) plus SHA-256 checksums before running `vigi-seat check --json`.
2. **Changed Lockfiles (11 formats):** Audits added or updated dependencies across `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `requirements*.txt`, `go.sum`, `Cargo.lock`, `composer.lock`, and `Gemfile.lock` for remote non-registry sources and Vigilance package verdicts.
3. **Modified Workflows:** Inspects changed `.github/workflows/*.yml` files for mutable action references (requiring 40-character commit SHA pins), `curl | sh` / `irm | iex` pipes, and unsafe `pull_request_target` checkouts.
4. **SARIF 2.1.0 + Single PR Summary:** Emits OASIS SARIF 2.1.0 for GitHub Code Scanning and maintains one idempotent PR comment summary (`<!-- vigilance-pr-summary -->`).

## Quick Start

### Public Repositories (Zero Key Required)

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

### Private Repositories (Standard / Managed / Enterprise)

Create an org key in `app.vigihq.com -> Settings -> CI Keys` and add it as repository or organization secret `VIGI_KEY`:

```yaml
      - uses: vigihq/vigi-action@v2
        with:
          vigi-key: ${{ secrets.VIGI_KEY }}
```

See [`examples/pr-scan.yml`](examples/pr-scan.yml) and [`examples/fork-safe-sarif.yml`](examples/fork-safe-sarif.yml).

## Fork Pull Request Security

Public repositories using `pull_request` run fork PRs with read-only tokens and no repository secrets:

- Never run untrusted PR code under `pull_request_target`.
- This action strips sensitive runner environment variables (including `GITHUB_TOKEN` and `VIGI_KEY`) before spawning `vigi-seat`, never transmits `VIGI_KEY` on fork PRs, and only sends `VIGI_KEY` over HTTPS to `check.vigihq.com`.
- Event telemetry (`POST /v1/ci/event`) transmits strictly repository identifier, package coordinates, and rule metadata, with zero source code or file contents.
- On fork PRs (`github.event.pull_request.head.repo.fork == true`), PR commenting and `upload-sarif` automatically skip API writes while still outputting `vigi.sarif`.

## Inputs

| Input | Default | Description |
|---|---|---|
| `vigi-key` | `""` | Optional org CI license key (required for private repos; supports `VIGI_KEY` env var) |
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
