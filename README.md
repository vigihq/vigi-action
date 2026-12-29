# Vigilance Supply-Chain Action (v2)

Scan pull request dependency updates, GitHub workflows, and repository autorun files before malicious releases merge. Built by Phended Security Inc. ([vigihq.com/github-action](https://vigihq.com/github-action)).

![Vigilance PR Summary Comment Preview](docs/ghm-pr-comment-preview.png)

## 6-Line Quick Start (Public Repos: Free, Zero Key)

Add `.github/workflows/vigilance.yml` to any repository:

```yaml
on: [pull_request]
permissions: { contents: read, security-events: write, pull-requests: write }
jobs:
  vigilance:
    runs-on: ubuntu-latest
    steps:
      - { uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262, with: { fetch-depth: 0 } }
      - uses: vigihq/vigi-action@v2
```

Private repositories need an organization `VIGI_KEY` from [app.vigihq.com](https://app.vigihq.com/#settings?tab=ci-keys) (`Settings > CI Keys`). Public repositories run free with no key and no account.

```yaml
      - uses: vigihq/vigi-action@v2
        with:
          vigi-key: ${{ secrets.VIGI_KEY }}
```

See [`examples/pr-scan.yml`](examples/pr-scan.yml) and [`examples/fork-safe-sarif.yml`](examples/fork-safe-sarif.yml).

## Zero Source Code Upload

- Executes inside your GitHub Actions runner with a verified Vigilance scanner binary (Ed25519 / Ed25519ph signature + SHA-256 checksum verified against `root-2026-1`).
- Uploads zero source code or private repository files.
- Queries only public package coordinates (`npm`, `PyPI`, and `Go` additions) against `check.vigihq.com`. Checks all 11 lockfile formats for non-registry URLs alongside GitHub workflow pinning, `curl | sh` pipes, unsafe `pull_request_target` checkouts, and hidden autorun files.
- Strips `VIGI_KEY` and `GITHUB_TOKEN` on fork pull requests and skips API writes while still producing `vigi.sarif`.
- With `VIGI_KEY` on private non-fork runs, `POST /v1/ci/event` transmits only repository name, rule ID, and package coordinates to Portal Activity.

## Scan Outputs

- Posts one updating PR summary comment (`<!-- vigilance-pr-summary -->`) with severity, rule ID, and file location.
- Writes OASIS SARIF 2.1.0 (`vigi.sarif`) and uploads alerts to GitHub Code Scanning (set `upload-sarif: "false"` if your repository lacks Code Scanning or `security-events: write`).

![Vigilance SARIF Code Scanning Preview](docs/ghm-sarif-security-tab.png)

## Inputs

| Input | Default | Description |
|---|---|---|
| `vigi-key` | `""` | Optional org CI license key (required for private repos; supports `VIGI_KEY` env var) |
| `version` | `latest` | Vigilance binary release version or `latest` (from signed `/v1/control`) |
| `path` | `.` | Repository directory to scan |
| `base-ref` | `""` | Optional git base commit or ref for diff scoping |
| `scan-scope` | `changed` | `changed` for PR/commit diff scope, or `all` for full scan |
| `fail-on-findings` | `true` | Fail the job when error-severity findings are detected |
| `upload-sarif` | `true` | Upload `sarif-file` to GitHub Code Scanning (auto-skipped on fork PRs; non-fatal if Code Scanning is unavailable) |
| `comment-pr` | `true` | Create or update the single Vigilance PR summary comment |
| `sarif-file` | `vigi.sarif` | Output path for the SARIF 2.1.0 report |

## Outputs

| Output | Description |
|---|---|
| `findings-count` | Total SARIF results emitted |
| `errors-count` | High/error-severity findings count |
| `sarif-file` | Path to generated SARIF 2.1.0 file |
| `vigi-version` | Verified Vigilance binary version executed |

## Running Tests

```bash
node tests/run-tests.js
```
