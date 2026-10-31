# Vigilance GitHub Action

> **Vigilance 1.0 is retired.** It gets no more updates. Vigilance 2.0 installs from the join link your company gets at https://vigihq.com/watch.

Run [Vigilance](https://vigihq.com) in CI. It scans your build for files that hold a
power you said must never ship, and sends the findings to the GitHub Security tab as
SARIF.

## Quick start

```yaml
name: supply-chain
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # needed to upload SARIF

jobs:
  vigi:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: FatherMarz/vigi-action@v1
        with:
          path: ./dist
          deny: "mining wallet blockchain-c2 hijack-loader"
```

## Inputs

| Input | Default | What it does |
|---|---|---|
| `version` | `latest` | vigi version to install. |
| `path` | `.` | Folder to scan. |
| `deny` | `mining wallet blockchain-c2 hijack-loader` | Powers that must never ship. A file that holds one fails the job. Run `vigi --deny ?` for the full list. |
| `license` | (empty) | Contents of a Pro license file, from a secret. Blank uses the free tier. |
| `fail-on-findings` | `true` | Fail the job when vigi flags something. |
| `upload-sarif` | `true` | Upload the SARIF to GitHub code scanning. |
| `sarif-file` | `vigi.sarif` | Where to write the SARIF file. |

## Free tier and Pro

The free tier activates online and posts a signed report of each run. It carries no
code, no path, and no file name. To run offline and send nothing, buy Pro at
<https://vigihq.com/pro> and pass the license file from a secret:

```yaml
      - uses: FatherMarz/vigi-action@v1
        with:
          license: ${{ secrets.VIGI_LICENSE }}
```

## How it verifies itself

The action downloads `vigi-linux-amd64` and checks its sha256 against the signed
release manifest before it runs. A mismatch fails the job.

Vigilance is commercial software from Modul4r Solutions. This action is the wrapper
that installs and runs it.
