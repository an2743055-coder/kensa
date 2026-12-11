# Kensa

[![ci](https://github.com/an2743055-coder/kensa/actions/workflows/ci.yml/badge.svg)](https://github.com/an2743055-coder/kensa/actions/workflows/ci.yml)

Kensa (検査, "inspection") finds security problems in GitHub Actions
workflows, the ones behind real supply-chain attacks: pull request code run
with secrets, script injection through issue titles, actions that can be
swapped under you, and AWS roles that any GitHub repository can assume.

It is a single Go binary and a GitHub Action. It runs in CI and reports
findings in the repository's **Security** tab and as annotations on pull
requests. No server, no account, no data leaves the runner.

## Quick start

Add a job like this to a workflow that runs on `push` and `pull_request`:

```yaml
    permissions:
      contents: read
      security-events: write # findings go to Security > Code scanning
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: an2743055-coder/kensa@ad17004d7deafd928b65d6be83943beb3492a93b # v0.1.1
```

The job fails on findings of severity `high` or worse. Pin Kensa by commit
SHA, as above: used by tag (`@v0.1.1`), it would report itself (K5).

## What it finds

```text
$ kensa scan .
.github/workflows/preview.yml:12:16: CRITICAL K1 dangerous-checkout pull_request_target workflow: step "actions/checkout" checks out github.event.pull_request.head.sha (with.ref), and later steps run code from it
    fix: Use the pull_request trigger for building and testing PR code. If a privileged step is needed, split it into a workflow_run workflow that only reads results, never code.
.github/workflows/triage.yml:13:17: HIGH K3 script-injection run in step "step 1" reads github.event.issue.title, which outsiders control (trigger: issues); this trigger runs with the repository's secrets and a token that can write
    fix: Add `ISSUE_TITLE: ${{ github.event.issue.title }}` under the step's env: and use "$ISSUE_TITLE" in the script instead.

kensa: 2 file(s) scanned, 1 critical, 1 high
```

| ID | Check | Why it matters |
|---|---|---|
| K1 | **dangerous-checkout** | `pull_request_target` / `workflow_run` / `issue_comment` workflows that check out and run a fork's code, with the repository's secrets |
| K2 | **oidc-broad-trust** | AWS IAM trust policies for GitHub OIDC that do not pin the `sub` claim to your repository, so any GitHub repo can assume the role |
| K3 | **script-injection** | Issue titles, PR bodies, branch names and commit messages pasted into `run:` with `${{ }}`, where they become shell code |
| K4 | **hardcoded-secret** | AWS keys, GitHub/Slack/Stripe/npm tokens, private keys and literal passwords written in the workflow |
| K5 | **unpinned-action** | Actions used by tag or branch, which their owner (or an attacker) can move, as in the tj-actions/changed-files attack of March 2025 |
| K6 | **excessive-permissions** | `write-all` tokens, or no `permissions:` block at all |

Each check, its severities and how to fix what it finds: [docs/RULES.md](docs/RULES.md).

## Use it in GitHub Actions

```yaml
# .github/workflows/kensa.yml
name: kensa
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # to upload results to code scanning
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: an2743055-coder/kensa@ad17004d7deafd928b65d6be83943beb3492a93b # v0.1.1
        with:
          fail-on: high # critical, high, medium, low, info or none
```

Findings appear under **Security → Code scanning** and on the changed lines
of pull requests. The step summary shows them as text. Code scanning is free
for public repositories; for private ones, set `upload-sarif: "false"` and
read the step summary.

Pinned by commit SHA, the action builds Kensa from that commit's source with
the runner's Go (preinstalled on GitHub-hosted runners; the step takes about
15 seconds), so the code that runs is the code you pinned. Used by a release
tag, or with `version: v0.1.1`, it downloads that release's binary instead
(about 2 seconds).

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | What to scan |
| `fail-on` | `high` | Fail the job at this severity or above (`none` never fails) |
| `min-severity` | `info` | Leave out findings below this |
| `upload-sarif` | `true` | Send results to code scanning |
| `sarif-file` | `kensa.sarif` | Where the SARIF report is written |
| `version` | | A release to download (`v0.1.1`) instead of building the pinned commit |

To upload the SARIF report yourself, for example with other results:

```yaml
      - uses: an2743055-coder/kensa@ad17004d7deafd928b65d6be83943beb3492a93b # v0.1.1
        with:
          upload-sarif: "false"
          fail-on: none
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: kensa.sarif
          category: kensa
```

## Use it on your machine

### Install

**Linux and macOS**, into `~/.local/bin`:

```sh
curl -sSfL https://raw.githubusercontent.com/an2743055-coder/kensa/main/install.sh | sh
```

**Windows** (PowerShell), into `%LOCALAPPDATA%\Programs\kensa`, added to
your user PATH:

```powershell
irm https://raw.githubusercontent.com/an2743055-coder/kensa/main/install.ps1 | iex
```

Both download the latest [release](https://github.com/an2743055-coder/kensa/releases)
binary for your system (Linux, macOS and Windows, amd64 and arm64) and check
it against the release's SHA-256 checksums before installing it. Set
`KENSA_VERSION=v0.1.2` for a given release, or `KENSA_INSTALL_DIR` for
another folder.

**From a clone**, the same scripts build that checkout when Go 1.24 or later
is installed (and download the release otherwise):

```sh
git clone https://github.com/an2743055-coder/kensa && cd kensa
./install.sh          # Linux, macOS
.\install.ps1         # Windows
```

**With Go**: `go install github.com/an2743055-coder/kensa/cmd/kensa@latest`
(into `$(go env GOPATH)/bin`).

**With Docker**, nothing to install; the image is a few MB and runs on
amd64 and arm64:

```sh
docker run --rm -v "$PWD:/src" ghcr.io/an2743055-coder/kensa scan
docker run --rm -v "$PWD:/src" ghcr.io/an2743055-coder/kensa scan -format sarif > kensa.sarif
```

In PowerShell, use `-v "${PWD}:/src"`. The container runs as an
unprivileged user, so write reports to standard output as above rather than
with `-o`.

### Run

```sh
kensa scan                          # the current repository
kensa scan -format json path/to/repo
kensa scan -format sarif -o kensa.sarif
kensa scan -repo owner/name         # a GitHub repository, without cloning (set GITHUB_TOKEN for more API requests)
kensa rules                         # list the checks
```

Exit codes: `0` nothing at or above `-fail-on`, `1` findings at or above it,
`2` the scan failed.

To accept a finding, add `kensa:ignore` with its ID on that line or the line
above, ideally with a reason:

```yaml
- uses: actions/setup-node@v4 # kensa:ignore K5 (GitHub's own action, updated by Dependabot)
```

## How it works

```text
 workflow files ─┐
                 ├─► loader ─► rule engine (K1–K6) ─► kensa:ignore filter ─► text / JSON / SARIF
 trust policies ─┘
```

- **Loader** ([internal/workflow](internal/workflow/workflow.go)): reads YAML as
  nodes, not structs, so every value keeps its line and column, and every shape
  GitHub accepts (`on: push`, `on: [a, b]`, `on: {a: ...}`, anchors) works.
- **Expressions** ([internal/expr](internal/expr/expr.go)): finds each `${{ }}`
  (a `}}` inside a quoted string does not end it) and lists the values it reads,
  normalizing `github.event['issue']['title']` and `commits[0]` to
  `github.event.issue.title` and `commits.*`.
- **Rules** ([internal/rules](internal/rules)): one file per check. K3 knows
  which event carries which untrusted value, so an issue title in a workflow
  that only runs on `push` (where it is always empty) is not reported.
- **Reports** ([internal/report](internal/report/report.go)): SARIF 2.1.0 with
  `security-severity` scores, which GitHub uses to label alerts critical to low.

## How it is tested

- **A corpus of real-world shapes**: [testdata/](testdata) has at least 5 files
  per rule that must be flagged and 5 that must not. Each bad file marks the
  exact line and severity it expects (`# want: K1:critical`). The test fails on
  any missing *or extra* finding, across all rules.
- **Credential formats** are tested with fake tokens built at run time, so this
  repository holds no strings that look like real secrets.
- **Fuzzing**: the expression parser and every rule run on random input in CI;
  they must never panic.
- **CLI tests**: exit codes, flags, suppression comments, and the SARIF fields
  code scanning requires.
- **Recall set**: [testdata/recall/](testdata/recall) has 87 minimal
  vulnerable repositories written from public write-ups, scanned as
  `kensa scan` would scan them. CI fails if one Kensa finds goes missing, or
  if the results below change without [docs/RESULTS.md](docs/RESULTS.md).
- **Self-scan**: CI runs this repository's own action on its own workflows,
  with `fail-on: low`, and installs it both ways (built from source, and the
  release binary).
- **Real-world review**: see below.

## Measured results

- **Recall: 75 of 87 known problems found (86%).** The 87 cases come from
  GitHub Security Lab, CodeQL, Datadog Security Labs and GitHub's
  documentation. v0.1.1 found 69 (80%); five of its misses are fixed in
  v0.1.2. The 12 left are listed with reasons: mostly values passed between
  files or steps (reusable workflow inputs, composite actions, artifacts,
  step outputs) and passwords with no known format.
- **Precision: 47 of 49 findings correct (96%)**, up from 60% (28 of 47)
  after fixing the five kinds of false positive a hand review found. Kensa
  scanned the workflows of GitHub's 150 most-starred repositories (2,304
  files, all parsed).
- **59% of those repositories** use at least one action by tag instead of a
  commit SHA; **54%** have workflows whose jobs get the default token.

Details, cautions and totals (no repository named): [docs/RESULTS.md](docs/RESULTS.md).

## Limits

- GitHub Actions only (not GitLab CI, Jenkins, ...). AWS only for trust
  policies, and not in Terraform files yet.
- It reads files, not the repository's settings: it cannot see the default
  token permissions or branch protection, which is why K6 without a
  `permissions:` block is only `low`.
- Static analysis cannot follow values through every step output or matrix,
  from a caller into a reusable workflow's inputs, or through build
  artifacts. Where Kensa cannot tell (a checkout `ref` from a step output),
  it says `info` instead of guessing.
- Composite actions (`action.yml`) are not scanned yet.
- Credentials are found by known format (AWS, GitHub, Slack, Stripe, Google,
  npm, private keys) or by a secret-like name in `env:`, `with:` or a
  registry's `credentials:`; others, such as a password on a command line,
  are missed.

## License

MIT
