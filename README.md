# Kensa

[![ci](https://github.com/an2743055-coder/kensa/actions/workflows/ci.yml/badge.svg)](https://github.com/an2743055-coder/kensa/actions/workflows/ci.yml)

Kensa (検査, "inspection") finds security problems in GitHub Actions
workflows, the ones behind real supply-chain attacks: pull request code run
with secrets, script injection through issue titles, actions that can be
swapped under you, and AWS roles that any GitHub repository can assume.

It is a single Go binary and a GitHub Action. It runs in CI and reports
findings in the repository's **Security** tab and as annotations on pull
requests. No server, no account, no data leaves the runner.

```text
$ kensa scan .
.github/workflows/preview.yml:12:16: CRITICAL K1 dangerous-checkout pull_request_target workflow: step "actions/checkout" checks out github.event.pull_request.head.sha (with.ref), and later steps run code from it
    fix: Use the pull_request trigger for building and testing PR code. If a privileged step is needed, split it into a workflow_run workflow that only reads results, never code.
.github/workflows/triage.yml:13:17: HIGH K3 script-injection run in step "step 1" reads github.event.issue.title, which outsiders control (trigger: issues); this trigger runs with the repository's secrets and a token that can write
    fix: Add `ISSUE_TITLE: ${{ github.event.issue.title }}` under the step's env: and use "$ISSUE_TITLE" in the script instead.

kensa: 2 file(s) scanned, 1 critical, 1 high
```

## Checks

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
      - uses: an2743055-coder/kensa@v0.1.0
        with:
          fail-on: high # critical, high, medium, low, info or none
```

Findings appear under **Security → Code scanning** and on the changed lines
of pull requests. The step summary shows them as text. Code scanning is free
for public repositories; for private ones, set `upload-sarif: "false"` and
read the step summary.

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | What to scan |
| `fail-on` | `high` | Fail the job at this severity or above (`none` never fails) |
| `min-severity` | `info` | Leave out findings below this |
| `upload-sarif` | `true` | Send results to code scanning |
| `sarif-file` | `kensa.sarif` | Where the SARIF report is written |

## Use it on your machine

```sh
go install github.com/an2743055-coder/kensa/cmd/kensa@latest

kensa scan                          # the current repository
kensa scan -format json path/to/repo
kensa scan -format sarif -o kensa.sarif
kensa scan -repo owner/name         # a GitHub repository, without cloning (set GITHUB_TOKEN for more API requests)
kensa rules                         # list the checks
```

Exit codes: `0` nothing at or above `-fail-on`, `1` findings at or above it,
`2` the scan failed. Binaries for Linux, macOS and Windows are attached to
each [release](https://github.com/an2743055-coder/kensa/releases).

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
- **Self-scan**: CI runs this repository's own action on its own workflows,
  with `fail-on: low`.
- **Real-world review**: see below.

## Tested on 150 popular repositories

Kensa scanned the workflows of GitHub's 150 most-starred repositories (2,304
workflow files, all parsed), and its findings were checked by hand.

- **Precision rose from 60% to 96%** (28/47 to 47/49 correct findings) after
  fixing the five kinds of false positive the review found, including
  cross-file analysis of `workflow_run` triggers.
- **59% of the repositories** use at least one action by tag instead of a
  commit SHA; **53%** have workflows with no `permissions:` block.

Totals only, no repository named: [docs/RESULTS.md](docs/RESULTS.md).

## Limits

- GitHub Actions only (not GitLab CI, Jenkins, ...). AWS only for trust
  policies, and not in Terraform files yet.
- It reads files, not the repository's settings: it cannot see the default
  token permissions or branch protection, which is why K6 without a
  `permissions:` block is only `low`.
- Static analysis cannot follow values through every step output or matrix.
  Where Kensa cannot tell (a checkout `ref` from a step output), it says
  `info` instead of guessing.
- Composite actions (`action.yml`) are not scanned yet.

## License

MIT
