# Kensa: measured results

Two measurements, each reproducible from this repository:

- **Recall** (what Kensa misses): 87 minimal vulnerable repositories,
  written from public write-ups. Kensa finds **75 of 87 (86%)**
  (v0.1.2: 74 of 86).
- **Precision** (how many findings are right): Kensa scanned the workflows of
  GitHub's 150 most-starred repositories and its findings were checked by
  hand: **47 of 49 correct (96%)**.

## Recall: what Kensa misses

[testdata/recall](../testdata/recall) holds 87 minimal repositories, each with
one known problem for one check. They were written from public write-ups and
GitHub's documentation (GitHub Security Lab's *Keeping your GitHub Actions and
workflows secure* series, CodeQL query help, Datadog Security Labs, GitHub's
secret scanning patterns, CVE-2025-30066 and CVE-2025-30154); the README
there gives the source of each case. No case is copied from, or names, a real
repository. The set covers the shapes the write-ups describe, including ones
Kensa does not read (Terraform, composite actions).

A case counts as found when Kensa reports its check anywhere in the case, at
any severity. `go test ./internal/scan -run TestRecall -v` scans every case
and lists the result; CI fails if a case changes from found to missed (or
back) without this page being updated.

| Check | Cases | Found | Recall | Severity of what was found |
|---|---|---|---|---|
| K1 dangerous-checkout | 16 | 14 | 88% | 11 critical, 1 high, 1 medium, 1 info |
| K2 oidc-broad-trust | 13 | 12 | 92% | 7 critical, 4 medium, 1 low |
| K3 script-injection | 24 | 21 | 88% | 14 high, 7 medium |
| K4 hardcoded-secret | 17 | 13 | 76% | 9 high, 4 medium |
| K5 unpinned-action | 10 | 9 | 90% | 7 high, 1 medium, 1 low |
| K6 excessive-permissions | 7 | 6 | 86% | 3 medium, 3 low |
| **All** | **87** | **75** | **86%** | |

### Before and after

The set was first run on v0.1.1, unchanged: it found **69 of 86 (80%)**.
To reproduce that, put back the v0.1.1 rules and run the test, which then
fails on the five fixed cases and prints the v0.1.1 table:
`git checkout v0.1.1 -- internal/rules/k1_checkout.go internal/rules/k3_injection.go internal/rules/k4_secrets.go internal/rules/k6_permissions.go && go test ./internal/scan -run TestRecall`.

Five of the 17 misses were cheap to fix and are fixed in v0.1.2:

| Check | v0.1.1 | v0.1.2 | Fixed |
|---|---|---|---|
| K1 | 12 / 15 | 13 / 15 | `git fetch origin <PR head SHA>` then `git checkout` (only fetches of `pull/N` were recognised) |
| K2 | 12 / 13 | 12 / 13 | |
| K3 | 20 / 24 | 21 / 24 | a body or commit message read through `env:` and written to `GITHUB_ENV`, where a line break sets any variable for later steps |
| K4 | 11 / 17 | 13 / 17 | a registry password in a job container's `credentials:` (skipped with the container's `env:`); a token as a trigger input's default (everything under `on:` was skipped) |
| K5 | 9 / 10 | 9 / 10 | |
| K6 | 5 / 7 | 6 / 7 | a job calling a reusable workflow of the same repository when neither sets permissions |
| **All** | **69 / 86 (80%)** | **74 / 86 (86%)** | |

Each fix also has a must-flag and a must-not-flag file in the test corpus.
On the 150 repositories below, the fixes add 13 findings, all checked by hand
and all correct (see [the real-world scan](#what-v012-changed)).

### After v0.1.2: gates and checkout's own protection

Two changes to K1 and K3, from reading the workflows of 100 active projects
by hand (see [below](#a-second-check-100-active-projects)):

- **Gates are read as logic, not as words.** v0.1.2 skipped a `workflow_run`
  job when its `if:` merely contained `workflow_run.event == 'push'`, even as
  one side of `||`. Now every path through the condition must be gated. That
  is a recall fix: the new case `K1/workflow-run-gate-or` (`event == 'push'
  || conclusion == 'success'`, which lets a fork's run through) was missed by
  v0.1.2 and is found now. The same reading adds two gates for
  `pull_request_target` (a branch of this repository; a merged pull request),
  counts gates on jobs listed in `needs:`, and lets K3 drop the events a gate
  rules out.
- **actions/checkout now refuses fork code** in `pull_request_target` and
  `workflow_run` runs unless a step sets `allow-unsafe-pr-checkout: true`
  (v7, and backports down to v2 that the major tags point to; see
  [RULES.md](RULES.md#k1)). Kensa no longer reports checkouts that checkout
  itself refuses. Nine K1 cases used `actions/checkout` v7.0.1 without the
  opt-in, so on today's GitHub their checkout fails before any fork code
  runs. Each now sets `allow-unsafe-pr-checkout: true`, the form a vulnerable
  workflow must take today; they are found as before.

### The 12 misses

| Case | Why Kensa misses it |
|---|---|
| `K1/reusable-checkout-input` | The PR's SHA reaches the checkout through a reusable workflow's input. Kensa does not follow values from a caller into the workflow it calls. |
| `K1/workflow-run-artifact-exec` | Nothing is checked out: the fork's files arrive as a build artifact that a script then runs. Kensa does not track artifacts. |
| `K2/terraform` | Terraform files are not read (a documented limit). |
| `K3/composite-action` | The injection is in a composite action (`action.yml`), which Kensa does not scan (a documented limit). |
| `K3/reusable-input` | The PR title reaches the script through a reusable workflow's input, which Kensa does not follow. |
| `K3/step-output` | The title passes through a step output before reaching the script. Kensa does not follow step outputs. |
| `K4/basic-auth-url-run` | A password in a URL has no known format and no secret-like name to go by. |
| `K4/docker-login-run` | Likewise for a password on a `docker login -p` command line. |
| `K4/gitlab-token-run` | GitLab tokens are not among the formats Kensa knows, and in a script there is no name to go by. |
| `K4/short-password-env` | By design: a literal under a secret-like name is reported only when it has 12+ characters mixing letters and digits, which keeps false alarms rare. |
| `K5/composite-inner` | The tag is in a composite action, which Kensa does not scan (the path of CVE-2025-30154). |
| `K6/all-scopes-write` | Every scope is listed as `write`, which is `write-all` spelled out. Kensa reports only `write-all`; which write scopes a job needs depends on what it does. |

The most important gaps are the cross-file ones (reusable workflow inputs,
composite actions) and artifacts, all common in real pwn-request and
injection reports.

### Cautions

- The cases were written knowing how Kensa works. They follow the write-ups
  and include shapes Kensa was known not to handle, but a set written by
  someone else would be a fairer test.
- The five fixes were made after seeing the cases, so the v0.1.2 number is
  measured on the set that guided them. The v0.1.1 number (80%) is the one
  measured before any change.
- "Found" means reported at any severity. One K1 case (a SHA read from the API
  into a step output) is found only as `info`, which asks for a check by hand.
  K5 and K6 findings are often `low` or `medium` by design. With the default
  `fail-on: high` none of these fail the job.
- 86 small, one-problem cases are not a sample of real repositories: this
  says which shapes Kensa recognises, not what share of real problems it
  would find.

## Precision: 150 popular repositories

In December 2026 Kensa scanned the GitHub Actions workflows of the 150
most-starred, non-archived public repositories, then a sample of its findings
was checked by hand. This section has totals only. No repository is named:
real problems go to their owners privately.

Reproduce it with `scripts/scan-top.sh OUT 150` and `scripts/summarize.py OUT`.

### What was scanned

- 150 repositories, 125 of them with workflows
- 2,304 workflow files, **all parsed** (0 errors)
- about 1 GitHub API request per repository (files come from
  raw.githubusercontent.com, which has no rate limit)

### Findings (v0.1.2)

| Rule | Findings | critical | high | medium | low | info | Repos affected |
|---|---|---|---|---|---|---|---|
| K1 dangerous-checkout | 19 | 3 | 1 | 2 |  | 13 | 8 of 125 |
| K2 oidc-broad-trust | 0 |  |  |  |  |  | 0 of 125 |
| K3 script-injection | 4 |  |  | 4 |  |  | 2 of 125 |
| K4 hardcoded-secret | 1 |  |  | 1 |  |  | 1 of 125 |
| K5 unpinned-action | 3,771 |  | 1,015 | 3 | 2,753 |  | 74 of 125 |
| K6 excessive-permissions | 325 |  |  | 7 | 318 |  | 67 of 125 |

What stands out:

- **Pinning is rare.** 74 of the 125 repositories (59%) use at least one
  action by tag. 1,015 of those uses are third-party actions, the case behind
  the tj-actions/changed-files attack of March 2025.
- **Most workflows still trust the default token.** 67 repositories (54%) have
  workflow files with no `permissions:` block whose jobs get the default token.
- **Pull request code with privileges is uncommon but real.** 3 critical K1
  findings in 2 repositories run a fork's code in a privileged workflow; both
  have custom mitigations (separate verification jobs, no secrets in the job),
  which a reviewer has to check by hand.
- **K2 found nothing** because trust policies rarely live in these
  repositories (they are in infrastructure repositories), and remote scans
  only fetch `.github/workflows`.

### What v0.1.2 changed

The same 150 repositories were scanned with v0.1.1 and v0.1.2 on the same
day. The only differences are K6:

- **13 new `low` findings in 5 repositories**, from the reusable-workflow
  fix. All 13 were checked by hand against the files: in each, a workflow
  with no `permissions:` calls a reusable workflow of the same repository
  that sets none either, so the called jobs get the default token. 13 of 13
  are correct.
- 17 existing findings now also name the jobs that call such workflows.
- One more repository has a K6 finding (66 → 67 of 125).

The K1, K3 and K4 fixes found nothing new in these repositories. With v0.1.1
the totals were the same as above except K6: 312 findings (305 `low`), 66
repositories.

### A second check: 100 active projects

After v0.1.2, Kensa scanned the workflows of 100 active projects with at
least 3,000 stars and open "good first issue" labels, 20 each in Go, Python,
TypeScript, JavaScript and Rust (1,671 files, all parsed). Every K1 and K3
finding of severity `medium` or worse was read by hand, with v0.1.2 and with
the changes above:

| | v0.1.2 | now |
|---|---|---|
| K1 critical | 15 | 12 |
| K1 high | 8 | 7 |
| K1 medium | 2 | 1 |
| K1 info | 19 | 17 |
| K3 high | 6 | 5 |
| K3 medium | 6 | 6 |

- **9 findings removed, all 9 correctly**: 3 checkouts that actions/checkout
  refuses (a major tag or v7.0.1 without the opt-in), 2 jobs gated to this
  repository's own branches, 1 to merged pull requests, 2 `workflow_run` jobs
  gated to pushes on one side of `||` and manual runs on the other, and 1 K3
  finding behind the same kind of gate.
- **1 critical lowered to high**: a job that `needs:` a job gated on a
  maintainer's comment.
- **1 new critical**, which v0.1.2 skipped because the gate's words appeared
  in the condition: `event == 'push' || event == 'pull_request'` lets fork
  runs through, and the job opts in to checking out the fork's commit. Its
  maintainers document that later steps only read the files; whether any of
  them executes fork content needs a closer look, so it is not counted as a
  confirmed problem.

K2, K4, K5 and K6 findings did not change.

### Precision, checked by hand

A finding is correct when the code really has the problem the message
describes. `info` findings ("check this by hand") are not counted.

| Rule | v1 | v2 |
|---|---|---|
| K1 dangerous-checkout | 4 / 13 | 4 / 6 |
| K3 script-injection | 5 / 5 | 4 / 4 |
| K4 hardcoded-secret | 1 / 9 | 1 / 1 |
| K5 unpinned-action | 10 / 10 | 20 / 20 |
| K6 excessive-permissions | 8 / 10 | 18 / 18 |
| **All** | **28 / 47 (60%)** | **47 / 49 (96%)** |

**v1** is the first version of the rules, **v2** the version after the fixes
below (released as v0.1.0 and v0.1.1). The 13 findings v0.1.2 adds are not in
this table; all 13 are correct (see above).

**v1** was a sample of 50 findings: every K1 (except `info`), K3 and K4
finding, plus 3 random K1 `info` and random K5 and K6 findings.

The false positives fell into five groups, each fixed in general and added to
the test corpus so it cannot come back:

| False positive | Fix |
|---|---|
| A `workflow_run` workflow checking out `head_sha`, fired by a workflow that never runs for pull requests | K1 looks up the triggering workflow in the same scan and checks its triggers |
| A job limited to the repository's own pushes (`workflow_run.event == 'push'`) | K1 recognizes these gates |
| `git fetch pull/N/head` followed only by `git show` / `git diff` / `git merge-base` (PR commits read as data) | K1 needs a checkout, merge or reset of the fetched commits |
| Throwaway test credentials (`E2E_ADMIN_PASSWORD: E2eAdmin12345`) | K4 skips names that mark test values |
| Reusable workflows (`on: workflow_call`) with no `permissions:` | K6 skips them: they get their caller's permissions |

**v2** counts: every K1, K3 and K4 finding of the v2 scan (a complete count, not
a sample), plus the v1 K5/K6 sample and 20 fresh random K5/K6 findings.

Two cautions about the v2 number. The K1, K3 and K4 findings are the same ones
used to find the fixes, which can flatter the result; the 20 fresh K5/K6
findings (all correct) are the unbiased part. And precision says nothing about
what Kensa misses: for that, see [recall](#recall-what-kensa-misses) above.

The two remaining wrong findings are K1 `medium`: workflows that check out a
pull request with `sparse-checkout: README.md`, so no code can be present.
Every correct finding of v1 is still reported by v2.
