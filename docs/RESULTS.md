# Kensa on 150 popular repositories

In December 2026 Kensa scanned the GitHub Actions workflows of the 150
most-starred, non-archived public repositories, then a sample of its findings
was checked by hand. This page has totals only. No repository is named: real
problems go to their owners privately.

Reproduce it with `scripts/scan-top.sh OUT 150` and `scripts/summarize.py OUT`.

## What was scanned

- 150 repositories, 125 of them with workflows
- 2,304 workflow files, **all parsed** (0 errors)
- about 1 GitHub API request per repository (files come from
  raw.githubusercontent.com, which has no rate limit)

## Findings (v2)

| Rule | Findings | critical | high | medium | low | info | Repos affected |
|---|---|---|---|---|---|---|---|
| K1 dangerous-checkout | 19 | 3 | 1 | 2 |  | 13 | 8 of 125 |
| K2 oidc-broad-trust | 0 |  |  |  |  |  | 0 of 125 |
| K3 script-injection | 4 |  |  | 4 |  |  | 2 of 125 |
| K4 hardcoded-secret | 1 |  |  | 1 |  |  | 1 of 125 |
| K5 unpinned-action | 3,771 |  | 1,015 | 3 | 2,753 |  | 74 of 125 |
| K6 excessive-permissions | 312 |  |  | 7 | 305 |  | 66 of 125 |

What stands out:

- **Pinning is rare.** 74 of the 125 repositories (59%) use at least one
  action by tag. 1,015 of those uses are third-party actions, the case behind
  the tj-actions/changed-files attack of March 2025.
- **Most workflows still trust the default token.** 66 repositories (53%) have
  workflow files with no `permissions:` block.
- **Pull request code with privileges is uncommon but real.** 3 critical K1
  findings in 2 repositories run a fork's code in a privileged workflow; both
  have custom mitigations (separate verification jobs, no secrets in the job),
  which a reviewer has to check by hand.
- **K2 found nothing** because trust policies rarely live in these
  repositories (they are in infrastructure repositories), and remote scans
  only fetch `.github/workflows`.

## Precision, checked by hand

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
what Kensa misses: for that, the corpus in `testdata/` is the only measure.

The two remaining wrong findings are K1 `medium`: workflows that check out a
pull request with `sparse-checkout: README.md`, so no code can be present.
Every correct finding of v1 is still reported by v2.
