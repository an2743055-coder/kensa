# Recall set

Minimal repositories with one known security problem each, used to measure
what Kensa misses. Results: [docs/RESULTS.md](../../docs/RESULTS.md#recall-what-kensa-misses).

- `K<n>/<case>/` is a repository as `kensa scan <case>` sees it: workflows in
  `.github/workflows/`, trust policies and other files where a real
  repository would keep them. The problem belongs to check `K<n>`.
- The cases were written from public write-ups and GitHub's documentation,
  listed below. None is copied from a real repository, and no real
  repository is named. Actions are `example-org/...`, accounts `acme-corp`.
- `FAKE_SECRET(name)` is replaced with a fake credential in a real format at
  test time (`internal/scan/recall_test.go`), so this repository holds no text
  that secret scanners would stop.
- `go test ./internal/scan -run TestRecall -v` scans each case and lists
  what Kensa found. A case counts as found when Kensa reports its check
  anywhere in the case, at any severity. The test fails if a case outside
  the known misses is missed, if a known miss starts being found, or if the
  table in docs/RESULTS.md is out of date.

To add a case, add a directory, run the test, and update `knownMisses` and
docs/RESULTS.md as it says.

## Sources

| Key | Source |
|---|---|
| GHSL-1 | GitHub Security Lab, [Keeping your GitHub Actions and workflows secure Part 1: Preventing pwn requests](https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/) (2021) |
| GHSL-2 | GitHub Security Lab, [Part 2: Untrusted input](https://securitylab.github.com/resources/github-actions-untrusted-input/) (2021) |
| GHSL-4 | GitHub Security Lab, [Part 4: New vulnerability patterns and mitigation strategies](https://securitylab.github.com/resources/github-actions-new-patterns-and-mitigations/) (2025) |
| DOCS-USE | GitHub Docs, [Secure use reference](https://docs.github.com/en/actions/reference/security/secure-use) (formerly "Security hardening for GitHub Actions"): the list of untrusted inputs, pinning to a full-length commit SHA |
| DOCS-PERMS | GitHub Docs, [Use GITHUB_TOKEN for authentication in workflows](https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/controlling-permissions-for-github_token) |
| DOCS-REUSE | GitHub Docs, [Reusing workflow configurations](https://docs.github.com/en/actions/reference/workflows-and-actions/reusable-workflows): inputs, `secrets: inherit`, and "the `GITHUB_TOKEN` permissions passed from the caller workflow can be only downgraded" |
| CODEQL-ENV | CodeQL query help, [Environment variable built from user-controlled sources](https://codeql.github.com/codeql-query-help/actions/actions-envvar-injection-critical/) (`actions/envvar-injection`) |
| DOCS-SECRETS | GitHub Docs, [Supported secret scanning patterns](https://docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns) |
| DOCS-OIDC | GitHub Docs, [Configuring OpenID Connect in Amazon Web Services](https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/configuring-openid-connect-in-amazon-web-services) |
| DD-OIDC | Datadog Security Labs, [No keys attached: Exploring GitHub-to-AWS keyless authentication flaws](https://securitylabs.datadoghq.com/articles/exploring-github-to-aws-keyless-authentication-flaws/) (2023) |
| CVE-2025-30066 | An action's version tags were moved to a commit that printed CI secrets to logs (March 2025) |
| CVE-2025-30154 | An action's tag was moved to malicious code, reaching other projects through composite actions that used it (March 2025) |
| CWE-798 | [Use of Hard-coded Credentials](https://cwe.mitre.org/data/definitions/798.html) |

## Cases

### K1 dangerous-checkout (16)

| Case | Problem | Source |
|---|---|---|
| prt-head-sha-npm | `pull_request_target` checks out `head.sha`, then `npm ci` | GHSL-1 |
| prt-head-ref-repo | checks out the fork by `head.repo.full_name` and `head.ref`, then `make` | GHSL-1 |
| prt-merge-ref | checks out `refs/pull/N/merge`, then a script | GHSL-1 |
| prt-label-gate | as above, behind a `safe to test` label | GHSL-1, GHSL-4 |
| prt-local-action | checks out the fork, then runs a local action from it | GHSL-1 |
| prt-checkout-path-pip | checks out the fork into `pr/`, then `pip install ./pr` | GHSL-1 |
| prt-docker-build-action | checks out the fork, then a published action builds its Dockerfile | GHSL-1 |
| prt-git-fetch-sha | `git fetch origin <head.sha>` and `git checkout FETCH_HEAD` in a script | GHSL-1 |
| issue-comment-gh-pr-checkout | a `/test` comment runs `gh pr checkout`, then `make test` | GHSL-4 |
| issue-comment-api-head-sha | the head SHA comes from the API through a step output, then is checked out | GHSL-4 |
| issue-comment-git-fetch | a `/build` comment fetches `pull/N/head` and checks it out | GHSL-4 |
| workflow-run-head-sha | `workflow_run` (fired by a `pull_request` workflow) checks out `head_sha` and builds | GHSL-1 |
| workflow-run-gate-or | the same, behind `if: event == 'push' \|\| conclusion == 'success'`, which a fork's successful run passes | GHSL-1 |
| workflow-run-head-branch-repo | the same, by the fork's repository and branch name | GHSL-1 |
| workflow-run-artifact-exec | `workflow_run` downloads the PR build's artifact and runs a script from it | GHSL-1, GHSL-4 |
| reusable-checkout-input | `pull_request_target` passes `head.sha` and its secrets to a reusable workflow that checks it out and runs it | GHSL-1, DOCS-REUSE |

### K2 oidc-broad-trust (13)

| Case | Problem | Source |
|---|---|---|
| no-condition | IAM trust policy with no condition | DD-OIDC |
| aud-only | only the `aud` claim is checked | DD-OIDC, DOCS-OIDC |
| sub-star | `sub` is `*` | DD-OIDC |
| sub-repo-star | `sub` is `repo:*` | DD-OIDC |
| owner-prefix | `repo:acme-corp*` also matches other owners' names | DD-OIDC |
| owner-wide | `repo:acme-corp/*`: any repository of the owner | DOCS-OIDC |
| repo-any-ref | `repo:acme-corp/app:*`: any branch, tag or pull request | DOCS-OIDC |
| mid-wildcard | `repo:acme-corp/*:ref:refs/heads/main` | DOCS-OIDC |
| list-with-broad-entry | a list of `sub` values with one owner-wide entry | DOCS-OIDC |
| action-list | no condition, `Action` given as a list | DD-OIDC |
| cloudformation | CloudFormation template with `!Sub` principal, `aud` only | DD-OIDC |
| cdk-synth | CDK output (`cdk.out`), `Fn::Join` principal, owner-wide `sub` | DOCS-OIDC |
| terraform | Terraform `aws_iam_role` with `aud` only | DD-OIDC |

### K3 script-injection (24)

| Case | Problem | Source |
|---|---|---|
| issue-title | `issue.title` in `run:` (`issues`) | DOCS-USE |
| issue-body-github-script | `issue.body` in `actions/github-script` | GHSL-2 |
| pr-title-prt | `pull_request.title` (`pull_request_target`) | GHSL-2 |
| pr-body-pull-request | `pull_request.body` (`pull_request`) | DOCS-USE |
| comment-body | `comment.body` (`issue_comment`) | DOCS-USE |
| review-body | `review.body` (`pull_request_review`) | DOCS-USE |
| gollum-page-name | `pages[0].page_name` (`gollum`) | DOCS-USE |
| commits-message | `commits[0].message` (`push`) | DOCS-USE |
| head-commit-message | `head_commit.message` (`push`) | DOCS-USE |
| head-commit-author-email | `head_commit.author.email` (`push`) | DOCS-USE |
| head-commit-author-name | `head_commit.author.name` (`push`) | DOCS-USE |
| commits-author-email | `commits[0].author.email` (`push`) | DOCS-USE |
| pr-head-ref | `pull_request.head.ref` (`pull_request_target`) | DOCS-USE |
| pr-head-label | `pull_request.head.label` (`pull_request_target`) | DOCS-USE |
| pr-head-repo-default-branch | `pull_request.head.repo.default_branch` (`pull_request_target`) | DOCS-USE |
| head-ref-prt | `github.head_ref` (`pull_request_target`) | GHSL-2 |
| workflow-run-head-branch | `workflow_run.head_branch` (`workflow_run`) | GHSL-2 |
| discussion-title | `discussion.title` (`discussion`) | GHSL-2 |
| tojson-pull-request | `toJSON(github.event.pull_request)` (`pull_request_target`) | GHSL-2 |
| github-env-expression | `issue.title` written to `GITHUB_ENV` with `${{ }}` | CODEQL-ENV |
| env-var-to-github-env | a comment read through `env:`, written to `GITHUB_ENV` | CODEQL-ENV |
| step-output | a title read through `env:`, copied to a step output, pasted into a later script | GHSL-2 |
| composite-action | `github.head_ref` in a local composite action called by `pull_request_target` | GHSL-2 |
| reusable-input | `pull_request_target` passes the PR title to a reusable workflow that pastes it into a script | GHSL-2, DOCS-REUSE |

### K4 hardcoded-secret (17)

| Case | Problem | Source |
|---|---|---|
| aws-key-env | AWS access key pair in `env:` | CODEQL-ENV | CodeQL query help, [Environment variable built from user-controlled sources](https://codeql.github.com/codeql-query-help/actions/actions-envvar-injection-critical/) (`actions/envvar-injection`) |
| DOCS-SECRETS |
| github-pat-with | classic GitHub token in `with:` | CODEQL-ENV | CodeQL query help, [Environment variable built from user-controlled sources](https://codeql.github.com/codeql-query-help/actions/actions-envvar-injection-critical/) (`actions/envvar-injection`) |
| DOCS-SECRETS |
| github-fine-grained-pat-run | fine-grained GitHub token in a clone URL | CODEQL-ENV | CodeQL query help, [Environment variable built from user-controlled sources](https://codeql.github.com/codeql-query-help/actions/actions-envvar-injection-critical/) (`actions/envvar-injection`) |
| DOCS-SECRETS |
| slack-webhook-run | Slack webhook URL in `curl` | CODEQL-ENV | CodeQL query help, [Environment variable built from user-controlled sources](https://codeql.github.com/codeql-query-help/actions/actions-envvar-injection-critical/) (`actions/envvar-injection`) |
| DOCS-SECRETS |
| private-key-run | SSH private key written by a script | CODEQL-ENV | CodeQL query help, [Environment variable built from user-controlled sources](https://codeql.github.com/codeql-query-help/actions/actions-envvar-injection-critical/) (`actions/envvar-injection`) |
| DOCS-SECRETS |
| npm-token-run | npm token written to `.npmrc` | CODEQL-ENV | CodeQL query help, [Environment variable built from user-controlled sources](https://codeql.github.com/codeql-query-help/actions/actions-envvar-injection-critical/) (`actions/envvar-injection`) |
| DOCS-SECRETS |
| stripe-live-env | Stripe live key in `env:` | CODEQL-ENV | CodeQL query help, [Environment variable built from user-controlled sources](https://codeql.github.com/codeql-query-help/actions/actions-envvar-injection-critical/) (`actions/envvar-injection`) |
| DOCS-SECRETS |
| google-api-key-with | Google API key in `with:` | CODEQL-ENV | CodeQL query help, [Environment variable built from user-controlled sources](https://codeql.github.com/codeql-query-help/actions/actions-envvar-injection-critical/) (`actions/envvar-injection`) |
| DOCS-SECRETS |
| openai-key-env | OpenAI key in `env:` (no pattern for this format) | CODEQL-ENV | CodeQL query help, [Environment variable built from user-controlled sources](https://codeql.github.com/codeql-query-help/actions/actions-envvar-injection-critical/) (`actions/envvar-injection`) |
| DOCS-SECRETS |
| generic-password-env | database password in `env:` | CWE-798 |
| generic-token-with | API token in `with:` | CWE-798 |
| docker-login-run | password on a `docker login -p` command line | CWE-798 |
| basic-auth-url-run | password in a git remote URL | CWE-798 |
| gitlab-token-run | GitLab token in an API call | CODEQL-ENV | CodeQL query help, [Environment variable built from user-controlled sources](https://codeql.github.com/codeql-query-help/actions/actions-envvar-injection-critical/) (`actions/envvar-injection`) |
| DOCS-SECRETS |
| container-registry-password | password of the job container's private registry | CWE-798 |
| dispatch-input-default | GitHub token as a `workflow_dispatch` input's default | CODEQL-ENV | CodeQL query help, [Environment variable built from user-controlled sources](https://codeql.github.com/codeql-query-help/actions/actions-envvar-injection-critical/) (`actions/envvar-injection`) |
| DOCS-SECRETS |
| short-password-env | 8-character admin password in `env:` | CWE-798 |

### K5 unpinned-action (10)

| Case | Problem | Source |
|---|---|---|
| third-party-tag | third-party action by major tag | CVE-2025-30066 |
| third-party-semver-tag | by full version tag | CVE-2025-30066 |
| third-party-branch | by branch | CVE-2025-30066 |
| release-branch | by `release/v2` branch | CVE-2025-30066 |
| first-party-tag | `actions/checkout@v4` | DOCS-USE |
| subpath-action | action in a subdirectory, by tag | CVE-2025-30066 |
| docker-tag | `docker://` image by tag | DOCS-USE |
| short-sha | short commit SHA | DOCS-USE |
| reusable-workflow-tag | third-party reusable workflow by tag | CVE-2025-30066 |
| composite-inner | a local composite action uses a third-party action by tag | CVE-2025-30154 |

### K6 excessive-permissions (7)

| Case | Problem | Source |
|---|---|---|
| top-write-all | `permissions: write-all` on the workflow | DOCS-PERMS |
| job-write-all | `write-all` on a job | DOCS-PERMS |
| no-permissions | no `permissions:` anywhere | DOCS-PERMS |
| one-job-unset | one of two jobs without permissions | DOCS-PERMS |
| all-scopes-write | every scope listed as `write` | DOCS-PERMS |
| reusable-caller-write-all | a job calls a reusable workflow with `write-all` | DOCS-PERMS, DOCS-REUSE |
| reusable-caller-unset | neither the caller nor the called workflow sets permissions | DOCS-REUSE |
