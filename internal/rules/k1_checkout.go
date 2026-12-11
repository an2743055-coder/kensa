package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/an2743055-coder/kensa/internal/expr"
	"github.com/an2743055-coder/kensa/internal/workflow"
)

// DangerousCheckout (K1) finds privileged workflows that check out code
// from a pull request.
//
// pull_request_target, workflow_run and issue_comment run in the base
// repository, with its secrets and a token that can write. That is safe
// while they only run the base repository's own code. Checking out the
// pull request's head and then building or testing it runs the attacker's
// code (a changed package.json script, Makefile or test) with those secrets.
// This is the "pwn request" pattern.
type DangerousCheckout struct{}

func (DangerousCheckout) Meta() Meta {
	return Meta{
		ID:      "K1",
		Name:    "dangerous-checkout",
		Default: Critical,
		Summary: "A privileged workflow checks out pull request code",
		Description: "pull_request_target, workflow_run and issue_comment workflows run with secrets and a write token. " +
			"Checking out the PR head there and running anything from it lets a fork author run code with those secrets.",
	}
}

// headRefs are values that name the pull request's code.
var headRefs = []string{
	"github.event.pull_request.head.sha",
	"github.event.pull_request.head.ref",
	"github.event.pull_request.head.repo.full_name",
	"github.event.pull_request.merge_commit_sha",
	"github.event.pull_request.number",
	"github.event.number",
	"github.event.issue.number",
	"github.head_ref",
	"github.event.workflow_run.head_sha",
	"github.event.workflow_run.head_branch",
	"github.event.workflow_run.head_commit.id",
	"github.event.workflow_run.head_repository.full_name",
	"github.event.workflow_run.pull_requests.*.head.sha",
	"github.event.workflow_run.pull_requests.*.head.ref",
	"github.event.workflow_run.pull_requests.*.number",
}

// safeRefs are values that always name the base repository's own code.
var safeRefs = []string{
	"github.sha", "github.ref", "github.ref_name", "github.base_ref", "github.repository",
	"github.event.pull_request.base.sha", "github.event.pull_request.base.ref",
	"github.event.pull_request.base.repo.full_name", "github.event.repository.default_branch",
	"github.event.repository.full_name", "github.event.workflow_run.head_repository.default_branch",
}

var (
	pullRefPattern = regexp.MustCompile(`refs/pull/`)
	ghPRCheckout   = regexp.MustCompile(`\bgh\s+pr\s+checkout\b`)
	gitFetchPull   = regexp.MustCompile(`\bgit\s+fetch\b[^\n]*\bpull/`)
	gitFetchLine   = regexp.MustCompile(`\bgit\s+fetch\b[^\n]*`)
	// gitUseRef puts fetched commits into the working tree. Without it, a
	// fetch only reads PR commits as data (git show, git diff), which is safe.
	gitUseRef = regexp.MustCompile(`\bgit\s+(checkout|switch|merge|rebase|cherry-pick|reset\s+--hard|worktree\s+add)(\s|$)`)
	gateWords = regexp.MustCompile(`(?i)labels|author_association|github\.actor\b|github\.triggering_actor|permission`)
	// prTriggers are events whose runs check out a fork's code, so a
	// workflow_run fired by them carries the fork's head_sha.
	prTriggers = []string{"pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment"}
)

func (r DangerousCheckout) Check(w *workflow.Workflow) []Finding {
	trig := privilegedTrigger(w)
	if trig == "" {
		return nil
	}
	// A workflow_run is only dangerous if a workflow that fires it runs for
	// pull requests. Kensa looks for those workflows in the same scan.
	via, missing := "", ""
	if trig == "workflow_run" {
		via, missing = triggerSource(w)
		if via == "" && missing == "" {
			if !w.HasEvent("issue_comment") {
				return nil // every triggering workflow was found, and none runs for pull requests
			}
			trig = "issue_comment"
		}
	}
	prefix := trig + " workflow"
	if via != "" {
		prefix = fmt.Sprintf("workflow_run workflow (fired by %q, which runs for pull requests)", via)
	}

	var out []Finding
	for _, j := range w.Jobs {
		for i, s := range j.Steps {
			// Only runs for this repository's own branches, or for merged
			// pull requests: the code is not an outsider's.
			if gatedFor(w, j, s, trig, true) {
				continue
			}
			var reason string
			var at workflow.Pos
			unclear, sameScript := false, false

			switch {
			case s.Uses != nil && isCheckout(s.Uses.Str) && checkoutRefuses(w, s, trig):
				// actions/checkout itself refuses to check out this fork code.
			case s.Uses != nil && isCheckout(s.Uses.Str):
				for _, key := range []string{"ref", "repository"} {
					v, ok := s.With[key]
					if !ok {
						continue
					}
					if hit, ref := readsHead(v.Str); hit {
						reason, at = fmt.Sprintf("checks out %s (with.%s)", ref, key), v.Pos
						break
					} else if key == "ref" && hasUnknownRef(v.Str) {
						reason, at, unclear = fmt.Sprintf("checks out ref %q, which Kensa cannot resolve", v.Str), v.Pos, true
					}
				}
			case s.Run != nil:
				if loc := prCheckoutIn(s.Run.Str); loc != nil {
					text := s.Run.Str[loc[0]:loc[1]]
					reason, at = fmt.Sprintf("checks out pull request code with %q", text), w.Locate(*s.Run, loc[0], text)
					// Commands after it in the same script run inside that checkout.
					sameScript = strings.Contains(strings.TrimRight(s.Run.Str[loc[1]:], " \n"), "\n")
				}
			}
			if reason == "" {
				continue
			}

			if unclear {
				out = append(out, finding(r.Meta(), Info, w.Path, at,
					fmt.Sprintf("%s: step %q %s; check by hand that it is not pull request code", prefix, s.Label(), reason),
					"If this can be a pull request's commit, do not run anything from the checkout in this workflow."))
				continue
			}
			if missing != "" {
				out = append(out, finding(r.Meta(), Info, w.Path, at,
					fmt.Sprintf("workflow_run workflow: step %q %s; it is fired by %q, which is not in this scan, and is dangerous only if that workflow runs for pull requests",
						s.Label(), reason, missing),
					"If the triggering workflow runs for pull requests, do not run anything from this checkout."))
				continue
			}

			kind, action := "code", ""
			if !sameScript {
				kind, action = runsAfter(j.Steps[i+1:])
			}
			if kind == "none" {
				continue // checked out but nothing runs: the files are only read
			}
			gated := stepOnlyIf(w, j, s, gateWords.MatchString)
			sev, tail := Critical, "and later steps run code from it"
			switch {
			case kind == "action":
				sev, tail = Medium, fmt.Sprintf("and a later action (%s) may run code from it, for example a build or install", action)
			case j.Environment != "":
				sev, tail = High, fmt.Sprintf("and later steps run code from it; the job needs the %q environment, so a reviewer's approval may be required first", j.Environment)
			case gated:
				sev, tail = High, "and later steps run code from it; it is gated on a label, actor or permission check, which a fork author can race by pushing after the check"
			}
			out = append(out, finding(r.Meta(), sev, w.Path, at,
				fmt.Sprintf("%s: step %q %s, %s", prefix, s.Label(), reason, tail),
				"Use the pull_request trigger for building and testing PR code. If a privileged step is needed, "+
					"split it into a workflow_run workflow that only reads results, never code."))
		}
	}
	return out
}

// prCheckoutIn finds a command in a script that puts pull request code in
// the working tree: gh pr checkout, or a fetch of pull/... or of the pull
// request's head (git fetch origin ${{ github.event.pull_request.head.sha }})
// followed by a checkout, merge or reset.
func prCheckoutIn(script string) []int {
	if loc := ghPRCheckout.FindStringIndex(script); loc != nil {
		return loc
	}
	if loc := gitFetchPull.FindStringIndex(script); loc != nil && gitUseRef.MatchString(script[loc[1]:]) {
		return loc
	}
	for _, loc := range gitFetchLine.FindAllStringIndex(script, -1) {
		if hit, _ := readsHead(script[loc[0]:loc[1]]); hit && gitUseRef.MatchString(script[loc[1]:]) {
			return loc
		}
	}
	return nil
}

// triggerSource finds, among the workflows that fire this workflow_run, one
// that runs for pull requests (via), or one not found in this scan (missing).
func triggerSource(w *workflow.Workflow) (via, missing string) {
	if len(w.RunSources) == 0 {
		return "", "(no workflows listed)"
	}
	for _, name := range w.RunSources {
		src, ok := w.Repo.Lookup(name)
		switch {
		case !ok:
			missing = name
		case src.HasEvent(prTriggers...):
			return name, ""
		}
	}
	return "", missing
}

func privilegedTrigger(w *workflow.Workflow) string {
	for _, e := range []string{"pull_request_target", "workflow_run", "issue_comment"} {
		if w.HasEvent(e) {
			return e
		}
	}
	return ""
}

// prCommits are the commits actions/checkout recognises as a fork's pull
// request code and refuses to check out (see its unsafe-pr-checkout-helper).
var prCommits = []string{
	"github.event.pull_request.head.sha",
	"github.event.pull_request.merge_commit_sha",
	"github.event.workflow_run.head_sha",
	"github.event.workflow_run.head_commit.id",
}

// prRepos are the fork repositories it refuses to check out.
var prRepos = []string{
	"github.event.pull_request.head.repo.full_name",
	"github.event.workflow_run.head_repository.full_name",
}

// checkoutRefuses reports whether actions/checkout will itself refuse this
// step's checkout of fork code, so that nothing of the fork's runs.
//
// Since June 2026 (v7.0.0, backported as v6.1.0, v5.1.0, v4.4.0, v3.7.0 and
// v2.8.0, which the major tags @v2 to @v7 now point to), checkout fails in a
// pull_request_target or workflow_run run when asked for the fork's commit,
// a refs/pull/ ref or the fork's repository, unless the step sets
// allow-unsafe-pr-checkout. It does not stop a checkout by branch name
// (github.head_ref), which Kensa still reports.
func checkoutRefuses(w *workflow.Workflow, s *workflow.Step, trig string) bool {
	if trig != "pull_request_target" && trig != "workflow_run" {
		return false
	}
	if v, ok := s.With["allow-unsafe-pr-checkout"]; ok && !strings.EqualFold(strings.TrimSpace(v.Str), "false") {
		return false // opted in, or an expression that may be true
	}
	if !checkoutBlocksForks(s.Uses.Str, w.Line(s.Uses.Pos.Line)) {
		return false
	}
	matches := func(val string, names []string) bool {
		for _, e := range expr.Find(val) {
			for _, ref := range expr.Refs(e.Body) {
				for _, n := range names {
					if expr.Match(ref, n) {
						return true
					}
				}
			}
		}
		return false
	}
	if v, ok := s.With["repository"]; ok && matches(v.Str, prRepos) {
		return true
	}
	if v, ok := s.With["ref"]; ok && (pullRefPattern.MatchString(v.Str) || matches(v.Str, prCommits)) {
		return true
	}
	return false
}

var (
	majorTag   = regexp.MustCompile(`^v(\d+)$`)
	versionTag = regexp.MustCompile(`^v(\d+)\.(\d+)(?:\.\d+)?$`)
	// versionComment is the version written after a SHA pin: `@<sha> # v7.0.1`.
	versionComment = regexp.MustCompile(`#\s*(v\d+(?:\.\d+){0,2})\b`)
)

// firstBlocking is the first minor release of each major version of
// actions/checkout that refuses fork pull request code by default.
var firstBlocking = map[int]int{2: 8, 3: 7, 4: 4, 5: 1, 6: 1}

// checkoutBlocksForks reports whether the actions/checkout version a step
// uses refuses fork pull request code. A SHA pin is judged by its version
// comment; without one, Kensa cannot tell and assumes it does not.
func checkoutBlocksForks(uses, sourceLine string) bool {
	_, ref, _ := strings.Cut(strings.TrimSpace(uses), "@")
	if fullSHA.MatchString(ref) {
		m := versionComment.FindStringSubmatch(sourceLine)
		if m == nil {
			return false
		}
		ref = m[1]
	}
	if ref == "main" {
		return true
	}
	if m := majorTag.FindStringSubmatch(ref); m != nil {
		major := atoi(m[1])
		return major >= 2 // the major tags were moved to the blocking releases
	}
	if m := versionTag.FindStringSubmatch(ref); m != nil {
		major, minor := atoi(m[1]), atoi(m[2])
		if major >= 7 {
			return true
		}
		first, ok := firstBlocking[major]
		return ok && minor >= first
	}
	return false
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if n > 1000 {
			return n
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func isCheckout(uses string) bool {
	return strings.HasPrefix(strings.ToLower(uses), "actions/checkout@")
}

// readsHead reports whether a with: value names pull request code.
func readsHead(s string) (bool, string) {
	for _, e := range expr.Find(s) {
		for _, ref := range expr.Refs(e.Body) {
			for _, h := range headRefs {
				if expr.Match(ref, h) {
					return true, ref
				}
			}
		}
	}
	if pullRefPattern.MatchString(s) {
		return true, s
	}
	return false, ""
}

// hasUnknownRef reports whether a ref value is an expression we cannot
// place: not a known safe value and not a known PR value.
func hasUnknownRef(s string) bool {
	for _, e := range expr.Find(s) {
		for _, ref := range expr.Refs(e.Body) {
			known := false
			for _, safe := range safeRefs {
				if expr.Match(ref, safe) {
					known = true
				}
			}
			if !known {
				return true
			}
		}
	}
	return false
}

// runsAfter says what the later steps of a job do with the checked-out
// files: "code" when a script or a local action (uses: ./...) runs, which can
// execute them; "action" when only published actions run, which may (a
// build action runs the Dockerfile); "none" when nothing runs at all.
func runsAfter(steps []*workflow.Step) (kind, action string) {
	kind = "none"
	for _, s := range steps {
		if s.Run != nil || (s.Uses != nil && strings.HasPrefix(s.Uses.Str, "./")) {
			return "code", ""
		}
		if s.Uses != nil && kind == "none" {
			kind, action = "action", s.Label()
		}
	}
	return kind, action
}
