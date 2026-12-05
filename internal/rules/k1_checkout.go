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
	prCheckoutCmd  = regexp.MustCompile(`\bgh\s+pr\s+checkout\b|\bgit\s+fetch\b[^\n]*\bpull/`)
	gateWords      = regexp.MustCompile(`(?i)labels|author_association|github\.actor\b|github\.triggering_actor|permission`)
)

func (r DangerousCheckout) Check(w *workflow.Workflow) []Finding {
	trig := privilegedTrigger(w)
	if trig == "" {
		return nil
	}
	var out []Finding
	for _, j := range w.Jobs {
		for i, s := range j.Steps {
			var reason string
			var at workflow.Pos
			unclear, sameScript := false, false

			switch {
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
			case s.Run != nil && prCheckoutCmd.MatchString(s.Run.Str):
				loc := prCheckoutCmd.FindStringIndex(s.Run.Str)
				text := s.Run.Str[loc[0]:loc[1]]
				reason, at = fmt.Sprintf("fetches pull request code with %q", text), w.Locate(*s.Run, loc[0], text)
				// Commands after it in the same script run inside that checkout.
				sameScript = strings.TrimSpace(s.Run.Str[loc[1]:]) != "" && strings.Contains(s.Run.Str[loc[1]:], "\n")
			}
			if reason == "" {
				continue
			}

			if unclear {
				out = append(out, finding(r.Meta(), Info, w.Path, at,
					fmt.Sprintf("%s workflow: step %q %s; check by hand that it is not pull request code", trig, s.Label(), reason),
					"If this can be a pull request's commit, do not run anything from the checkout in this workflow."))
				continue
			}
			runs := sameScript || runsCodeAfter(j.Steps[i+1:])
			gated := (j.If != nil && gateWords.MatchString(j.If.Str)) || (s.If != nil && gateWords.MatchString(s.If.Str))
			sev, tail := Critical, "and later steps run code from it"
			switch {
			case !runs:
				sev, tail = High, "no later step in this job runs a command, but any action reading the files is exposed"
			case gated:
				sev, tail = High, "and later steps run code from it; it is gated on a label, actor or permission check, which a fork author can race by pushing after the check"
			case trig == "workflow_run":
				sev, tail = High, "and later steps run code from it; this is critical if the workflow that triggers it runs for fork pull requests"
			}
			out = append(out, finding(r.Meta(), sev, w.Path, at,
				fmt.Sprintf("%s workflow: step %q %s, %s", trig, s.Label(), reason, tail),
				"Use the pull_request trigger for building and testing PR code. If a privileged step is needed, "+
					"split it into a workflow_run workflow that only reads results, never code."))
		}
	}
	return out
}

func privilegedTrigger(w *workflow.Workflow) string {
	for _, e := range []string{"pull_request_target", "workflow_run", "issue_comment"} {
		if w.HasEvent(e) {
			return e
		}
	}
	return ""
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

// runsCodeAfter reports whether any of the steps can run code from the
// checked-out files: a shell command, or a local action (uses: ./...).
func runsCodeAfter(steps []*workflow.Step) bool {
	for _, s := range steps {
		if s.Run != nil {
			return true
		}
		if s.Uses != nil && strings.HasPrefix(s.Uses.Str, "./") {
			return true
		}
	}
	return false
}
