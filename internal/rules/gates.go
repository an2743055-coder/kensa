package rules

import (
	"regexp"
	"strings"

	"github.com/an2743055-coder/kensa/internal/workflow"
)

// Gates are `if:` conditions that keep outsiders' code or text out of a job.
//
// A condition is read as `||` branches of `&&` parts. It is gated when every
// branch has a part that is the gate itself, or a part that requires another
// event (`github.event_name == 'workflow_dispatch'`), which cannot be true
// for the event being judged. So `if: a || b` needs a gate on both sides, and
// `x && (gate || y)` is not gated. Only whole parts count: a gate's words
// inside a larger expression prove nothing.

var (
	// samePRRepo: a pull request from a branch of this repository, whose
	// author can already push to it.
	samePRRepo = anchored(`github\.event\.pull_request\.head\.repo\.full_name\s*==\s*github\.repository`,
		`github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name`,
		`github\.event\.pull_request\.head\.repo\.fork\s*==\s*false`,
		`!\s*github\.event\.pull_request\.head\.repo\.fork`)

	// mergedPR: a merged pull request, whose code a maintainer has accepted.
	mergedPR = anchored(`github\.event\.pull_request\.merged(\s*==\s*true)?`)

	// sameRepoRun: a workflow_run fired by this repository's own branches,
	// where the code is not a fork's.
	sameRepoRun = anchored(`github\.event\.workflow_run\.event\s*==\s*'(push|schedule|workflow_dispatch|release)'`,
		`github\.event\.workflow_run\.head_repository\.full_name\s*==\s*github\.repository`,
		`github\.repository\s*==\s*github\.event\.workflow_run\.head_repository\.full_name`,
		`github\.event\.workflow_run\.head_repository\.fork\s*==\s*false`,
		`!\s*github\.event\.workflow_run\.head_repository\.fork`)

	eventIs    = anchored(`github\.event_name\s*==\s*'([A-Za-z_]+)'`)
	eventIsNot = anchored(`github\.event_name\s*!=\s*'([A-Za-z_]+)'`)

	// statusCheck makes a job run even when a job it needs was skipped.
	statusCheck = regexp.MustCompile(`\b(always|failure|cancelled)\s*\(`)
)

// anchored matches a whole condition part against any of the patterns.
func anchored(patterns ...string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)^(?:` + strings.Join(patterns, "|") + `)$`)
}

// gateFor returns the gate that keeps outsiders' code out of a job
// triggered by event, or nil.
func gateFor(event string, mergedCounts bool) func(string) bool {
	switch event {
	case "pull_request_target":
		if mergedCounts {
			return func(p string) bool { return samePRRepo.MatchString(p) || mergedPR.MatchString(p) }
		}
		return samePRRepo.MatchString
	case "pull_request", "pull_request_review", "pull_request_review_comment":
		return samePRRepo.MatchString
	case "workflow_run":
		return sameRepoRun.MatchString
	}
	return nil
}

// onlyWhen reports whether, for runs triggered by event, the condition can
// only be true when gate holds for one of its parts.
func onlyWhen(cond, event string, gate func(string) bool) bool {
	return implies(unwrapExpr(cond), event, gate, 0)
}

func implies(s, event string, gate func(string) bool, depth int) bool {
	if depth > 16 {
		return false
	}
	for _, branch := range split(s, "||") {
		gated := false
		for _, part := range split(branch, "&&") {
			if len(split(part, "||")) > 1 {
				gated = implies(part, event, gate, depth+1)
			} else {
				gated = otherEvent(part, event) || gate(part)
			}
			if gated {
				break
			}
		}
		if !gated {
			return false
		}
	}
	return true
}

// otherEvent reports whether a condition part requires an event other than this one.
func otherEvent(part, event string) bool {
	if m := eventIs.FindStringSubmatch(part); m != nil {
		return m[1] != event
	}
	if m := eventIsNot.FindStringSubmatch(part); m != nil {
		return m[1] == event
	}
	return false
}

// unwrapExpr removes the `${{ }}` around a whole condition.
func unwrapExpr(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "${{") && strings.HasSuffix(s, "}}") {
		s = strings.TrimSpace(s[3 : len(s)-2])
	}
	return s
}

// split cuts s at top-level op ("||" or "&&"), outside parentheses and
// quoted strings, after removing parentheses around the whole of s. Each
// part comes back the same way, trimmed and unwrapped.
func split(s, op string) []string {
	s = trimParens(s)
	var parts []string
	depth, inStr, start := 0, false, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\'':
			inStr = !inStr
		case inStr:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth == 0 && strings.HasPrefix(s[i:], op):
			parts = append(parts, trimParens(s[start:i]))
			start = i + len(op)
			i += len(op) - 1
		}
	}
	return append(parts, trimParens(s[start:]))
}

// trimParens removes parentheses (any number of pairs) around the whole of s.
func trimParens(s string) string {
	s = strings.TrimSpace(s)
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' && closes(s) == len(s)-1 {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

// closes returns the index of the ) that closes the ( at s[0], or -1.
func closes(s string) int {
	depth, inStr := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\'':
			inStr = !inStr
		case inStr:
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// jobOnlyIf reports whether a job runs only when pred holds for one of the
// conditions on its way: its own if:, or the if: of a job it needs. A job
// whose needed job is skipped is skipped too, unless its if: checks the
// status itself (always(), failure(), cancelled()).
func jobOnlyIf(w *workflow.Workflow, j *workflow.Job, pred func(string) bool) bool {
	return jobOnlyIfDepth(w, j, pred, 0)
}

func jobOnlyIfDepth(w *workflow.Workflow, j *workflow.Job, pred func(string) bool, depth int) bool {
	if j == nil || depth > 32 {
		return false
	}
	if j.If != nil {
		if pred(j.If.Str) {
			return true
		}
		if statusCheck.MatchString(j.If.Str) {
			return false
		}
	}
	for _, id := range j.Needs {
		if jobOnlyIfDepth(w, w.Job(id), pred, depth+1) {
			return true
		}
	}
	return false
}

// stepOnlyIf is jobOnlyIf for a step: its own if: or its job's.
func stepOnlyIf(w *workflow.Workflow, j *workflow.Job, s *workflow.Step, pred func(string) bool) bool {
	return (s.If != nil && pred(s.If.Str)) || jobOnlyIf(w, j, pred)
}

// gatedFor reports whether outsiders' code or text cannot reach this step
// for runs triggered by event.
func gatedFor(w *workflow.Workflow, j *workflow.Job, s *workflow.Step, event string, mergedCounts bool) bool {
	gate := gateFor(event, mergedCounts)
	if gate == nil {
		return false
	}
	return stepOnlyIf(w, j, s, func(cond string) bool { return onlyWhen(cond, event, gate) })
}
