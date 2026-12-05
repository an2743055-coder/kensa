package rules

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/an2743055-coder/kensa/internal/workflow"
)

// HardcodedSecret (K4) finds credentials written straight into a workflow.
// A workflow file is readable by anyone who can read the repository, and
// stays in its git history after the line is deleted.
type HardcodedSecret struct{}

func (HardcodedSecret) Meta() Meta {
	return Meta{
		ID:      "K4",
		Name:    "hardcoded-secret",
		Default: High,
		Summary: "A credential is written in the workflow file",
		Description: "Keys and tokens in a workflow file are visible to every reader of the repository and stay in git history. " +
			"Store them as encrypted secrets and read them with ${{ secrets.NAME }}.",
	}
}

// secretPattern is a credential format that is recognisable on its own.
type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{"AWS access key ID", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"GitHub token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`)},
	{"GitHub fine-grained token", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{60,}\b`)},
	{"Slack token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{"Slack webhook URL", regexp.MustCompile(`https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]{20,}`)},
	{"Stripe live key", regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{20,}\b`)},
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"private key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----`)},
}

var (
	// secretKey matches env/with names that usually hold a secret.
	secretKey = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)$`)
	// placeholder words mark values that are examples, not real secrets.
	placeholder = regexp.MustCompile(`(?i)example|sample|dummy|fake|test|changeme|placeholder|your[_-]|xxxx|\*\*\*|<.*>|localhost`)
	// testKey marks names of throwaway test credentials, such as
	// E2E_ADMIN_PASSWORD for a test server that only lives during the job.
	testKey = regexp.MustCompile(`(?i)(^|[_-])(e2e|test|tests|testing|ci|dev|local|mock|dummy|fake|sample|demo|example|seed)([_-]|$)`)
	letter  = regexp.MustCompile(`[A-Za-z]`)
	digit   = regexp.MustCompile(`[0-9]`)
)

func (r HardcodedSecret) Check(w *workflow.Workflow) []Finding {
	var out []Finding
	w.Walk(func(keys []string, v workflow.Value) {
		if len(keys) > 0 && keys[0] == "on" && !slices.Contains(keys, "inputs") {
			return // trigger filters (branches, paths) are never secrets; input defaults can be
		}
		for _, p := range secretPatterns {
			loc := p.re.FindStringIndex(v.Str)
			if loc == nil {
				continue
			}
			text := v.Str[loc[0]:loc[1]]
			if placeholder.MatchString(text) {
				continue
			}
			out = append(out, finding(r.Meta(), High, w.Path, w.Locate(v, loc[0], text),
				fmt.Sprintf("%s written in the file (%s)", p.name, mask(text)),
				"Revoke this credential now: it is in git history. Then store the new one as a secret and use ${{ secrets.NAME }}."))
			return
		}

		// A literal value under a secret-sounding name, such as API_KEY: 8f2kD0...
		if len(keys) < 2 || keys[0] == "on" || !secretKey.MatchString(keys[len(keys)-1]) {
			return
		}
		parent := keys[len(keys)-2]
		if parent != "env" && parent != "with" && parent != "credentials" {
			return
		}
		// A container's env holds passwords of throwaway CI databases and
		// test servers; its credentials: log in to a real registry.
		if (parent != "credentials" && inServiceContainer(keys)) || testKey.MatchString(keys[len(keys)-1]) {
			return
		}
		s := strings.TrimSpace(v.Str)
		if !looksSecret(s) {
			return
		}
		out = append(out, finding(r.Meta(), Medium, w.Path, v.Pos,
			fmt.Sprintf("%s.%s is set to a literal value (%s)", parent, keys[len(keys)-1], mask(s)),
			"If this is a real credential, revoke it, store a new one as a secret and use ${{ secrets.NAME }}."))
	})
	return out
}

// looksSecret is deliberately strict, to keep false alarms rare: a single
// word of 12+ characters mixing letters and digits, with no expression,
// space, path or placeholder word in it.
func looksSecret(s string) bool {
	if len(s) < 12 || strings.ContainsAny(s, " ${}/\\") {
		return false
	}
	if !letter.MatchString(s) || !digit.MatchString(s) {
		return false
	}
	return !placeholder.MatchString(s)
}

func inServiceContainer(keys []string) bool {
	for _, k := range keys {
		if k == "services" || k == "container" {
			return true
		}
	}
	return false
}

// mask shows only the start of a secret, so reports do not leak it again.
func mask(s string) string {
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + strings.Repeat("*", 8)
}
