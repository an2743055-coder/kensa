package scan

// The recall test measures how much of a labelled set of vulnerable
// repositories Kensa finds, so that what docs/RESULTS.md says about misses
// stays true.
//
// testdata/recall/<rule>/<case>/ is a minimal repository with one known
// problem of that rule, written from public write-ups and documentation
// (testdata/recall/README.md gives the source of each). A case is scanned
// the way `kensa scan <case>` scans a repository, and counts as found when
// Kensa reports its rule there, at any severity.
//
// knownMisses lists the cases Kensa does not find, with the reason. The test
// fails when another case is missed (a regression), when a listed case
// starts being found (update the list and docs/RESULTS.md), or when the
// recall table in docs/RESULTS.md differs from what it measures.

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/an2743055-coder/kensa/internal/rules"
)

var knownMisses = map[string]string{
	"K1/prt-git-fetch-sha":           "only fetches of pull/N are recognised, not of the PR's head SHA",
	"K3/env-var-to-github-env":       "a value read through env: counts as safe, even when the script writes it to GITHUB_ENV",
	"K4/container-registry-password": "values under container: are skipped, its registry credentials: included",
	"K4/dispatch-input-default":      "everything under on: is skipped, trigger input defaults included",
	"K6/reusable-caller-unset":       "a job that calls a reusable workflow is assumed to get its permissions there",
	"K1/reusable-checkout-input":    "the PR's SHA reaches the checkout through a reusable workflow's input, which Kensa does not follow",
	"K1/workflow-run-artifact-exec": "no checkout: the fork's files arrive as a build artifact, which Kensa does not track",
	"K2/terraform":                  "Terraform files are not read",
	"K3/composite-action":           "composite actions (action.yml) are not scanned",
	"K3/reusable-input":             "the value reaches the script through a reusable workflow's input, which Kensa does not follow",
	"K3/step-output":                "the value passes through a step output, which Kensa does not follow",
	"K4/basic-auth-url-run":         "a password in a URL has no known format and no secret-like name",
	"K4/docker-login-run":           "a password on a command line has no known format and no secret-like name",
	"K4/gitlab-token-run":           "GitLab tokens are not a known format, and a script has no name to go by",
	"K4/short-password-env":         "by design: a literal under a secret-like name must be 12+ characters mixing letters and digits",
	"K5/composite-inner":            "composite actions (action.yml) are not scanned",
	"K6/all-scopes-write":           "only write-all is reported; Kensa does not judge which write scopes a job needs",
}

// fakeSecrets fill FAKE_SECRET(name) in the K4 cases. They are built here in
// pieces, so no file in this repository looks like a real credential to
// secret scanners (GitHub's push protection included).
func fakeSecrets() map[string]string {
	rep := strings.Repeat
	return map[string]string{
		"aws-access-key-id":       "AKIA" + "Q4ZJ7RB2MX3T9KWE",
		"aws-secret-access-key":   rep("Xq7vB2nP9k", 4),
		"github-pat":              "ghp" + "_" + rep("aB3dE5", 6),
		"github-fine-grained-pat": "github_pat" + "_" + rep("11ABCDEFG0", 7),
		"slack-webhook":           "https://hooks.slack.com/services/" + "T0A1B2C3D/" + "B4E5F6G7H/" + rep("aZ3kP9", 4),
		"private-key-header":      "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
		"npm-token":               "npm" + "_" + rep("k9Lm2", 7) + "x",
		"stripe-live-key":         "sk" + "_live_" + rep("Zq81", 6),
		"google-api-key":          "AI" + "za" + rep("Sy0aB", 7),
		"openai-key":              "sk-" + "proj-" + rep("Qm4xR7", 8),
		"gitlab-pat":              "glpat" + "-" + rep("Hk3mP", 4),
	}
}

var fakeSecret = regexp.MustCompile(`FAKE_SECRET\(([a-z0-9-]+)\)`)

func TestRecall(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "recall")
	dirs, err := filepath.Glob(filepath.Join(root, "K*", "*"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no recall cases under %s (err %v)", root, err)
	}
	secrets := fakeSecrets()

	type tally struct {
		cases, found int
		bySev        [rules.Critical + 1]int
	}
	perRule := map[string]*tally{}
	seen := map[string]bool{}

	for _, dir := range dirs {
		rule := filepath.Base(filepath.Dir(dir))
		name := rule + "/" + filepath.Base(dir)
		seen[name] = true

		files, err := Collect(dir)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for i := range files {
			files[i].Data = fakeSecret.ReplaceAllFunc(files[i].Data, func(m []byte) []byte {
				key := string(fakeSecret.FindSubmatch(m)[1])
				s, ok := secrets[key]
				if !ok {
					t.Fatalf("%s: unknown FAKE_SECRET(%s)", name, key)
				}
				return []byte(s)
			})
		}
		res := Run(files)
		if len(res.Errors) > 0 {
			t.Errorf("%s: scan errors: %v", name, res.Errors)
		}

		best := rules.Severity(-1)
		for _, f := range res.Findings {
			if f.RuleID == rule && f.Severity > best {
				best = f.Severity
			}
		}
		found := best >= 0

		tl := perRule[rule]
		if tl == nil {
			tl = &tally{}
			perRule[rule] = tl
		}
		tl.cases++
		if found {
			tl.found++
			tl.bySev[best]++
		}

		_, listed := knownMisses[name]
		switch {
		case !found && !listed:
			t.Errorf("%s: %s not found (a regression?)", name, rule)
		case found && listed:
			t.Errorf("%s: now found (%s): remove it from knownMisses and update docs/RESULTS.md", name, best)
		}
		t.Logf("%-45s %s", name, map[bool]string{true: best.String(), false: "MISSED"}[found])
	}

	for name := range knownMisses {
		if !seen[name] {
			t.Errorf("knownMisses has %s, which is not a case", name)
		}
	}

	// The table docs/RESULTS.md must show, row by row.
	var table []string
	total := tally{}
	for _, m := range rules.Metas() {
		tl := perRule[m.ID]
		if tl == nil {
			t.Errorf("no recall cases for %s", m.ID)
			continue
		}
		total.cases += tl.cases
		total.found += tl.found
		table = append(table, fmt.Sprintf("| %s %s | %d | %d | %d%% | %s |",
			m.ID, m.Name, tl.cases, tl.found, percent(tl.found, tl.cases), sevSummary(tl.bySev[:])))
	}
	table = append(table, fmt.Sprintf("| **All** | **%d** | **%d** | **%d%%** | |",
		total.cases, total.found, percent(total.found, total.cases)))

	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "RESULTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(doc), "\r\n", "\n")
	var stale []string
	for _, row := range table {
		if !strings.Contains(text, row+"\n") {
			stale = append(stale, row)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(knownMisses)) {
		if !strings.Contains(text, "`"+name+"`") {
			t.Errorf("docs/RESULTS.md does not explain the miss `%s`", name)
		}
	}
	if len(stale) > 0 {
		t.Errorf("docs/RESULTS.md has a stale recall table; it should contain these rows:\n%s", strings.Join(table, "\n"))
	}
}

func percent(n, of int) int {
	if of == 0 {
		return 0
	}
	return (100*n + of/2) / of
}

// sevSummary lists how many found cases got each severity, worst first:
// "9 critical, 2 high, 1 info".
func sevSummary(bySev []int) string {
	var parts []string
	for s := len(bySev) - 1; s >= 0; s-- {
		if bySev[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", bySev[s], rules.Severity(s)))
		}
	}
	return strings.Join(parts, ", ")
}
