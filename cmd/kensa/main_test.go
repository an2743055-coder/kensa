package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// repo makes a small repository with one workflow that has a K3 (high) and
// a K5 (low) finding.
func repo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	wf := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wf, 0o755); err != nil {
		t.Fatal(err)
	}
	src := `on: issues
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.issue.title }}"
`
	if err := os.WriteFile(filepath.Join(wf, "ci.yml"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func runCLI(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestExitCodes(t *testing.T) {
	dir := repo(t)
	cases := []struct {
		failOn string
		want   int
	}{
		{"critical", 0}, {"high", 1}, {"low", 1}, {"none", 0},
	}
	for _, c := range cases {
		if code, _, stderr := runCLI("scan", "-fail-on", c.failOn, dir); code != c.want {
			t.Errorf("-fail-on %s: exit %d, want %d (%s)", c.failOn, code, c.want, stderr)
		}
	}
	if code, _, _ := runCLI("scan", "-format", "yaml", dir); code != 2 {
		t.Errorf("bad format: exit %d, want 2", code)
	}
	if code, _, _ := runCLI("scan", filepath.Join(dir, "missing")); code != 2 {
		t.Errorf("missing path: exit %d, want 2", code)
	}
}

func TestTextOutput(t *testing.T) {
	code, out, _ := runCLI("scan", repo(t), "-no-color") // flags after the path work too
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{
		".github/workflows/ci.yml:8:", "K5 unpinned-action", "LOW",
		".github/workflows/ci.yml:9:", "K3 script-injection", "HIGH",
		"1 file(s) scanned, 1 high, 1 low",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q:\n%s", want, out)
		}
	}
}

func TestMinSeverity(t *testing.T) {
	_, out, _ := runCLI("scan", "-format", "json", "-min-severity", "medium", repo(t))
	var res struct {
		Findings []struct {
			RuleID string `json:"rule_id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "K3" {
		t.Fatalf("got %+v, want only K3", res.Findings)
	}
}

// TestSARIF checks the parts of SARIF that GitHub code scanning requires.
func TestSARIF(t *testing.T) {
	out := filepath.Join(t.TempDir(), "kensa.sarif")
	if code, _, stderr := runCLI("scan", "-format", "sarif", "-o", out, repo(t)); code != 1 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "kensa" {
		t.Fatalf("bad SARIF header: %s", data[:200])
	}
	run := doc.Runs[0]
	if len(run.Tool.Driver.Rules) != 6 {
		t.Fatalf("want 6 rules, got %d", len(run.Tool.Driver.Rules))
	}
	for _, r := range run.Tool.Driver.Rules {
		if _, ok := r.Properties["security-severity"]; !ok {
			t.Errorf("rule %s lacks security-severity", r.ID)
		}
	}
	if len(run.Results) != 2 {
		t.Fatalf("want 2 results, got %d", len(run.Results))
	}
	for _, r := range run.Results {
		loc := r.Locations[0].PhysicalLocation
		if loc.ArtifactLocation.URI != ".github/workflows/ci.yml" || loc.Region.StartLine < 1 {
			t.Errorf("bad location %+v", loc)
		}
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex %d does not point at %s", r.RuleIndex, r.RuleID)
		}
	}
}

func TestSuppression(t *testing.T) {
	dir := repo(t)
	path := filepath.Join(dir, ".github", "workflows", "ci.yml")
	src, _ := os.ReadFile(path)
	src = bytes.Replace(src, []byte("actions/checkout@v4"), []byte("actions/checkout@v4 # kensa:ignore K5"), 1)
	src = bytes.Replace(src, []byte("      - run:"), []byte("      # kensa:ignore\n      - run:"), 1)
	if err := os.WriteFile(path, src, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCLI("scan", "-no-color", dir); code != 0 || !strings.Contains(out, "no findings") {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
}

func TestRulesCommand(t *testing.T) {
	code, out, _ := runCLI("rules")
	if code != 0 || strings.Count(out, "\n") != 6 || !strings.HasPrefix(out, "K1") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}
