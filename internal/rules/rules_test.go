package rules

import (
	"strings"
	"testing"
	"time"

	"github.com/an2743055-coder/kensa/internal/workflow"
)

func parse(t *testing.T, src string) *workflow.Workflow {
	t.Helper()
	w, err := workflow.Parse(".github/workflows/t.yml", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// The known credential formats are tested here, not in testdata: the
// fake tokens are built at run time, so the repository never contains
// strings that secret scanners (GitHub's push protection included) would
// rightly stop.
func TestHardcodedSecretFormats(t *testing.T) {
	rep := strings.Repeat
	cases := map[string]string{
		"AWS access key ID":         "AKIA" + "Q4ZJ7RB2MX3T9KWE",
		"GitHub token":              "ghp" + "_" + rep("aB3dE5", 6),
		"GitHub fine-grained token": "github_pat" + "_" + rep("11ABCDEFG0", 7),
		"Slack token":               "xox" + "b-" + "1234567890-abcdefghij",
		"Stripe live key":           "sk" + "_live_" + rep("Zq81", 6),
		"Google API key":            "AI" + "za" + rep("Sy0aB", 7),
		"npm token":                 "npm" + "_" + rep("k9Lm2", 7) + "x",
		"private key":               "-----BEGIN " + "RSA PRIVATE KEY-----",
	}
	for name, secret := range cases {
		t.Run(name, func(t *testing.T) {
			src := "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo start\n          export K=\"" + secret + "\"\n"
			got := HardcodedSecret{}.Check(parse(t, src))
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(got), got)
			}
			f := got[0]
			if f.Severity != High || f.Line != 9 || !strings.Contains(f.Message, name) {
				t.Errorf("got %+v", f)
			}
			if strings.Contains(f.Message, secret) && len(secret) > 8 {
				t.Errorf("message leaks the secret: %s", f.Message)
			}
		})
	}
}

// A token can be written as the default of a manual trigger's input. Other
// values under on: (branch and path filters) are not checked.
func TestHardcodedSecretInInputDefault(t *testing.T) {
	token := "ghp" + "_" + strings.Repeat("aB3dE5", 6)
	src := "on:\n  workflow_dispatch:\n    inputs:\n      deploy_token:\n        default: " + token +
		"\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps: []\n"
	got := HardcodedSecret{}.Check(parse(t, src))
	if len(got) != 1 || got[0].Line != 5 || got[0].Severity != High {
		t.Fatalf("got %+v, want one high finding on line 5", got)
	}
}

func TestPlaceholderCredentialIgnored(t *testing.T) {
	// AWS's documented example key.
	src := "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    env:\n      AWS_ACCESS_KEY_ID: AKIAIOSFODNN7" + "EXAMPLE\n    steps: []\n"
	if got := (HardcodedSecret{}).Check(parse(t, src)); len(got) != 0 {
		t.Fatalf("example key flagged: %+v", got)
	}
}

func TestEnvName(t *testing.T) {
	for in, want := range map[string]string{
		"github.event.issue.title":           "ISSUE_TITLE",
		"github.head_ref":                    "HEAD_REF",
		"github.event.commits.*.message":     "COMMITS_MESSAGE",
		"github.event.pull_request.head.ref": "HEAD_REF",
	} {
		if got := envName(in); got != want {
			t.Errorf("envName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestJudgeSub(t *testing.T) {
	for sub, want := range map[string]Severity{
		"*":                                   Critical,
		"repo:*":                              Critical,
		"repo:*/app:*":                        Critical,
		"repo:org?/app:*":                     Critical,
		"repo:org/*":                          Medium,
		"repo:org/app-*:ref:refs/heads/main":  Medium,
		"repo:org/app:*":                      Low,
		"repo:org/app":                        Low,
		"repo:org/app:ref:refs/heads/main":    Info,
		"repo:org/app:environment:production": Info,
		"repo:org/app:pull_request":           Info,
		"repository_owner_id:123:repository_id:4": Info,
	} {
		if got := judgeSub(sub); got != want {
			t.Errorf("judgeSub(%q) = %s, want %s", sub, got, want)
		}
	}
}

func TestLocateInLiteralBlock(t *testing.T) {
	src := "on: issues\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |\n          one\n          two ${{ github.event.issue.body }}\n"
	got := ScriptInjection{}.Check(parse(t, src))
	if len(got) != 1 || got[0].Line != 9 || got[0].Col != 15 {
		t.Fatalf("got %+v, want one finding at 9:15", got)
	}
}

func TestMetasInOrder(t *testing.T) {
	var ids []string
	for _, m := range Metas() {
		ids = append(ids, m.ID)
	}
	if got := strings.Join(ids, ","); got != "K1,K2,K3,K4,K5,K6" {
		t.Fatalf("Metas order %s", got)
	}
}

func TestParseSeverity(t *testing.T) {
	for _, s := range []string{"info", "low", "medium", "high", "critical"} {
		got, err := ParseSeverity(s)
		if err != nil || got.String() != s {
			t.Errorf("ParseSeverity(%q) = %v, %v", s, got, err)
		}
	}
	if none, _ := ParseSeverity("none"); none <= Critical {
		t.Error("none must be above critical")
	}
	if _, err := ParseSeverity("severe"); err == nil {
		t.Error("want error for unknown severity")
	}
}

// YAML aliases can form cycles and "billion laughs" trees. A crafted
// workflow must not hang or crash the scan: a stack overflow cannot be
// recovered, so it would kill the CI step. Found by FuzzRules.
func TestAliasCyclesAndBombs(t *testing.T) {
	bomb := "a: &a [x,x,x,x,x,x,x,x,x,x]\n"
	for i, prev := range []string{"a", "b", "c", "d", "e", "f"} {
		name := string(rune('b' + i))
		bomb += name + ": &" + name + " [" + strings.TrimSuffix(strings.Repeat("*"+prev+",", 10), ",") + "]\n"
	}
	for _, src := range []string{
		"a: &x [*x]\n",
		"x: &a {<<: *a}\n",
		"on: push\njobs: &j {a: *j, b: {<<: *j}}\n",
		"Statement: &s [{Effect: Allow, Principal: *s, Action: '*'}]\n",
		bomb,
	} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if w, err := workflow.Parse("f.yml", []byte(src)); err == nil {
				for _, r := range All() {
					_ = r.Check(w)
				}
			}
			_, _ = CheckTrustPolicy("f.json", []byte(src))
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("no result after 5s for %q", src)
		}
	}
}

// FuzzRules feeds arbitrary YAML to every rule: none may panic.
func FuzzRules(f *testing.F) {
	f.Add("on: push\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.head_ref }}\n")
	f.Add("on: [pull_request_target]\njobs: {a: {steps: [{uses: actions/checkout@v4, with: {ref: '${{ github.event.pull_request.head.sha }}'}}, {run: x}]}}\n")
	f.Add("x: &a {b: *a}\n")
	f.Add("x: &a {<<: *a}\n")
	f.Add("a: &x [*x]\n")
	f.Add("on:\n  issues:\njobs:\n  a:\n    <<: {permissions: write-all}\n    steps: [1, [2], {uses: 3}]\n")
	f.Add("Statement: [{Effect: Allow, Action: '*', Principal: token.actions.githubusercontent.com}]\n")
	f.Fuzz(func(t *testing.T, src string) {
		w, err := workflow.Parse("f.yml", []byte(src))
		if err == nil {
			for _, r := range All() {
				_ = r.Check(w)
			}
		}
		_, _ = CheckTrustPolicy("f.json", []byte(src))
	})
}
