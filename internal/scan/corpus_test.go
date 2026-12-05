package scan

// The corpus test is the main proof that the rules do what they claim.
//
// testdata/<rule>/bad holds files that must be flagged and testdata/<rule>/safe
// files that must not be. A bad file marks every expected finding on its line:
//
//	ref: ${{ github.event.pull_request.head.sha }} # want: K1:critical
//
// JSON has no comments, so a JSON file lists its expected findings in a
// sidecar file, name.json.want, one "LINE RULE:SEVERITY" per line.
//
// The comparison is exact, across all rules: a missing finding is a false
// negative, an extra one a false positive, and both fail the test.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/an2743055-coder/kensa/internal/workflow"
)

var wantComment = regexp.MustCompile(`want:\s*((?:K\d+(?::[a-z]+)?[\s,]*)+)`)

func TestCorpus(t *testing.T) {
	root := filepath.Join("..", "..", "testdata")
	paths, err := filepath.Glob(filepath.Join(root, "K*", "*", "*"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no corpus files under %s (err %v)", root, err)
	}
	perRule := map[string][2]int{} // rule -> {bad files, safe files}

	for _, p := range paths {
		if strings.HasSuffix(p, ".want") {
			continue
		}
		rel, _ := filepath.Rel(root, p)
		parts := strings.Split(filepath.ToSlash(rel), "/") // K1, bad, file.yml
		rule, kind, name := parts[0], parts[1], parts[2]

		t.Run(rule+"/"+kind+"/"+name, func(t *testing.T) {
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			// Workflows are given a workflow path, as they would have in a repository.
			path := name
			if ext := filepath.Ext(name); ext == ".yml" && rule != "K2" {
				path = ".github/workflows/" + name
			}
			res := Run([]File{{Path: path, Data: data}})
			if len(res.Errors) > 0 {
				t.Fatalf("scan errors: %v", res.Errors)
			}

			var got []string
			for _, f := range res.Findings {
				got = append(got, key(f.Line, f.RuleID, f.Severity.String()))
			}
			want := wants(t, p, data)
			slices.Sort(got)
			slices.Sort(want)

			if kind == "bad" && !slices.ContainsFunc(want, func(w string) bool { return strings.Contains(w, " "+rule+":") }) {
				t.Fatalf("bad file has no `want: %s` mark", rule)
			}
			if kind == "safe" && len(want) > 0 {
				t.Fatalf("safe file must not have want marks: %v", want)
			}
			if !slices.Equal(got, want) {
				for _, f := range res.Findings {
					t.Logf("found %d:%d %s %s %s", f.Line, f.Col, f.RuleID, f.Severity, f.Message)
				}
				t.Fatalf("findings differ\n got: %v\nwant: %v", got, want)
			}
		})

		c := perRule[rule]
		if kind == "bad" {
			c[0]++
		} else {
			c[1]++
		}
		perRule[rule] = c
	}

	for _, rule := range []string{"K1", "K2", "K3", "K4", "K5", "K6"} {
		if c := perRule[rule]; c[0] < 5 || c[1] < 5 {
			t.Errorf("%s needs at least 5 bad and 5 safe files, has %d and %d", rule, c[0], c[1])
		}
	}
}

func key(line int, rule, sev string) string {
	return fmt.Sprintf("%04d %s:%s", line, rule, sev)
}

// wants reads the expected findings of a corpus file.
func wants(t *testing.T, path string, data []byte) []string {
	t.Helper()
	var out []string
	add := func(line int, spec string) {
		rule, sev, ok := strings.Cut(spec, ":")
		if !ok {
			t.Fatalf("want mark %q needs a severity, like K1:high", spec)
		}
		out = append(out, key(line, rule, sev))
	}
	if strings.HasSuffix(path, ".json") {
		side, err := os.ReadFile(path + ".want")
		if err != nil {
			return nil // a safe JSON file has no sidecar
		}
		for _, l := range strings.Split(strings.TrimSpace(string(side)), "\n") {
			f := strings.Fields(l)
			if len(f) != 2 {
				t.Fatalf("bad line in %s.want: %q", path, l)
			}
			n, err := strconv.Atoi(f[0])
			if err != nil {
				t.Fatalf("bad line number in %s.want: %q", path, l)
			}
			add(n, f[1])
		}
		return out
	}
	for n := 1; ; n++ {
		line := workflow.SourceLine(data, n)
		if line == "" && n > strings.Count(string(data), "\n")+1 {
			break
		}
		if m := wantComment.FindStringSubmatch(line); m != nil {
			for _, spec := range strings.FieldsFunc(m[1], func(r rune) bool { return r == ',' || r == ' ' }) {
				add(n, spec)
			}
		}
	}
	return out
}
