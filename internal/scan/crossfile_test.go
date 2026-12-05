package scan

import (
	"strings"
	"testing"
)

// deploy is a workflow_run workflow that builds the triggering commit.
const deploy = `name: deploy
on:
  workflow_run:
    workflows: [Build]
    types: [completed]
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
      - run: make deploy
`

func build(on string) File {
	return File{Path: ".github/workflows/build.yml", Data: []byte("name: Build\non: " + on +
		"\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: make\n")}
}

// K1 follows a workflow_run back to the workflow that fires it: dangerous
// only when that workflow runs for pull requests.
func TestWorkflowRunFollowsTrigger(t *testing.T) {
	cases := []struct {
		name    string
		files   []File
		want    string // severity of the K1 finding, "" for none
		message string
	}{
		{"fired by a pull_request workflow", []File{build("[push, pull_request]"), {Path: ".github/workflows/deploy.yml", Data: []byte(deploy)}}, "critical", `fired by "Build", which runs for pull requests`},
		{"fired only by pushes", []File{build("push"), {Path: ".github/workflows/deploy.yml", Data: []byte(deploy)}}, "", ""},
		{"trigger not in the scan", []File{{Path: ".github/workflows/deploy.yml", Data: []byte(deploy)}}, "info", `"Build", which is not in this scan`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for _, f := range Run(c.files).Findings {
				if f.RuleID == "K1" {
					got = append(got, f.Severity.String())
					if !strings.Contains(f.Message, c.message) {
						t.Errorf("message %q lacks %q", f.Message, c.message)
					}
				}
			}
			switch {
			case c.want == "" && len(got) != 0:
				t.Fatalf("want no K1 finding, got %v", got)
			case c.want != "" && (len(got) != 1 || got[0] != c.want):
				t.Fatalf("want one %s K1 finding, got %v", c.want, got)
			}
		})
	}
}
