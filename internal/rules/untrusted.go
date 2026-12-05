package rules

import (
	"github.com/an2743055-coder/kensa/internal/expr"
	"github.com/an2743055-coder/kensa/internal/workflow"
)

// untrusted is a value an outsider can set, and the events whose payload
// carries it. Text fields only: numbers, SHAs, and GitHub logins and repo
// names (whose characters are restricted) cannot carry a shell command.
//
// Sources: GitHub Security Lab, "Keeping your GitHub Actions and workflows
// secure Part 2: Untrusted input", and GitHub's webhook payload docs.
type untrusted struct {
	path   string
	events []string
}

var (
	prEvents      = []string{"pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment"}
	issueEvents   = []string{"issues", "issue_comment"}
	commentEvents = []string{"issue_comment", "pull_request_review_comment", "commit_comment", "discussion_comment"}
	discussEvents = []string{"discussion", "discussion_comment"}
)

var untrustedInputs = []untrusted{
	{"github.event.issue.title", issueEvents},
	{"github.event.issue.body", issueEvents},
	{"github.event.pull_request.title", prEvents},
	{"github.event.pull_request.body", prEvents},
	{"github.event.pull_request.head.ref", prEvents},
	{"github.event.pull_request.head.label", prEvents},
	{"github.event.pull_request.head.repo.default_branch", prEvents},
	{"github.event.pull_request.head.repo.description", prEvents},
	{"github.event.pull_request.head.repo.homepage", prEvents},
	{"github.head_ref", prEvents},
	{"github.event.comment.body", commentEvents},
	{"github.event.review.body", []string{"pull_request_review"}},
	{"github.event.discussion.title", discussEvents},
	{"github.event.discussion.body", discussEvents},
	{"github.event.pages.*.page_name", []string{"gollum"}},
	{"github.event.commits.*.message", []string{"push"}},
	{"github.event.commits.*.author.name", []string{"push"}},
	{"github.event.commits.*.author.email", []string{"push"}},
	{"github.event.head_commit.message", []string{"push"}},
	{"github.event.head_commit.author.name", []string{"push"}},
	{"github.event.head_commit.author.email", []string{"push"}},
	{"github.event.head_commit.committer.name", []string{"push"}},
	{"github.event.head_commit.committer.email", []string{"push"}},
	{"github.event.workflow_run.head_branch", []string{"workflow_run"}},
	{"github.event.workflow_run.display_title", []string{"workflow_run"}},
	{"github.event.workflow_run.head_commit.message", []string{"workflow_run"}},
	{"github.event.workflow_run.head_commit.author.name", []string{"workflow_run"}},
	{"github.event.workflow_run.head_commit.author.email", []string{"workflow_run"}},
	{"github.event.workflow_run.pull_requests.*.head.ref", []string{"workflow_run"}},
}

// taint is an untrusted value read by an expression, under this workflow's triggers.
type taint struct {
	ref    string   // what the expression reads, e.g. github.event.issue.title
	input  string   // the untrusted value it reaches
	events []string // this workflow's triggers that carry the value
}

// tainted returns the first untrusted value an expression body reads that
// this workflow's triggers can actually carry. A workflow only triggered by
// `push` never has an issue title, so github.event.issue.title is empty there.
//
// A reusable workflow (`workflow_call`) runs with its caller's event, which
// we cannot see, so every value counts there.
func tainted(w *workflow.Workflow, body string) (taint, bool) {
	called := w.HasEvent("workflow_call")
	for _, ref := range expr.Refs(body) {
		for _, u := range untrustedInputs {
			if !expr.Covers(ref, u.path) {
				continue
			}
			var evs []string
			for _, e := range u.events {
				if w.HasEvent(e) {
					evs = append(evs, e)
				}
			}
			if called {
				evs = append(evs, "workflow_call")
			}
			if len(evs) > 0 {
				return taint{ref: ref, input: u.path, events: evs}, true
			}
		}
	}
	return taint{}, false
}

// privileged events run in the base repository with its secrets and a token
// that can write, even when an outsider triggered them.
var privileged = []string{"pull_request_target", "issues", "issue_comment", "workflow_run", "discussion", "discussion_comment", "gollum", "workflow_call"}

func anyPrivileged(events []string) bool {
	for _, e := range events {
		for _, p := range privileged {
			if e == p {
				return true
			}
		}
	}
	return false
}
