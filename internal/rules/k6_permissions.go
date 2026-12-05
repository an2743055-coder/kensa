package rules

import (
	"fmt"
	"strings"

	"github.com/an2743055-coder/kensa/internal/workflow"
)

// ExcessivePermissions (K6) checks what the workflow's GITHUB_TOKEN may do.
//
// Every job gets a GITHUB_TOKEN. Without a permissions: block it gets the
// repository's default, which is write access to everything for repositories
// created before February 2023 and in many organizations. If any step is
// compromised (K3, K5), the token's permissions are what the attacker gets.
type ExcessivePermissions struct{}

func (ExcessivePermissions) Meta() Meta {
	return Meta{
		ID:      "K6",
		Name:    "excessive-permissions",
		Default: Medium,
		Summary: "The GITHUB_TOKEN has more permissions than needed",
		Description: "Set permissions: at the top of each workflow (contents: read is enough for most) and give write " +
			"scopes only to the jobs that need them.",
	}
}

func (r ExcessivePermissions) Check(w *workflow.Workflow) []Finding {
	var out []Finding
	if w.Permissions != nil && w.Permissions.All == "write-all" {
		out = append(out, finding(r.Meta(), Medium, w.Path, w.Permissions.Pos,
			"the workflow gives every job write-all permissions",
			"Replace write-all with the scopes the jobs need, for example permissions: contents: read."))
	}
	var unset []string
	for _, j := range w.Jobs {
		if j.Permissions != nil {
			if j.Permissions.All == "write-all" {
				out = append(out, finding(r.Meta(), Medium, w.Path, j.Permissions.Pos,
					fmt.Sprintf("job %q has write-all permissions", j.ID),
					"List only the scopes this job needs."))
			}
			continue
		}
		if j.Uses == nil || calleeUnrestricted(w, j.Uses.Str) {
			unset = append(unset, j.ID)
		}
	}
	calledOnly := len(w.Events) == 1 && w.Events[0] == "workflow_call"
	if w.Permissions == nil && len(unset) > 0 && !calledOnly { // a called workflow gets its caller's permissions
		at := w.OnPos
		if at.Line == 0 {
			at = workflow.Pos{Line: 1, Col: 1}
		}
		out = append(out, finding(r.Meta(), Low, w.Path, at,
			fmt.Sprintf("no permissions: block, so job(s) %s get the repository's default token permissions, which may be write access to everything",
				strings.Join(unset, ", ")),
			"Add `permissions: contents: read` at the top of the workflow and widen it per job where needed."))
	}
	return out
}

// calleeUnrestricted reports whether a job's reusable workflow is in this
// scan and leaves some job without permissions. A called workflow can only
// lower the token it gets from its caller, so those jobs run with the
// caller's: without a permissions: block there, the repository's default.
// A workflow in another repository, which Kensa cannot see, is assumed to
// set its own.
func calleeUnrestricted(w *workflow.Workflow, uses string) bool {
	path, local := strings.CutPrefix(strings.TrimSpace(uses), "./")
	if !local {
		return false
	}
	callee, found := w.Repo.Lookup(path)
	if !found || callee.Permissions != nil {
		return false
	}
	for _, j := range callee.Jobs {
		if j.Permissions == nil {
			return true
		}
	}
	return false
}
