package rules

import (
	"bytes"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/an2743055-coder/kensa/internal/workflow"
)

// K2 (oidc-broad-trust) checks AWS IAM trust policies that let GitHub
// Actions assume a role through OIDC.
//
// With OIDC, a workflow gets a signed token from GitHub and trades it for
// AWS credentials; no long-lived keys are stored. The token's `sub` claim
// says which repository, and which branch or environment, the workflow runs
// in (repo:owner/name:ref:refs/heads/main). The trust policy must check it.
// Every GitHub user can get a validly signed token for their own
// repository, so a policy without a `sub` condition, or with a wildcard
// owner, hands the role to anyone on GitHub.
var oidcMeta = Meta{
	ID:      "K2",
	Name:    "oidc-broad-trust",
	Default: Critical,
	Summary: "An AWS role trusts GitHub OIDC tokens from too many repositories",
	Description: "A trust policy for token.actions.githubusercontent.com must limit the sub claim to your repository " +
		"(and ideally a branch or environment). Without that, any GitHub repository can assume the role.",
}

const githubOIDC = "token.actions.githubusercontent.com"

// LooksLikeTrustPolicy is a cheap test to decide which files to parse.
func LooksLikeTrustPolicy(src []byte) bool {
	return bytes.Contains(src, []byte(githubOIDC)) && bytes.Contains(src, []byte("AssumeRoleWithWebIdentity"))
}

// CheckTrustPolicy finds GitHub OIDC trust statements in a JSON or YAML file
// (a raw IAM policy, a CloudFormation template, a CDK synth output) and
// checks their sub conditions.
func CheckTrustPolicy(path string, src []byte) ([]Finding, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var out []Finding
	budget := 200_000 // aliases can make a small file a huge tree
	var visit func(n *yaml.Node, depth int)
	visit = func(n *yaml.Node, depth int) {
		if n == nil || depth > 64 || budget <= 0 {
			return
		}
		budget--
		n = derefNode(n)
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				if strings.EqualFold(n.Content[i].Value, "Statement") {
					for _, st := range items(derefNode(n.Content[i+1])) {
						if f, ok := checkStatement(path, st); ok {
							out = append(out, f)
						}
					}
				}
			}
		}
		for _, c := range n.Content {
			visit(c, depth+1)
		}
	}
	visit(&doc, 0)
	return out, nil
}

func checkStatement(path string, st *yaml.Node) (Finding, bool) {
	if st.Kind != yaml.MappingNode {
		return Finding{}, false
	}
	effect := get(st, "Effect")
	if effect != nil && !strings.EqualFold(effect.Value, "Allow") {
		return Finding{}, false
	}
	if !anyScalar(get(st, "Action"), func(s string) bool {
		return strings.EqualFold(s, "sts:AssumeRoleWithWebIdentity") || s == "sts:*" || s == "*"
	}) {
		return Finding{}, false
	}
	principal := get(st, "Principal")
	if !anyScalar(principal, func(s string) bool { return strings.Contains(s, githubOIDC) }) {
		return Finding{}, false
	}

	at := workflow.Pos{Line: st.Line, Col: st.Column}
	cond := get(st, "Condition")
	var subs []*yaml.Node // the sub values that allow access
	if cond != nil && cond.Kind == yaml.MappingNode {
		at = workflow.Pos{Line: cond.Line, Col: cond.Column}
		for i := 0; i+1 < len(cond.Content); i += 2 {
			op := cond.Content[i].Value
			if strings.Contains(op, "Not") {
				continue // StringNotEquals and friends only exclude
			}
			body := derefNode(cond.Content[i+1])
			for j := 0; j+1 < len(body.Content); j += 2 {
				if strings.EqualFold(body.Content[j].Value, githubOIDC+":sub") {
					subs = append(subs, items(derefNode(body.Content[j+1]))...)
				}
			}
		}
	}
	fix := "Limit the role with a condition such as " +
		`"StringEquals": {"token.actions.githubusercontent.com:sub": "repo:OWNER/REPO:ref:refs/heads/main"}, ` +
		"or :environment:production to require a protected environment."

	if len(subs) == 0 {
		return finding(oidcMeta, Critical, path, at,
			"the role trusts GitHub OIDC tokens with no condition on the sub claim, so a workflow in any GitHub repository can assume it",
			fix), true
	}

	worst, worstVal := Info, ""
	var worstPos workflow.Pos
	for _, v := range subs {
		if v.Kind != yaml.ScalarNode {
			continue
		}
		if sev := judgeSub(v.Value); sev > worst || worstVal == "" {
			worst, worstVal, worstPos = sev, v.Value, workflow.Pos{Line: v.Line, Col: v.Column}
		}
	}
	var msg string
	switch worst {
	case Critical:
		msg = fmt.Sprintf("sub condition %q does not fix the repository owner, so workflows in other people's repositories can assume the role", worstVal)
	case Medium:
		msg = fmt.Sprintf("sub condition %q trusts every repository of the owner, including repositories created later", worstVal)
	case Low:
		msg = fmt.Sprintf("sub condition %q trusts every branch, tag, environment and pull_request workflow of the repository", worstVal)
	default:
		return Finding{}, false
	}
	return finding(oidcMeta, worst, path, worstPos, msg, fix), true
}

// judgeSub rates one sub pattern: repo:OWNER/REPO:CONTEXT.
func judgeSub(s string) Severity {
	rest, ok := strings.CutPrefix(s, "repo:")
	if !ok {
		if strings.Contains(s, "*") || s == "" {
			return Critical
		}
		return Info // another claim format, e.g. a customized sub; not judged
	}
	repo, context, _ := strings.Cut(rest, ":")
	owner, name, _ := strings.Cut(repo, "/")
	switch {
	case owner == "" || strings.ContainsAny(owner, "*?"):
		return Critical
	case name == "" || strings.ContainsAny(name, "*?"):
		return Medium
	case context == "" || context == "*":
		return Low
	}
	return Info
}

func derefNode(n *yaml.Node) *yaml.Node {
	for i := 0; n.Kind == yaml.AliasNode && n.Alias != nil && i < 100; i++ {
		n = n.Alias
	}
	if n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		return derefNode(n.Content[0])
	}
	return n
}

func get(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if strings.EqualFold(m.Content[i].Value, key) {
			return derefNode(m.Content[i+1])
		}
	}
	return nil
}

// items returns a sequence's items, or the node itself when it is not a list.
func items(n *yaml.Node) []*yaml.Node {
	if n.Kind == yaml.SequenceNode {
		var out []*yaml.Node
		for _, c := range n.Content {
			out = append(out, derefNode(c))
		}
		return out
	}
	return []*yaml.Node{n}
}

// anyScalar reports whether any scalar in the subtree satisfies ok. It
// looks at most 1,000 nodes deep and wide, so alias cycles end.
func anyScalar(n *yaml.Node, ok func(string) bool) bool {
	budget := 1000
	return anyScalarIn(n, ok, 0, &budget)
}

func anyScalarIn(n *yaml.Node, ok func(string) bool, depth int, budget *int) bool {
	if n == nil || depth > 32 || *budget <= 0 {
		return false
	}
	*budget--
	n = derefNode(n)
	if n.Kind == yaml.ScalarNode {
		return ok(n.Value)
	}
	for _, c := range n.Content {
		if anyScalarIn(c, ok, depth+1, budget) {
			return true
		}
	}
	return false
}
