// Package scan reads GitHub Actions workflows and Gemini CLI custom command templates and reports
// the patterns that the fixes referenced by GHSA-g6vw-c6rx-j9ph (CVE-2026-85259) and by
// google-github-actions/run-gemini-cli PRs #511, #512, #518 and #541 removed from the example
// workflows. It only reads files; it never runs a workflow, a command or the network.
package scan

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// AdvisoryID and CVE identify the advisory this tool is a companion to.
const (
	AdvisoryID = "GHSA-g6vw-c6rx-j9ph"
	CVE        = "CVE-2026-85259"
)

// DefaultActions are the `uses:` prefixes treated as an AI agent step.
var DefaultActions = []string{"google-github-actions/run-gemini-cli"}

// Severity of a finding.
type Severity string

const (
	High   Severity = "high"
	Medium Severity = "medium"
	Info   Severity = "info"
)

// Rule identifiers.
const (
	RuleCheckoutToken  = "checkout-persists-token"
	RuleUntrustedRun   = "untrusted-expr-in-run"
	RuleShellExpansion = "command-shell-expansion"
	RuleAgentStep      = "agent-step"
)

// Finding is one reported problem (or, for RuleAgentStep, an inventory line).
type Finding struct {
	Rule     string
	Severity Severity
	File     string
	Line     int
	Job      string
	Detail   string
}

// untrusted matches expressions that GitHub's script injection guide lists as attacker
// controlled (titles, bodies, head_ref, ...) inside ${{ }}.
var untrusted = regexp.MustCompile(`\$\{\{[^}]*github\.(event\.(issue|comment|review|review_comment|pull_request|discussion|head_commit|pages|commits)[\w.\[\]*]*\.(title|body|message|name|email|label|ref|page_name|default_branch)|head_ref)[^}]*\}\}`)

// shellEnv matches a Gemini CLI !{...} shell injection block that expands an environment
// variable, the form PR #511/#541 replaced with @{file} in the shipped command templates.
var shellEnv = regexp.MustCompile(`!\{[^}]*\$\{?[A-Za-z_][A-Za-z0-9_]*`)

// Scan walks root and returns the findings, sorted by file and line.
func Scan(root string, actions []string) ([]Finding, error) {
	if len(actions) == 0 {
		actions = DefaultActions
	}
	var out []Finding
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", "vendor", "dist", "build":
				return filepath.SkipDir
			case ".git":
				if p != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		slash := filepath.ToSlash(rel)
		ext := strings.ToLower(filepath.Ext(p))
		switch {
		case strings.Contains("/"+slash, "/.github/workflows/") && (ext == ".yml" || ext == ".yaml"):
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			fs, err := Workflow(slash, data, actions)
			if err != nil {
				out = append(out, Finding{Rule: "parse-error", Severity: Info, File: slash, Detail: err.Error()})
				return nil
			}
			out = append(out, fs...)
		case strings.Contains("/"+slash, "/.github/commands/") && ext == ".toml":
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			out = append(out, Command(slash, data)...)
		}
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out, err
}

// Command reports !{...} blocks that expand environment variables in a custom command template.
func Command(file string, data []byte) []Finding {
	var out []Finding
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if m := shellEnv.FindString(line); m != "" {
			out = append(out, Finding{
				Rule: RuleShellExpansion, Severity: Medium, File: file, Line: n,
				Detail: fmt.Sprintf("%s…}: shell expansion of an env var in the prompt; upstream templates now inject a JSON file with @{.gemini/context.json}", m),
			})
		}
	}
	return out
}

// Workflow analyses one workflow file. Findings are only produced for jobs that contain an
// agent step (a `uses:` matching one of actions).
func Workflow(file string, data []byte, actions []string) ([]Finding, error) {
	if len(actions) == 0 {
		actions = DefaultActions
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil
	}
	top := doc.Content[0]
	triggers := triggerNames(get(top, "on"))
	jobs := get(top, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return nil, nil
	}
	var out []Finding
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		name := jobs.Content[i].Value
		steps := get(jobs.Content[i+1], "steps")
		if steps == nil || steps.Kind != yaml.SequenceNode {
			continue
		}
		var agent []*yaml.Node
		for _, st := range steps.Content {
			if u := get(st, "uses"); u != nil && matches(u.Value, actions) {
				agent = append(agent, u)
			}
		}
		if len(agent) == 0 {
			continue
		}
		for _, u := range agent {
			out = append(out, Finding{
				Rule: RuleAgentStep, Severity: Info, File: file, Line: u.Line, Job: name,
				Detail: fmt.Sprintf("uses %s; triggers: %s", u.Value, strings.Join(triggers, ", ")),
			})
		}
		for _, st := range steps.Content {
			u := get(st, "uses")
			if u != nil && strings.HasPrefix(strings.ToLower(u.Value), "actions/checkout@") {
				if !persistFalse(get(st, "with")) {
					out = append(out, Finding{
						Rule: RuleCheckoutToken, Severity: High, File: file, Line: u.Line, Job: name,
						Detail: "actions/checkout without persist-credentials: false in a job that runs an agent: the token stays on the runner for the whole job",
					})
				}
			}
			if r := get(st, "run"); r != nil {
				for k, line := range strings.Split(r.Value, "\n") {
					if m := untrusted.FindString(line); m != "" {
						out = append(out, Finding{
							Rule: RuleUntrustedRun, Severity: High, File: file, Line: runLine(r, k), Job: name,
							Detail: m + " interpolated straight into a run: script; pass it through env: and quote it",
						})
					}
				}
			}
		}
	}
	return out, nil
}

func runLine(r *yaml.Node, k int) int {
	if r.Style == yaml.LiteralStyle || r.Style == yaml.FoldedStyle {
		return r.Line + 1 + k
	}
	return r.Line
}

func matches(uses string, actions []string) bool {
	u := strings.ToLower(uses)
	for _, a := range actions {
		a = strings.ToLower(strings.TrimSpace(a))
		if a != "" && (u == a || strings.HasPrefix(u, a+"@") || strings.HasPrefix(u, a+"/")) {
			return true
		}
	}
	return false
}

func persistFalse(with *yaml.Node) bool {
	v := get(with, "persist-credentials")
	if v == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(v.Value), "false")
}

func triggerNames(on *yaml.Node) []string {
	if on == nil {
		return []string{"?"}
	}
	var names []string
	switch on.Kind {
	case yaml.ScalarNode:
		names = append(names, on.Value)
	case yaml.SequenceNode:
		for _, c := range on.Content {
			names = append(names, c.Value)
		}
	case yaml.MappingNode:
		for i := 0; i < len(on.Content); i += 2 {
			names = append(names, on.Content[i].Value)
		}
	}
	return names
}

// get returns the value node for key in a mapping node, or nil.
func get(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}
