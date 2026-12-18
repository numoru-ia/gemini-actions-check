// Command gemini-actions-check reads the GitHub Actions workflows and Gemini CLI command
// templates of one or more repositories and reports the patterns that the fixes behind
// GHSA-g6vw-c6rx-j9ph (CVE-2026-85259) removed from the run-gemini-cli example workflows.
// Offline: it never runs a workflow, a command or a network request.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/numoru-ia/gemini-actions-check/internal/scan"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gemini-actions-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ci := fs.Bool("ci", false, "exit 2 if a high or medium finding is reported")
	md := fs.Bool("md", false, "print a Markdown table")
	quiet := fs.Bool("q", false, "hide the agent-step inventory lines")
	extra := fs.String("action", "", "comma-separated extra `uses:` prefixes to treat as agent steps (e.g. anthropics/claude-code-action)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: gemini-actions-check [-ci] [-md] [-q] [-action a,b] [dir ...]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}
	actions := append([]string{}, scan.DefaultActions...)
	for _, a := range strings.Split(*extra, ",") {
		if a = strings.TrimSpace(a); a != "" {
			actions = append(actions, a)
		}
	}
	roots := fs.Args()
	if len(roots) == 0 {
		roots = []string{"."}
	}
	var all []scan.Finding
	for _, root := range roots {
		st, err := os.Stat(root)
		if err != nil || !st.IsDir() {
			fmt.Fprintf(stderr, "gemini-actions-check: %s is not a directory\n", root)
			return 1
		}
		res, err := scan.Scan(root, actions)
		if err != nil {
			fmt.Fprintf(stderr, "gemini-actions-check: %v\n", err)
			return 1
		}
		for i := range res {
			if len(roots) > 1 {
				res[i].File = strings.TrimSuffix(root, "/") + "/" + res[i].File
			}
		}
		all = append(all, res...)
	}
	bad := 0
	if *md {
		fmt.Fprintln(stdout, "| Severity | Rule | File | Job | Detail |")
		fmt.Fprintln(stdout, "|---|---|---|---|---|")
	}
	for _, f := range all {
		if f.Severity == scan.High || f.Severity == scan.Medium {
			bad++
		}
		if *quiet && f.Rule == scan.RuleAgentStep {
			continue
		}
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		if *md {
			fmt.Fprintf(stdout, "| %s | %s | `%s` | %s | %s |\n", f.Severity, f.Rule, loc, f.Job, strings.ReplaceAll(f.Detail, "|", `\|`))
			continue
		}
		job := ""
		if f.Job != "" {
			job = " [" + f.Job + "]"
		}
		fmt.Fprintf(stdout, "%-6s %-24s %s%s  %s\n", f.Severity, f.Rule, loc, job, f.Detail)
	}
	if !*md {
		fmt.Fprintf(stdout, "\n%d high/medium finding(s). Reference: %s (%s).\n", bad, scan.AdvisoryID, scan.CVE)
	}
	if *ci && bad > 0 {
		return 2
	}
	return 0
}
