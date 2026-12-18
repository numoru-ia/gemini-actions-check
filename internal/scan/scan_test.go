package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func rules(fs []Finding) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.Rule]++
	}
	return m
}

func TestWorkflowCheckoutWithoutPersist(t *testing.T) {
	y := `on: [issues, issue_comment]
jobs:
  triage:
    steps:
      - uses: actions/checkout@v5
      - uses: google-github-actions/run-gemini-cli@v0
`
	fs, err := Workflow("w.yml", []byte(y), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := rules(fs)
	if r[RuleCheckoutToken] != 1 || r[RuleAgentStep] != 1 {
		t.Fatalf("got %v", fs)
	}
	for _, f := range fs {
		if f.Rule == RuleCheckoutToken && f.Line != 5 {
			t.Fatalf("line %d", f.Line)
		}
		if f.Rule == RuleAgentStep && f.Detail != "uses google-github-actions/run-gemini-cli@v0; triggers: issues, issue_comment" {
			t.Fatalf("detail %q", f.Detail)
		}
	}
}

func TestWorkflowPersistFalseVariants(t *testing.T) {
	for _, v := range []string{"false", "'false'", `"false"`, "False"} {
		y := "on: issues\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          persist-credentials: " + v + "\n      - uses: google-github-actions/run-gemini-cli@v0\n"
		fs, err := Workflow("w.yml", []byte(y), nil)
		if err != nil {
			t.Fatal(err)
		}
		if rules(fs)[RuleCheckoutToken] != 0 {
			t.Fatalf("%s: %v", v, fs)
		}
	}
	y := "on: issues\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          persist-credentials: true\n      - uses: google-github-actions/run-gemini-cli@v0\n"
	fs, _ := Workflow("w.yml", []byte(y), nil)
	if rules(fs)[RuleCheckoutToken] != 1 {
		t.Fatalf("persist true must be reported: %v", fs)
	}
}

func TestWorkflowOnlyAgentJobs(t *testing.T) {
	y := `on: push
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.head_commit.message }}"
  agent:
    steps:
      - uses: google-github-actions/run-gemini-cli@main
`
	fs, _ := Workflow("w.yml", []byte(y), nil)
	r := rules(fs)
	if r[RuleCheckoutToken] != 0 || r[RuleUntrustedRun] != 0 || r[RuleAgentStep] != 1 {
		t.Fatalf("got %v", fs)
	}
}

func TestUntrustedRunLines(t *testing.T) {
	y := `on: issue_comment
jobs:
  j:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
      - run: |
          echo ok
          echo "${{ github.event.comment.body }}"
      - run: echo "${{ github.head_ref }}"
      - run: echo "${{ github.event.issue.number }}"
      - run: echo "$BODY"
        env:
          BODY: ${{ github.event.issue.body }}
`
	fs, _ := Workflow("w.yml", []byte(y), nil)
	var lines []int
	for _, f := range fs {
		if f.Rule == RuleUntrustedRun {
			lines = append(lines, f.Line)
		}
	}
	if len(lines) != 2 || lines[0] != 8 || lines[1] != 9 {
		t.Fatalf("lines %v (%v)", lines, fs)
	}
}

func TestExtraActions(t *testing.T) {
	y := "on: issues\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: anthropics/claude-code-action@v1\n"
	fs, _ := Workflow("w.yml", []byte(y), nil)
	if len(fs) != 0 {
		t.Fatalf("default list must not match: %v", fs)
	}
	fs, _ = Workflow("w.yml", []byte(y), []string{"anthropics/claude-code-action"})
	if rules(fs)[RuleCheckoutToken] != 1 {
		t.Fatalf("got %v", fs)
	}
}

func TestCommand(t *testing.T) {
	c := "prompt = \"\"\"\nTitle: !{echo $TITLE}\nBody: !{echo ${BODY}}\nCtx: @{.gemini/context.json}\nDiff: !{git diff --staged}\n\"\"\"\n"
	fs := Command("c.toml", []byte(c))
	if len(fs) != 2 || fs[0].Line != 2 || fs[1].Line != 3 {
		t.Fatalf("got %v", fs)
	}
}

func TestScanWalk(t *testing.T) {
	dir := t.TempDir()
	must := func(p, s string) {
		p = filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must(".github/workflows/a.yaml", "on: issues\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: google-github-actions/run-gemini-cli@v0\n")
	must(".github/workflows/broken.yml", "jobs: [\n")
	must(".github/commands/c.toml", "p = \"!{echo $X}\"\n")
	must("node_modules/x/.github/workflows/a.yml", "on: issues\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: google-github-actions/run-gemini-cli@v0\n")
	must("docs/a.yml", "on: issues\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: google-github-actions/run-gemini-cli@v0\n")
	fs, err := Scan(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := rules(fs)
	if r[RuleCheckoutToken] != 1 || r[RuleShellExpansion] != 1 || r["parse-error"] != 1 {
		t.Fatalf("got %v", fs)
	}
}
