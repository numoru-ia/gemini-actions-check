package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunExamples(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-ci", "../../examples/copied-v0.1.22"}, &out, &errb); code != 2 {
		t.Fatalf("code %d, stderr %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "4 high/medium finding(s)") {
		t.Fatal(out.String())
	}
	out.Reset()
	if code := run([]string{"-ci", "../../examples/hardened"}, &out, &errb); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
}

func TestRunMarkdownQuiet(t *testing.T) {
	var out, errb bytes.Buffer
	run([]string{"-md", "-q", "../../examples/copied-v0.1.22"}, &out, &errb)
	s := out.String()
	if !strings.HasPrefix(s, "| Severity |") || strings.Contains(s, "agent-step") {
		t.Fatal(s)
	}
}

func TestRunBadDir(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"/nonexistent-dir-xyz"}, &out, &errb); code != 1 {
		t.Fatalf("code %d", code)
	}
}
