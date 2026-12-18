#!/usr/bin/env bash
# End-to-end demo against the fictitious repositories in examples/. No network, nothing is executed.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=./bin/gemini-actions-check
[ -x "$BIN" ] || go build -o bin/ ./cmd/...

echo "== workflow copied before the May 2026 changes"
set +e
"$BIN" -ci examples/copied-v0.1.22 | tee /tmp/gac-demo1.txt
code=${PIPESTATUS[0]}
set -e
[ "$code" -eq 2 ] || { echo "expected exit 2, got $code"; exit 1; }
grep -q "^high   checkout-persists-token .*gemini-invoke.yml:14" /tmp/gac-demo1.txt
grep -q "^high   untrusted-expr-in-run .*gemini-invoke.yml:18" /tmp/gac-demo1.txt
grep -q "^medium command-shell-expansion .*gemini-invoke.toml:4" /tmp/gac-demo1.txt
if grep -q "lint.yml" /tmp/gac-demo1.txt; then echo "lint.yml has no agent step and must not be reported"; exit 1; fi

echo
echo "== hardened repository: exit 0"
"$BIN" -ci examples/hardened | tee /tmp/gac-demo2.txt
grep -q "^0 high/medium" /tmp/gac-demo2.txt
echo
echo "demo OK"
