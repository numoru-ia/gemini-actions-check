# gemini-actions-check

Reads the GitHub Actions workflows and Gemini CLI command templates of your repositories and reports
the patterns that the fixes behind **[GHSA-g6vw-c6rx-j9ph](https://github.com/advisories/GHSA-g6vw-c6rx-j9ph)
(CVE-2026-85259)** removed from the `run-gemini-cli` example workflows. Offline; it never runs a
workflow, a command or a network request.

Companion to the Numoru article
[«Gemini CLI en GitHub Actions: el arreglo de la CVE 10.0 está en tu YAML, no en una versión»](https://numoru.com/en/contributions/gemini-cli-actions-arreglo-en-tu-yaml).

## Why

The advisory (published 2026-12-01, CVSS 4.0 10.0) covers automated triage workflows in Gemini CLI and
the `run-gemini-cli` GitHub Action "prior to 2026-05-12": crafted issue input lets an unauthenticated
attacker run commands or read sensitive files on the runner. It lists **no affected package or
version range**, and the pull requests it references
([run-gemini-cli#518](https://github.com/google-github-actions/run-gemini-cli/pull/518),
[gemini-cli#26897](https://github.com/google-gemini/gemini-cli/pull/26897)) change workflow files:
they add `persist-credentials: false` to every `actions/checkout` step.

These workflows are installed by **copying** them into your repository (README options A and B). A
copy does not update itself. At the time of writing, the latest release of `run-gemini-cli` is
`v0.1.22` (2026-04-24), and `/setup-github` downloads the example files from the latest release tag.
Run against the `v0.1.22` examples, this tool reports 3 checkout steps without
`persist-credentials: false` and 28 `!{echo $VAR}` lines in 6 command templates; against `main` it
reports none.

## What it checks

Only jobs that contain an agent step (`uses: google-github-actions/run-gemini-cli@…` by default; add
more with `-action`).

| Rule | Severity | What |
|---|---|---|
| `checkout-persists-token` | high | `actions/checkout` in the agent's job without `persist-credentials: false`. The checkout default is `true`: the token is kept in the local git config until post-job cleanup, inside the workspace the agent can read. |
| `untrusted-expr-in-run` | high | `${{ github.event.issue.title }}`, `…body`, `comment.body`, `github.head_ref`, etc. interpolated straight into a `run:` script ([GitHub: script injections](https://docs.github.com/en/actions/concepts/security/script-injections)). |
| `command-shell-expansion` | medium | `!{echo $VAR}` in `.github/commands/*.toml`: shell execution to put issue text into the prompt. Upstream templates moved to `@{.gemini/context.json}` (PRs #511 and #541). |
| `agent-step` | info | Inventory: where the agent runs, with which ref and triggers. |

## Usage

```sh
go install github.com/numoru-ia/gemini-actions-check/cmd/gemini-actions-check@latest

gemini-actions-check                 # current repository
gemini-actions-check ~/code/*        # several repositories
gemini-actions-check -ci .           # exit 2 on any high/medium finding
gemini-actions-check -md -q . > out.md
gemini-actions-check -action anthropics/claude-code-action,openai/codex-action .
```

`examples/demo.sh` runs it on two fictitious repositories.

## What to do with a finding

1. Diff your copies against `examples/workflows` on `main` of
   [run-gemini-cli](https://github.com/google-github-actions/run-gemini-cli/tree/main/examples/workflows),
   not against the release tag.
2. Add `persist-credentials: false` to every checkout in a job that runs the agent.
3. Move untrusted text to `env:` and into a file (`.gemini/context.json`), not into a shell.
4. If the workflow ran on public issues while vulnerable, treat the tokens and secrets that job could
   reach as exposed and review the runs.

## Limits

- Pattern matching on YAML and TOML, not a proof of exploitability or of safety. Reusable workflows
  and composite actions in other repositories are not followed.
- `-action` only changes which jobs are inspected; it does not claim that other agent actions are
  affected by this advisory.
- It does not detect exploitation.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
