# trustdiff

Offline-first deterministic + bounded-agent security gate and living threat-model CLI for Go, Python, and Kubernetes pull/merge requests.

## Problem

Security checks in CI tend to fail in one of two ways: they are too noisy, so engineers learn to ignore them, or they are blind to changes in business logic and trust boundaries (authorization regressions, privilege escalation, new external sinks). trustdiff analyzes only what a change introduces, produces a small set of actionable findings, and keeps a threat model in sync with the code.

## Example MR gate output (`make demo`)

```markdown
## trustdiff security summary

**Gate failed** at threshold `high`. Blocking findings: 1

| Severity | Rule | Location | Title |
|----------|------|----------|-------|
| high | `go.authz.missing-ownership-check` | `go-api/handlers/listing.go:4` | Authorization or ownership check removed (blocking) |
```

## How trustdiff differs

| Capability | trustdiff | Semgrep | DryRun / generic SAST | GitHub Advanced Security |
|------------|-----------|---------|-------------------------|---------------------------|
| Offline / air-gapped GitLab CI | Yes (default `--offline`) | Partial (rules local, cloud opt-in) | Varies | No (cloud-hosted) |
| Deterministic diff-scoped core | Yes (Go engine) | Pattern-based full-file scan | Varies | Platform-dependent |
| OPA/Rego policy packs | Yes (embedded K8s rules) | No native OPA in CLI | Rare | Limited |
| Bounded local LLM triage | Yes (Ollama/vLLM OpenAI API) | No | Some vendors | Cloud models only |
| Living threat-model delta | Yes (`THREAT_MODEL.md`) | No | No | No |

## Architecture

```mermaid
flowchart LR
  D[PR/MR diff] --> E[engine-go: diff parser, Go AST, K8s, OPA, SARIF ingest]
  E -->|FindingGraph JSON| A[agent-py: Python AST, guard, bounded reviewer]
  A -->|AgentVerdict JSON| R[reporter: Markdown, JSON, SARIF, exit code]
  A --> T[THREAT_MODEL.md delta]
```

The two components communicate only through the JSON Schemas in `contracts/`.

## Offline-first design

- The deterministic core runs with no network access and no LLM API key.
- `--agent --offline` runs Go + Python AST enrichment + deterministic triage with no external calls.
- Agent mode with `--no-offline` uses a bounded OpenAI-compatible client (`--base-url`, `--model`) with strict JSON validation and fail-safe fallback (`metadata.fallback_used`).
- Untrusted diff content is sanitized, delimiter-wrapped, and checked for prompt injection before any model call.

## Seeded benchmark (`agent-py/eval/cases.yaml`)

10 seeded diffs (Go, Python, Kubernetes, benign refactors). Latest harness run on this repository:

| Cases | Precision | Recall | False positives (benign cases) |
|------:|----------:|-------:|-------------------------------:|
| 10 | 1.000 | 1.000 | 0 |

Run locally: `cd agent-py && pytest tests/test_eval.py -v` (builds or uses `bin/trustdiff` automatically).

## Quickstart

```sh
make test          # go vet/test + pytest (eval harness)
make demo            # offline scans + Python agent pipeline on diff 04
./bin/trustdiff scan --diff examples/classifieds-service/diffs/01_idor_missing_authz.diff --format md --offline
./bin/trustdiff scan --diff examples/classifieds-service/diffs/04_py_missing_auth_dep.diff --format md --offline --agent
trustdiff-agent analyze --input graph.json --out verdicts.json --offline --diff mr.diff
```

## Exit codes

| Code | Meaning |
|-----:|---------|
| 0 | Gate passed |
| 1 | Gate failed (blocking findings) |
| 2 | Scanner/config/policy failure (fail-closed) |

## Repository layout

```
contracts/     JSON Schemas shared by Go and Python
engine-go/     Deterministic Go engine and CLI
agent-py/      Python enrichment, triage, and threat-model updates
examples/      Example service with seeded diffs
```

## Roadmap

1. Deeper cross-hunk data-flow and symbol-aware diff reconstruction
2. SARIF correlation and deduplication across gosec and Semgrep
3. Git provider integrations (GitHub, GitLab) for MR comments
4. Expanded Rego packs and custom rule authoring UI
5. Per-service threat-model baselines with automatic PR deltas

## License

Apache-2.0