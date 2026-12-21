# trustdiff

Offline-first deterministic + bounded-agent security gate and living threat-model CLI for Go, Python, and Kubernetes pull/merge requests.

## Problem

Security checks in CI tend to fail in one of two ways: they are too noisy, so engineers learn to ignore them, or they are blind to changes in business logic and trust boundaries (authorization regressions, privilege escalation, new external sinks). trustdiff analyzes only what a change introduces, produces a small set of actionable findings, and keeps a threat model in sync with the code.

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
- The LLM layer is optional, bounded (fixed budget per finding), schema-validated, and works with local OpenAI-compatible endpoints (Ollama, vLLM).
- Untrusted diff content is sanitized and checked for prompt injection before any model call.

## Repository layout

```
contracts/     JSON Schemas shared by Go and Python
engine-go/     Deterministic Go engine and CLI
agent-py/      Python enrichment, triage, and threat-model updates
examples/      Example service with seeded diffs
```

## Quickstart

```sh
make test          # Go + Python unit tests and eval harness
make demo          # offline scan of the three example diffs
./bin/trustdiff scan --diff examples/classifieds-service/diffs/01_idor_missing_authz.diff --format md --offline
trustdiff-agent analyze --input graph.json --out verdicts.json --offline
```

`make test` builds `bin/trustdiff` first. The eval harness checks that seeded example diffs match expected finding categories.

## Roadmap

1. Deeper data-flow and symbol-aware diff analysis
2. SARIF correlation and deduplication across gosec and Semgrep
3. Bounded agent triage against local OpenAI-compatible endpoints
4. Git provider integrations (GitHub, GitLab) for MR comments
5. Expanded Rego policy packs and custom rule authoring

## License

Apache-2.0
