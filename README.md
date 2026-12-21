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
make build-go
make test
./bin/trustdiff --version
```

## Roadmap

1. Unified diff parser and FindingGraph builder
2. Go and Kubernetes analyzers, starter Rego policies
3. Python AST analyzer, guard, offline reviewer
4. Markdown/SARIF reporting and CI severity gate
5. Evaluation harness (precision, recall, false-positive rate)
6. Optional local LLM triage

## License

Apache-2.0
