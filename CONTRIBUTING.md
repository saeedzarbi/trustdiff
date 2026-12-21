# Contributing to trustdiff

## Local setup

Requirements: Go 1.23+, Python 3.12+, make.

```bash
# Go engine
cd engine-go && go vet ./... && go test ./... && go build ./...

# Python agent
cd agent-py && python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]" && pytest -v

# End-to-end offline demo
make demo
```

## Adding an OPA/Rego rule

1. Add `engine-go/internal/policy/rules/<name>.rego`; rules are loaded automatically.
2. Use a stable rule ID, a severity, and a one-line remediation message.
3. Add unit tests for the rule, including a non-matching input.

## Adding an AST check (Go or Python)

1. Go checks live in `engine-go/internal/astgo/`; Python checks in `agent-py/src/trustdiff_agent/ast_py.py`.
2. Prefer structural AST analysis over substring matching.
3. Emit findings that validate against `contracts/finding_graph.schema.json`.

## Benchmark expectations

Every new rule or check must ship with:

- at least one **true-positive** diff case, and
- at least one **true-negative** diff case (a realistic change that must not trigger it),

added to `examples/` and labeled in `agent-py/eval/cases.yaml`. PRs that reduce precision on the existing suite will not be merged without justification.

## Pull request checklist

- [ ] `go test ./...` and `pytest` pass
- [ ] `make demo` output unchanged or intentionally updated
- [ ] New rules include TP and TN cases
- [ ] Schema changes update both `contracts/` and Pydantic models
- [ ] No new network calls in `--offline` mode
- [ ] Code is formatted (`gofmt`) and all text is English
