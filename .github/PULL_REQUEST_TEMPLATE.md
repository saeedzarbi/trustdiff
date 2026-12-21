## Summary

<!-- What does this change and why? -->

## Checklist

- [ ] Tests pass (`go test ./...`, `pytest`)
- [ ] False-positive check: benign diff cases still produce zero findings
- [ ] New rules include true-positive and true-negative cases
- [ ] Schema contract check: `contracts/` and Pydantic models are in sync
- [ ] Offline-first guarantee: no network calls in `--offline` mode
- [ ] CHANGELOG updated under `[Unreleased]`
