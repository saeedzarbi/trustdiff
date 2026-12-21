# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Security policy, contributing guide, issue/PR templates, and Dependabot configuration.

## [0.1.0] - 2026-12-21

### Added
- Offline-first Go engine (`trustdiff scan`) with unified diff parsing, Go AST authz/IDOR, SQL, command, and SSRF checks.
- Kubernetes manifest analysis with embedded OPA/Rego policies and fail-closed evaluation.
- Python agent (`trustdiff-agent`) with FastAPI/Django AST analysis, prompt-injection guard, and bounded local-LLM triage with deterministic fallback.
- JSON Schema contracts between engine and agent.
- Markdown, JSON, and SARIF 2.1.0 reporting with CI severity gate exit codes.
- Example classifieds service, seeded diffs, and an evaluation harness.

[Unreleased]: https://github.com/saeedzarbi/trustdiff/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/saeedzarbi/trustdiff/releases/tag/v0.1.0
