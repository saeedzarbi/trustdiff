# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |
| < 0.1   | No        |

## Reporting a Vulnerability

Please do not open public issues for security problems.

Report privately via GitHub Security Advisories:
https://github.com/saeedzarbi/trustdiff/security/advisories/new

Include affected version/commit, a minimal reproducing diff or config, and observed vs. expected behavior. You can expect an acknowledgement within 5 business days and a fix or mitigation plan within 30 days for confirmed issues. Coordinated disclosure is appreciated.

## Scope

In scope:

- **Untrusted diff handling.** Diffs are attacker-controlled input. Prompt-injection payloads in code, comments, or strings that alter agent verdicts, suppress findings, or bypass `guard.py` sanitization.
- **Fail-closed gate guarantees.** Any condition where a policy load/evaluation error, agent failure, schema violation, or malformed input causes the CI gate to pass (exit 0) instead of failing closed.
- **Offline-first guarantee.** Any network call made in `--offline` mode.
- **Contract integrity.** Output that bypasses `contracts/*.schema.json` validation between the Go engine and Python agent.
- Parser crashes, resource exhaustion, or path traversal triggered by crafted diffs, YAML, or SARIF input.

Out of scope:

- False positives / false negatives of individual rules (use the bug report template).
- Vulnerabilities in a third-party LLM endpoint you configure.
- Issues requiring an already-compromised CI runner.
