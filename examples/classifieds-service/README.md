# classifieds-service example

A small marketplace service used to demonstrate trustdiff:

- `go-api/`: Go HTTP listing service (create, update, delete listings)
- `py-moderation/`: FastAPI moderation service
- `deploy/`: Kubernetes Deployment and RBAC manifests
- `diffs/`: seeded diffs with ground-truth labels in `agent-py/eval/cases.yaml`

Seeded diffs:

- `01_idor_missing_authz.diff` — removes an ownership check (true positive, `authz`)
- `02_k8s_privileged_rbac.diff` — privileged container and wildcard RBAC verbs (true positive, `k8s_privilege` + `rbac`)
- `03_benign_refactor.diff` — extracts a decoder helper (true negative, zero findings)

Run offline scans from the repository root:

```sh
./bin/trustdiff scan --diff examples/classifieds-service/diffs/01_idor_missing_authz.diff --format md --offline
```
