# classifieds-service example

A small marketplace service used to demonstrate trustdiff:

- `go-api/`: Go HTTP listing service (create, update, delete listings)
- `py-moderation/`: FastAPI moderation service
- `deploy/`: Kubernetes Deployment and RBAC manifests
- `diffs/`: seeded diffs with ground-truth labels in `agent-py/eval/cases.yaml`

Planned diffs: `01_idor_missing_authz.diff` (true positive), `02_k8s_privileged_rbac.diff` (true positive), `03_benign_refactor.diff` (true negative).
