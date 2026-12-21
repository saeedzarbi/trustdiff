# Threat model: classifieds-service

## Assets
- User accounts and sessions
- Listings and their ownership
- Moderation decisions
- Cluster credentials (service account tokens)

## Trust boundaries
1. Internet -> go-api (authenticated users and anonymous readers)
2. go-api -> py-moderation (internal service call)
3. Services -> PostgreSQL
4. Workloads -> Kubernetes API (service account RBAC)

## Key threats
| ID | Threat | Boundary | Control |
|----|--------|----------|---------|
| T1 | IDOR: editing or deleting another user's listing | 1 | Ownership check on every write handler |
| T2 | SQL injection in listing search | 3 | Parameterized queries only |
| T3 | SSRF through image URL fetch in moderation | 2 | URL allowlist, no internal ranges |
| T4 | Container escape from privileged pod | 4 | Non-root, no privileged mode, read-only root FS |
| T5 | Privilege escalation through RBAC | 4 | Least-privilege Role, no wildcard verbs |

## Trust boundary changes
No changes recorded yet.
