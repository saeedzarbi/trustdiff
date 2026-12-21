from trustdiff_agent.reviewer import review
from trustdiff_agent.schemas import FindingGraph

GRAPH = {
    "schema_version": "1.0",
    "scan": {"tool_version": "0.0.1", "generated_at": "2026-01-01T00:00:00Z", "offline": True},
    "files": [{"path": "api/listing.go", "language": "go", "status": "modified"}],
    "findings": [
        {
            "id": "F1",
            "rule_id": "go.authz.missing-ownership-check",
            "category": "authz",
            "severity": "high",
            "confidence": 0.9,
            "title": "Ownership check removed",
            "location": {"path": "api/listing.go", "start_line": 42},
            "source": "astgo",
        }
    ],
}


def test_graph_round_trip_and_offline_gate() -> None:
    graph = FindingGraph.model_validate(GRAPH)
    verdict = review(graph)
    assert verdict.mode == "offline"
    assert verdict.gate.failed
    assert verdict.gate.blocking_ids == ["F1"]
