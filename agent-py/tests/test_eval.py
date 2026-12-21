from pathlib import Path

import pytest

from runner import run_eval


def test_example_diff_eval(trustdiff_binary: Path | None, repo_root: Path) -> None:
    if trustdiff_binary is None:
        pytest.skip("trustdiff binary unavailable (Go not installed or build failed)")
    report = run_eval(repo_root, trustdiff_binary)
    assert report.failed == 0, report.messages
    assert report.cases_total >= 8