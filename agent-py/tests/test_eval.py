from pathlib import Path

from eval.runner import run_eval


def test_example_diff_eval() -> None:
    root = Path(__file__).resolve().parents[2]
    report = run_eval(root)
    assert report.failed == 0, report.messages