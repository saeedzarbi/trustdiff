from pathlib import Path

from trustdiff_agent.enrich import _build_source, _python_added_chunks


def test_python_hunk_maps_to_file_line() -> None:
    diff = Path(__file__).resolve().parents[2] / "examples/classifieds-service/diffs/04_py_missing_auth_dep.diff"
    chunks = _python_added_chunks(diff.read_text(encoding="utf-8"))
    lines = chunks["py-moderation/app.py"]
    src, line_map = _build_source(lines)
    ast_def_line = next(i + 1 for i, s in enumerate(src.splitlines()) if s.startswith("def override_status"))
    assert line_map[ast_def_line - 1] == 17