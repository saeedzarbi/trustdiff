from trustdiff_agent.ast_py import analyze_source


def test_fastapi_missing_auth_dependency() -> None:
    src = '''
from fastapi import APIRouter
router = APIRouter()

@router.post("/moderate")
def moderate(item_id: str):
    return {"ok": True}
'''
    issues = analyze_source(src)
    assert any(i.rule_id == "py.authz.missing-dependency" for i in issues)


def test_sql_format_execute() -> None:
    src = "def q(uid):\n    cur.execute(f'SELECT 1 WHERE id={uid}')\n"
    issues = analyze_source(src)
    assert any(i.rule_id == "py.injection.sql-format" for i in issues)