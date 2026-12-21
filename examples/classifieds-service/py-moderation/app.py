from fastapi import APIRouter, Depends

router = APIRouter()


def current_user():
    return {"id": "mod-1"}


@router.post("/moderate")
def moderate(item_id: str, user=Depends(current_user)):
    return {"item_id": item_id, "status": "queued"}