from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.services.history_service import get_history, save_history

class HistoryRequest(BaseModel):
    url: str
    result: str
    confidence: float

router = APIRouter()

@router.get("/history")
async def get_scan_history():
    try:
        history = get_history()
        return history
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/history")
async def save_scan_result(request: HistoryRequest):
    try:
        save_history(request.model_dump())
        return {"message": "History saved"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
