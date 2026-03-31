from fastapi import APIRouter, HTTPException

from app.ml.model_loader import get_model_info, reload_model

router = APIRouter()

@router.get("/model-info")
async def get_model_information():
    try:
        info = get_model_info()
        return info
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/model/reload")
async def reload_model_endpoint():
    try:
        reload_model()
        return {"message": "Model reloaded"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
