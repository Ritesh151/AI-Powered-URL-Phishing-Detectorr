from pydantic import BaseModel
from typing import List

class HistoryItem(BaseModel):
    url: str
    result: str
    confidence: float
    timestamp: str

class HistoryResponse(BaseModel):
    history: List[HistoryItem]
