from pydantic import BaseModel

class PredictRequest(BaseModel):
    url: str

class PredictResponse(BaseModel):
    url: str
    is_phishing: bool
    confidence: float
