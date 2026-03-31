"""
API Schemas - Enhanced Pydantic models for request/response validation
"""

from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field, field_validator
from enum import Enum


class ThreatLevel(str, Enum):
    SAFE = "Safe"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class PredictionResult(str, Enum):
    PHISHING = "Phishing"
    SAFE = "Safe"


class URLScanRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="URL to scan")

    @field_validator("url")
    @classmethod
    def validate_url(cls, v):
        v = v.strip()
        if not v:
            raise ValueError("URL cannot be empty")
        return v


class LayerScores(BaseModel):
    ml: Dict[str, Any]
    deep_learning: Dict[str, Any]
    heuristic: Dict[str, Any]
    brand: Dict[str, Any]
    threat_intel: Dict[str, Any]
    homograph: Dict[str, Any]


class URLScanResponse(BaseModel):
    url: str
    domain: str
    prediction: PredictionResult
    confidence: float = Field(ge=0.0, le=1.0)
    risk_score: int = Field(ge=0, le=100)
    threat_level: ThreatLevel
    scan_time_ms: int
    layers: LayerScores
    reasons: List[str]
    recommendations: List[str]
    feature_importance: Dict[str, float]
    scan_id: str
    timestamp: str
    model_version: str
    detection_metadata: Dict[str, Any]

    class Config:
        json_schema_extra = {
            "example": {
                "url": "https://g00gle-secure-login.xyz/verify?account=update",
                "domain": "g00gle-secure-login.xyz",
                "prediction": "Phishing",
                "confidence": 0.94,
                "risk_score": 89,
                "threat_level": "High",
                "scan_time_ms": 145,
                "layers": {
                    "ml": {"score": 0.92, "anomalies": ["Unusual digit ratio"]},
                    "deep_learning": {"score": 0.88, "pattern": "digit_substitution"},
                    "heuristic": {"score": 0.85, "rules_triggered": 5},
                    "brand": {
                        "score": 0.90,
                        "is_impersonation": True,
                        "matched_brand": "google",
                    },
                    "threat_intel": {"score": 0.75, "is_blacklisted": False},
                },
                "reasons": [
                    "ML model strongly indicates phishing",
                    "Deep learning detected: digit_substitution",
                    "Impersonates google using: digit_substitution",
                ],
                "recommendations": ["DO NOT open this URL", "Do not enter credentials"],
                "feature_importance": {"digit_ratio": 0.18, "entropy": 0.15},
                "scan_id": "a1b2c3d4e5f6g7",
                "timestamp": "2024-01-15T10:30:00Z",
                "model_version": "2.0.0",
            }
        }


class BatchScanRequest(BaseModel):
    urls: List[str] = Field(
        ..., min_length=1, max_length=100, description="URLs to scan"
    )

    @field_validator("urls")
    @classmethod
    def validate_urls(cls, v):
        if len(v) > 100:
            raise ValueError("Maximum 100 URLs per batch")
        return [url.strip() for url in v if url.strip()]


class BatchScanResponse(BaseModel):
    results: List[URLScanResponse]
    total: int
    phishing_count: int
    safe_count: int
    processing_time_ms: int


class EmailScanRequest(BaseModel):
    email_content: str = Field(
        ..., min_length=1, max_length=50000, description="Email content to scan"
    )
    extract_urls_only: bool = Field(
        default=True, description="Extract and scan URLs only"
    )


class EmailScanResponse(BaseModel):
    urls_found: List[str]
    scan_results: List[URLScanResponse]
    risk_summary: Dict[str, Any]
    phishing_urls: List[str]
    safe_urls: List[str]


class HealthResponse(BaseModel):
    status: str
    version: str
    all_layers_ready: bool
    layers: Dict[str, bool]
    uptime_seconds: float


class StatsResponse(BaseModel):
    total_scans: int
    phishing_detected: int
    safe_urls: int
    avg_risk_score: float
    avg_scan_time_ms: float
    layer_performance: Dict[str, float]


class ErrorResponse(BaseModel):
    error: str
    detail: Optional[str] = None
    code: str
