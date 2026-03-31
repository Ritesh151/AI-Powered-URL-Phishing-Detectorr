"""
Pydantic Schemas for API Request/Response Validation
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
    model_version: str = "2.0.0"
    detection_metadata: Dict[str, Any] = Field(default_factory=dict)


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


class ErrorResponse(BaseModel):
    error: str
    detail: Optional[str] = None
    code: str
