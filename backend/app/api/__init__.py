"""
API Module - FastAPI routes and endpoints
"""

from .endpoints import router
from .schemas import (
    URLScanRequest,
    URLScanResponse,
    BatchScanRequest,
    BatchScanResponse,
    HealthResponse,
    ErrorResponse,
    ThreatLevel,
    PredictionResult,
)

__all__ = [
    "router",
    "URLScanRequest",
    "URLScanResponse",
    "BatchScanRequest",
    "BatchScanResponse",
    "HealthResponse",
    "ErrorResponse",
    "ThreatLevel",
    "PredictionResult",
]
