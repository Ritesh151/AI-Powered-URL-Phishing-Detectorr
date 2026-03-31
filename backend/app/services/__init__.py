"""
Services Module - Updated with all detection services
"""

from .feature_extractor import feature_extractor, FeatureExtractor
from .heuristic_engine import heuristic_engine, HeuristicEngine
from .threat_intel import threat_intel_service, ThreatIntelService
from .model_service import model_service, ModelService
from .deep_learning import deep_learning_service, DeepLearningService
from .brand_detector import brand_detector, BrandImpersonationDetector
from .homograph_detector import homograph_detector, HomographDetector
from .behavior_simulator import behavior_simulator, BehaviorSimulator
from .enhanced_detection import enhanced_detection, EnhancedDetectionService

__all__ = [
    "feature_extractor",
    "FeatureExtractor",
    "heuristic_engine",
    "HeuristicEngine",
    "threat_intel_service",
    "ThreatIntelService",
    "model_service",
    "ModelService",
    "deep_learning_service",
    "DeepLearningService",
    "brand_detector",
    "BrandImpersonationDetector",
    "homograph_detector",
    "HomographDetector",
    "behavior_simulator",
    "BehaviorSimulator",
    "enhanced_detection",
    "EnhancedDetectionService",
]
