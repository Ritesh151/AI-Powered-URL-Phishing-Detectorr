"""
Hybrid Detection Service - Combines ML, Heuristics, and Threat Intelligence
This is the core detection engine
"""

import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse
import hashlib

from ..core.config import settings
from ..core.logging import setup_logging
from ..models.data import BLACKLIST
from .feature_extractor import feature_extractor
from .heuristic_engine import heuristic_engine
from .threat_intel import threat_intel_service
from .model_service import model_service

logger = setup_logging("detection")


class HybridDetectionService:
    """
    Hybrid detection engine combining:
    1. Machine Learning (LightGBM/XGBoost/RF)
    2. Heuristic Rules
    3. Threat Intelligence (Blacklists)
    """

    def __init__(self):
        self.ml_weight = settings.ml_weight
        self.heuristic_weight = settings.heuristic_weight
        self.blacklist_weight = settings.blacklist_weight

    def analyze(self, url: str) -> Dict:
        """
        Perform comprehensive URL analysis
        Returns detailed scan results
        """
        start_time = time.time()

        url = url.strip()

        parsed = urlparse(url)
        domain = parsed.netloc or (
            parsed.path.split("/")[0] if "/" in parsed.path else parsed.path
        )

        if "@" in domain:
            domain = domain.split("@")[1]
        if ":" in domain:
            domain = domain.split(":")[0]

        features = feature_extractor.extract(url)

        ml_probability = self._get_ml_prediction(url, features)

        heuristic_score, triggered_rules = self._get_heuristic_analysis(url, features)

        blacklist_match, threat_type, blacklist_metadata = self._check_threat_intel(
            url, domain
        )

        final_score = self._calculate_final_score(
            ml_probability, heuristic_score, blacklist_match, triggered_rules
        )

        reasons = self._generate_reasons(
            ml_probability, heuristic_score, blacklist_match, triggered_rules, features
        )

        latency_ms = int((time.time() - start_time) * 1000)

        threat_level = self._determine_threat_level(final_score)

        result = {
            "url": url,
            "domain": domain,
            "prediction": "Phishing"
            if final_score >= settings.model_threshold
            else "Safe",
            "confidence": round(abs(final_score - 0.5) * 2, 4),
            "risk_score": int(final_score * 100),
            "threat_level": threat_level,
            "reasons": reasons,
            "feature_breakdown": self._get_feature_breakdown(features, triggered_rules),
            "detection_details": {
                "ml_score": round(ml_probability, 4),
                "heuristic_score": round(heuristic_score, 4),
                "blacklist_match": blacklist_match,
                "threat_type": threat_type,
                "triggered_rules": [r["name"] for r in triggered_rules[:5]],
                "weights": {
                    "ml": self.ml_weight,
                    "heuristic": self.heuristic_weight,
                    "blacklist": self.blacklist_weight,
                },
            },
            "feature_importance": self._get_top_features(url, features),
            "latency_ms": latency_ms,
            "scan_id": self._generate_scan_id(url),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        return result

    def _get_ml_prediction(self, url: str, features: Dict) -> float:
        """Get ML model prediction"""
        try:
            probability, metadata = model_service.predict(url)
            return probability
        except Exception as e:
            logger.error(f"ML prediction error: {e}")
            return 0.5

    def _get_heuristic_analysis(
        self, url: str, features: Dict
    ) -> Tuple[float, List[Dict]]:
        """Get heuristic engine analysis"""
        try:
            parsed_info = {
                "domain": features.get("domain", ""),
                "subdomain_count": features.get("subdomain_count", 0),
                "has_at": features.get("num_at", 0) > 0,
                "path": features.get("path", ""),
                "url_length": features.get("url_length", 0),
                "digit_ratio": features.get("digit_ratio", 0),
                "has_https": features.get("has_https", 0) == 1,
                "port": None,
            }

            score, rules = heuristic_engine.analyze(url, parsed_info)
            return score, rules
        except Exception as e:
            logger.error(f"Heuristic analysis error: {e}")
            return 0.0, []

    def _check_threat_intel(
        self, url: str, domain: str
    ) -> Tuple[bool, Optional[str], Dict]:
        """Check threat intelligence"""
        try:
            return threat_intel_service.check_blacklist(url, domain)
        except Exception as e:
            logger.error(f"Threat intel check error: {e}")
            return False, None, {}

    def _calculate_final_score(
        self,
        ml_prob: float,
        heuristic_score: float,
        blacklist_match: bool,
        triggered_rules: List[Dict],
    ) -> float:
        """Calculate weighted final risk score"""

        if blacklist_match:
            blacklist_score = 1.0
        else:
            high_severity_rules = [
                r for r in triggered_rules if r.get("severity") == "high"
            ]
            if high_severity_rules:
                blacklist_score = 0.3
            else:
                blacklist_score = 0.0

        weighted_score = (
            ml_prob * self.ml_weight
            + heuristic_score * self.heuristic_weight
            + blacklist_score * self.blacklist_weight
        )

        return min(1.0, max(0.0, weighted_score))

    def _generate_reasons(
        self,
        ml_prob: float,
        heuristic_score: float,
        blacklist_match: bool,
        triggered_rules: List[Dict],
        features: Dict,
    ) -> List[str]:
        """Generate human-readable explanation of detection"""
        reasons = []

        if blacklist_match:
            reasons.append("Domain is on our threat blacklist")

        if ml_prob > 0.7:
            reasons.append(
                f"ML model strongly indicates phishing (confidence: {ml_prob:.1%})"
            )
        elif ml_prob > 0.5:
            reasons.append(
                f"ML model suggests potential phishing (confidence: {ml_prob:.1%})"
            )

        for rule in triggered_rules[:5]:
            if rule["severity"] == "high":
                reasons.append(f"[HIGH] {rule['name']}")
            elif rule["severity"] == "medium":
                reasons.append(f"[MEDIUM] {rule['name']}")

        if features.get("has_brand_in_domain"):
            reasons.append("Domain imitates known brand")

        if features.get("num_suspicious_kw", 0) >= 2:
            reasons.append(
                f"Contains {features['num_suspicious_kw']} suspicious keywords"
            )

        if features.get("digit_ratio", 0) > 0.3:
            reasons.append("Unusual number-to-letter ratio (possible typosquatting)")

        if features.get("has_encoded_chars"):
            reasons.append("Contains URL-encoded characters")

        if features.get("num_subdomains", 0) > 3:
            reasons.append(f"Excessive subdomains ({features['num_subdomains']})")

        if not reasons:
            reasons.append("No suspicious patterns detected")

        return reasons[:10]

    def _determine_threat_level(self, score: float) -> str:
        """Determine threat level from score"""
        if score >= 0.8:
            return "Critical"
        elif score >= 0.6:
            return "High"
        elif score >= 0.4:
            return "Medium"
        elif score >= 0.2:
            return "Low"
        else:
            return "Safe"

    def _get_feature_breakdown(
        self, features: Dict, triggered_rules: List[Dict]
    ) -> Dict:
        """Get detailed feature breakdown"""
        return {
            "url_length": features.get("url_length", 0),
            "domain": features.get("domain_length", 0),
            "subdomains": features.get("num_subdomains", 0),
            "suspicious_keywords": features.get("num_suspicious_kw", 0),
            "digit_ratio": round(features.get("digit_ratio", 0), 4),
            "entropy": features.get("entropy", 0),
            "has_encoded": features.get("has_encoded_chars", 0) == 1,
            "has_unicode": features.get("has_unicode", 0) == 1,
            "suspicious_tld": features.get("has_suspicious_tld", 0) == 1,
            "rules_triggered": len(triggered_rules),
        }

    def _get_top_features(self, url: str, features: Dict) -> Dict[str, float]:
        """Get top contributing features"""
        importance = model_service.get_feature_importance(url)

        if not importance:
            importance = {
                "digit_ratio": abs(features.get("digit_ratio", 0) - 0.2) * 2,
                "entropy": features.get("entropy", 0) / 10,
                "url_length": min(features.get("url_length", 0) / 500, 1),
                "num_subdomains": min(features.get("num_subdomains", 0) / 5, 1),
                "has_suspicious_tld": features.get("has_suspicious_tld", 0),
                "has_brand_in_domain": features.get("has_brand_in_domain", 0),
            }

        sorted_features = sorted(
            importance.items(), key=lambda x: abs(x[1]), reverse=True
        )[:10]

        return {k: round(v, 4) for k, v in sorted_features}

    def _generate_scan_id(self, url: str) -> str:
        """Generate unique scan ID"""
        return hashlib.sha256(f"{url}{time.time()}".encode()).hexdigest()[:16]


detection_service = HybridDetectionService()
