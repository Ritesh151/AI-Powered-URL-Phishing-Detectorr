"""
Enhanced Detection Service - 5-Layer Hybrid Detection Engine
Combines ML, Deep Learning, Heuristics, Brand Detection, and Threat Intelligence
"""

import time
import hashlib
from typing import Dict, List, Optional, Any
from urllib.parse import urlparse
import asyncio

from ..core.config import settings
from ..core.logging import setup_logging
from .feature_extractor import feature_extractor
from .model_service import model_service
from .heuristic_engine import heuristic_engine
from .threat_intel import threat_intel_service
from .deep_learning import deep_learning_service
from .brand_detector import brand_detector
from .homograph_detector import homograph_detector
from .behavior_simulator import behavior_simulator

logger = setup_logging("enhanced_detection")


class EnhancedDetectionService:
    """
    Enterprise-grade 5-layer detection system:
    1. ML Model (LightGBM/XGBoost) - Feature-based
    2. Deep Learning (LSTM) - Character-level obfuscation
    3. Heuristic Engine - Rule-based scoring
    4. Brand Impersonation - Typosquatting detection
    5. Threat Intelligence - Blacklist & external feeds
    """

    LAYER_WEIGHTS = {
        "ml": 0.25,
        "deep_learning": 0.20,
        "heuristic": 0.20,
        "brand": 0.20,
        "threat_intel": 0.15,
    }

    def __init__(self):
        self._initialized = False

    async def initialize(self):
        """Initialize all detection components"""
        if self._initialized:
            return

        logger.info("Initializing 5-layer detection engine...")

        model_service.load_model()
        deep_learning_service.load_model()

        self._initialized = True
        logger.info("All detection layers initialized")

    async def analyze(self, url: str) -> Dict:
        """
        Perform comprehensive multi-layer URL analysis
        Returns detailed results from all 5 layers
        """
        start_time = time.time()

        url = url.strip()
        parsed = urlparse(url)
        domain = self._extract_domain(parsed)

        tasks = [
            self._analyze_ml_layer(url),
            self._analyze_deep_learning_layer(url),
            self._analyze_heuristic_layer(url),
            self._analyze_brand_layer(url),
            self._analyze_threat_intel_layer(url, domain),
            self._analyze_homograph_layer(url),
            self._simulate_behavior(url),
        ]

        results = await asyncio.gather(*tasks, return_exceptions=True)

        (
            ml_result,
            dl_result,
            heuristic_result,
            brand_result,
            threat_result,
            homograph_result,
            behavior_result,
        ) = results

        layer_scores = self._extract_layer_scores(
            ml_result,
            dl_result,
            heuristic_result,
            brand_result,
            threat_result,
            homograph_result,
        )

        final_score = self._calculate_ensemble_score(layer_scores)

        reasons = self._generate_comprehensive_reasons(
            layer_scores, brand_result, homograph_result, behavior_result
        )

        latency_ms = int((time.time() - start_time) * 1000)

        threat_level = self._determine_threat_level(final_score)

        prediction = "Phishing" if final_score >= settings.model_threshold else "Safe"

        result = {
            "url": url,
            "domain": domain,
            "prediction": prediction,
            "confidence": round(abs(final_score - 0.5) * 2, 4),
            "risk_score": int(final_score * 100),
            "threat_level": threat_level,
            "scan_time_ms": latency_ms,
            "layers": layer_scores,
            "reasons": reasons,
            "recommendations": self._generate_recommendations(
                prediction, final_score, behavior_result
            ),
            "feature_importance": self._get_feature_importance(ml_result, dl_result),
            "scan_id": self._generate_scan_id(url),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "model_version": settings.version,
            "detection_metadata": {
                "ml_model": model_service.model_type or "fallback",
                "dl_model": "lstm_attention",
                "layers_used": 5,
                "cache_hit": False,
            },
        }

        return result

    async def _analyze_ml_layer(self, url: str) -> Dict:
        """Layer 1: ML Model Analysis"""
        try:
            probability, metadata = model_service.predict(url)
            features = feature_extractor.extract(url)

            return {
                "score": probability,
                "features": features,
                "model_type": metadata.get("model_type", "unknown"),
                "anomalies": self._detect_ml_anomalies(features),
            }
        except Exception as e:
            logger.error(f"ML layer error: {e}")
            return {"score": 0.5, "error": str(e)}

    async def _analyze_deep_learning_layer(self, url: str) -> Dict:
        """Layer 2: Deep Learning (LSTM) Analysis"""
        try:
            probability, metadata = deep_learning_service.predict(url)
            explanation = deep_learning_service.explain_prediction(url)

            return {
                "score": probability,
                "explanation": explanation,
                "pattern_detected": explanation.get("pattern_detected"),
                "char_analysis": explanation.get("char_analysis", {}),
            }
        except Exception as e:
            logger.error(f"Deep learning layer error: {e}")
            return {"score": 0.5, "error": str(e)}

    async def _analyze_heuristic_layer(self, url: str) -> Dict:
        """Layer 3: Heuristic Rule-Based Analysis"""
        try:
            features = feature_extractor.extract(url)

            parsed_info = {
                "domain": features.get("domain", ""),
                "subdomain_count": features.get("subdomain_count", 0),
                "has_at": features.get("num_at", 0) > 0,
                "path": features.get("path", ""),
                "url_length": features.get("url_length", 0),
                "digit_ratio": features.get("digit_ratio", 0),
                "has_https": features.get("has_https", 0) == 1,
                "port": None,
                "is_shortener": features.get("url_shortener", 0) == 1,
                "has_typosquatting": features.get("has_brand_in_domain", 0) == 1,
                "suspicious_kw_count": features.get("num_suspicious_kw", 0),
                "encoded_ratio": features.get("pct_encoded", 0),
                "has_brand_domain": features.get("has_brand_in_domain", 0) == 1,
            }

            score, triggered_rules = heuristic_engine.analyze(url, parsed_info)

            return {
                "score": score,
                "triggered_rules": [r["name"] for r in triggered_rules],
                "rule_details": triggered_rules,
                "severity_counts": self._count_severity_levels(triggered_rules),
            }
        except Exception as e:
            logger.error(f"Heuristic layer error: {e}")
            return {"score": 0.0, "error": str(e)}

    async def _analyze_brand_layer(self, url: str) -> Dict:
        """Layer 4: Brand Impersonation Detection"""
        try:
            result = brand_detector.analyze(url)

            return {
                "is_impersonation": result["is_impersonation"],
                "matched_brand": result["matched_brand"],
                "similarity_score": result["similarity_score"],
                "techniques_detected": result["techniques_detected"],
                "risk_level": result["risk_level"],
                "score": self._brand_risk_to_score(result["risk_level"]),
            }
        except Exception as e:
            logger.error(f"Brand layer error: {e}")
            return {"is_impersonation": False, "score": 0.0, "error": str(e)}

    async def _analyze_threat_intel_layer(self, url: str, domain: str) -> Dict:
        """Layer 5: Threat Intelligence"""
        try:
            is_blacklisted, threat_type, metadata = (
                threat_intel_service.check_blacklist(url, domain)
            )
            reputation = threat_intel_service.get_domain_reputation(domain)

            score = 0.0
            if is_blacklisted:
                score = 1.0
            elif reputation["score"] < 30:
                score = 0.8
            elif reputation["score"] < 50:
                score = 0.5
            else:
                score = (100 - reputation["score"]) / 100

            return {
                "is_blacklisted": is_blacklisted,
                "threat_type": threat_type,
                "reputation_score": reputation["score"],
                "domain_age_days": reputation["age_days"],
                "is_new_domain": reputation["is_new"],
                "score": score,
            }
        except Exception as e:
            logger.error(f"Threat intel layer error: {e}")
            return {"is_blacklisted": False, "score": 0.0, "error": str(e)}

    async def _analyze_homograph_layer(self, url: str) -> Dict:
        """Homograph Attack Detection"""
        try:
            result = homograph_detector.analyze(url)

            return {
                "is_homograph_attack": result["is_homograph_attack"],
                "suspicious_chars": result["suspicious_chars"],
                "scripts_detected": result["scripts_detected"],
                "risk_score": result["risk_score"],
                "score": result["risk_score"],
            }
        except Exception as e:
            logger.error(f"Homograph layer error: {e}")
            return {"is_homograph_attack": False, "score": 0.0, "error": str(e)}

    async def _simulate_behavior(self, url: str) -> Dict:
        """Behavior Simulation"""
        try:
            result = behavior_simulator.simulate(url)
            return result
        except Exception as e:
            logger.error(f"Behavior simulation error: {e}")
            return {"final_risk_score": 0.0, "error": str(e)}

    def _extract_domain(self, parsed) -> str:
        """Extract clean domain from URL"""
        domain = parsed.netloc or (
            parsed.path.split("/")[0] if "/" in parsed.path else parsed.path
        )
        if "@" in domain:
            domain = domain.split("@")[1]
        if ":" in domain:
            domain = domain.split(":")[0]
        return domain

    def _extract_layer_scores(
        self, ml, dl, heuristic, brand, threat, homograph
    ) -> Dict:
        """Extract normalized scores from all layers"""
        return {
            "ml": {"score": ml.get("score", 0.5), "anomalies": ml.get("anomalies", [])},
            "deep_learning": {
                "score": dl.get("score", 0.5),
                "pattern": dl.get("pattern_detected"),
            },
            "heuristic": {
                "score": heuristic.get("score", 0.0),
                "rules_triggered": len(heuristic.get("triggered_rules", [])),
                "severity": heuristic.get("severity_counts", {}),
            },
            "brand": {
                "score": brand.get("score", 0.0),
                "is_impersonation": brand.get("is_impersonation", False),
                "matched_brand": brand.get("matched_brand"),
                "techniques": brand.get("techniques_detected", []),
            },
            "threat_intel": {
                "score": threat.get("score", 0.0),
                "is_blacklisted": threat.get("is_blacklisted", False),
                "reputation": threat.get("reputation_score", 100),
            },
            "homograph": {
                "score": homograph.get("score", 0.0),
                "is_attack": homograph.get("is_homograph_attack", False),
            },
        }

    def _calculate_ensemble_score(self, layer_scores: Dict) -> float:
        """Calculate weighted ensemble score from all layers"""
        scores = {
            "ml": layer_scores["ml"]["score"],
            "deep_learning": layer_scores["deep_learning"]["score"],
            "heuristic": layer_scores["heuristic"]["score"],
            "brand": layer_scores["brand"]["score"],
            "threat_intel": layer_scores["threat_intel"]["score"],
        }

        weighted_sum = sum(
            scores[layer] * self.LAYER_WEIGHTS[layer] for layer in self.LAYER_WEIGHTS
        )

        if layer_scores["homograph"]["score"] > 0.5:
            weighted_sum += layer_scores["homograph"]["score"] * 0.1

        if layer_scores["brand"]["is_impersonation"]:
            weighted_sum += 0.15

        if layer_scores["threat_intel"]["is_blacklisted"]:
            weighted_sum = max(weighted_sum, 0.95)

        return min(1.0, max(0.0, weighted_sum))

    def _generate_comprehensive_reasons(
        self,
        layer_scores: Dict,
        brand_result: Dict,
        homograph_result: Dict,
        behavior_result: Dict,
    ) -> List[str]:
        """Generate detailed human-readable reasons"""
        reasons = []

        ml_score = layer_scores["ml"]["score"]
        if ml_score > 0.8:
            reasons.append(
                f"ML model strongly indicates phishing (confidence: {ml_score:.1%})"
            )
        elif ml_score > 0.6:
            reasons.append(f"ML model suggests phishing (confidence: {ml_score:.1%})")

        dl_pattern = layer_scores["deep_learning"]["pattern"]
        if dl_pattern:
            reasons.append(f"Deep learning detected pattern: {dl_pattern}")

        dl_score = layer_scores["deep_learning"]["score"]
        if dl_score > 0.7:
            reasons.append(f"Character-level analysis indicates obfuscated URL")

        heuristic_rules = layer_scores["heuristic"]["rules_triggered"]
        if heuristic_rules > 0:
            severity = layer_scores["heuristic"]["severity"]
            if severity.get("high", 0) > 0:
                reasons.append(f"{severity['high']} HIGH severity rules triggered")
            if severity.get("medium", 0) > 1:
                reasons.append(f"{severity['medium']} MEDIUM severity rules triggered")

        if layer_scores["brand"]["is_impersonation"]:
            brand = layer_scores["brand"]["matched_brand"]
            techniques = layer_scores["brand"]["techniques"]
            reasons.append(f"Impersonates {brand} using: {', '.join(techniques[:2])}")

        if layer_scores["threat_intel"]["is_blacklisted"]:
            reasons.append("Domain is on threat intelligence blacklist")

        reputation = layer_scores["threat_intel"]["reputation"]
        if reputation < 40:
            reasons.append(f"Low domain reputation score: {reputation}")

        if layer_scores["homograph"]["is_attack"]:
            reasons.append("Unicode homograph attack detected")

        if not reasons:
            reasons.append("No suspicious patterns detected across all layers")

        return reasons[:10]

    def _generate_recommendations(
        self, prediction: str, final_score: float, behavior_result: Dict
    ) -> List[str]:
        """Generate actionable recommendations"""
        recommendations = []

        if prediction == "Phishing":
            recommendations.append("DO NOT open this URL")
            recommendations.append(
                "Do not enter any credentials or personal information"
            )

            if behavior_result.get("redirect_targets"):
                recommendations.append("This URL may redirect to a malicious site")

            if behavior_result.get("data_collection_detected"):
                recommendations.append(
                    "This page collects sensitive data - likely credential harvesting"
                )
        else:
            recommendations.append("URL appears safe based on multi-layer analysis")
            recommendations.append(
                "Always verify the URL before entering sensitive information"
            )

        return recommendations

    def _determine_threat_level(self, score: float) -> str:
        """Determine threat level from score"""
        if score >= 0.9:
            return "Critical"
        elif score >= 0.7:
            return "High"
        elif score >= 0.5:
            return "Medium"
        elif score >= 0.3:
            return "Low"
        else:
            return "Safe"

    def _brand_risk_to_score(self, risk_level: str) -> float:
        """Convert brand risk level to score"""
        mapping = {
            "critical": 0.95,
            "high": 0.75,
            "medium": 0.50,
            "low": 0.25,
            "none": 0.0,
        }
        return mapping.get(risk_level, 0.0)

    def _detect_ml_anomalies(self, features: Dict) -> List[str]:
        """Detect anomalies in ML features"""
        anomalies = []

        if features.get("digit_ratio", 0) > 0.3:
            anomalies.append("Unusual digit-to-letter ratio")

        if features.get("has_suspicious_tld"):
            anomalies.append("Suspicious top-level domain")

        if features.get("num_subdomains", 0) > 3:
            anomalies.append("Excessive subdomains")

        return anomalies

    def _count_severity_levels(self, rules: List[Dict]) -> Dict:
        """Count rules by severity"""
        counts = {"high": 0, "medium": 0, "low": 0}
        for rule in rules:
            severity = rule.get("severity", "low")
            if severity in counts:
                counts[severity] += 1
        return counts

    def _get_feature_importance(
        self, ml_result: Dict, dl_result: Dict
    ) -> Dict[str, float]:
        """Get combined feature importance"""
        importance = model_service.get_feature_importance()

        if not importance:
            importance = {
                "digit_ratio": 0.15,
                "entropy": 0.12,
                "brand_similarity": 0.18,
                "suspicious_tld": 0.10,
                "heuristic_score": 0.15,
                "deep_learning_score": 0.20,
                "threat_reputation": 0.10,
            }

        if dl_result.get("char_analysis"):
            importance["char_substitution"] = (
                dl_result["char_analysis"].get("digit_substitution_score", 0) * 0.1
            )

        return dict(sorted(importance.items(), key=lambda x: x[1], reverse=True)[:10])

    def _generate_scan_id(self, url: str) -> str:
        """Generate unique scan ID"""
        return hashlib.sha256(f"{url}{time.time()}".encode()).hexdigest()[:16]


enhanced_detection = EnhancedDetectionService()
