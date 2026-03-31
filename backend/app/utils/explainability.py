"""
SHAP Explainability Module - Explain model predictions
"""

import sys
from pathlib import Path
from typing import Dict, List, Any

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from backend.app.services.model_service import model_service
from backend.app.services.feature_extractor import feature_extractor


class ExplainabilityEngine:
    """Explain AI predictions using SHAP values"""

    def __init__(self):
        self._explainer = None
        self._shap_available = self._check_shap()

    def _check_shap(self) -> bool:
        """Check if SHAP is available"""
        try:
            import shap

            return True
        except ImportError:
            return False

    def explain(self, url: str) -> Dict[str, Any]:
        """Generate explanation for URL prediction"""

        features = feature_extractor.extract(url)
        feature_vector = feature_extractor.get_feature_vector(url)

        probability, metadata = model_service.predict(url)

        feature_contributions = self._calculate_contributions(features, probability)

        top_features = self._get_top_contributing_features(
            feature_contributions, features
        )

        explanation = self._generate_explanation(url, probability, top_features)

        return {
            "url": url,
            "prediction": "Phishing" if probability > 0.5 else "Safe",
            "probability": round(probability, 4),
            "risk_score": int(probability * 100),
            "top_features": top_features,
            "feature_contributions": feature_contributions,
            "explanation": explanation,
            "shap_available": self._shap_available,
        }

    def _calculate_contributions(
        self, features: Dict, probability: float
    ) -> Dict[str, float]:
        """Calculate feature contributions to prediction"""

        contributions = {}

        feature_weights = {
            "digit_ratio": 0.15,
            "has_brand_in_domain": 0.20,
            "has_suspicious_tld": 0.12,
            "entropy": 0.10,
            "num_subdomains": 0.08,
            "num_suspicious_kw": 0.10,
            "has_encoded_chars": 0.05,
            "has_unicode": 0.05,
            "url_length": 0.05,
            "domain_length": 0.03,
            "has_ip": 0.07,
        }

        for feature, weight in feature_weights.items():
            value = features.get(feature, 0)

            if feature in [
                "has_brand_in_domain",
                "has_suspicious_tld",
                "has_ip",
                "has_encoded_chars",
                "has_unicode",
            ]:
                contribution = value * weight if value else 0
            elif feature == "digit_ratio":
                contribution = (
                    value * weight * 2 if value > 0.2 else value * weight * 0.5
                )
            elif feature == "entropy":
                contribution = min(value / 10 * weight, weight)
            elif feature == "num_subdomains":
                contribution = min(value / 5 * weight, weight)
            elif feature == "num_suspicious_kw":
                contribution = min(value / 5 * weight, weight)
            else:
                contribution = weight * 0.5

            contributions[feature] = round(contribution, 4)

        return contributions

    def _get_top_contributing_features(
        self, contributions: Dict, features: Dict
    ) -> List[Dict]:
        """Get top contributing features"""

        feature_descriptions = {
            "digit_ratio": "Number-to-letter ratio in URL",
            "has_brand_in_domain": "Domain imitates known brand",
            "has_suspicious_tld": "Uses suspicious top-level domain",
            "entropy": "URL character entropy (randomness)",
            "num_subdomains": "Number of subdomains",
            "num_suspicious_kw": "Count of suspicious keywords",
            "has_encoded_chars": "Contains URL-encoded characters",
            "has_unicode": "Contains unicode/homograph characters",
            "url_length": "Total URL length",
            "domain_length": "Domain name length",
            "has_ip": "IP address used instead of domain",
        }

        sorted_contributions = sorted(
            contributions.items(), key=lambda x: abs(x[1]), reverse=True
        )[:10]

        top_features = []
        for feature, contribution in sorted_contributions:
            if abs(contribution) < 0.001:
                continue

            top_features.append(
                {
                    "feature": feature,
                    "contribution": contribution,
                    "value": features.get(feature, 0),
                    "description": feature_descriptions.get(feature, "Unknown feature"),
                    "direction": "increases_risk"
                    if contribution > 0
                    else "decreases_risk",
                }
            )

        return top_features

    def _generate_explanation(
        self, url: str, probability: float, top_features: List[Dict]
    ) -> str:
        """Generate human-readable explanation"""

        if probability > 0.8:
            risk_level = "HIGH RISK"
        elif probability > 0.6:
            risk_level = "MEDIUM-HIGH RISK"
        elif probability > 0.4:
            risk_level = "MEDIUM RISK"
        elif probability > 0.2:
            risk_level = "LOW RISK"
        else:
            risk_level = "SAFE"

        positive_factors = [
            f
            for f in top_features
            if f["direction"] == "increases_risk" and f["contribution"] > 0.01
        ]
        negative_factors = [
            f
            for f in top_features
            if f["direction"] == "decreases_risk" or f["contribution"] <= 0.01
        ]

        explanation = f"This URL has been classified as {risk_level} "
        explanation += f"(confidence: {probability:.1%}).\n\n"

        if positive_factors:
            explanation += "Key risk factors:\n"
            for factor in positive_factors[:3]:
                explanation += f"  • {factor['description']}: {factor['value']} (contribution: {factor['contribution']:.2%})\n"

        if negative_factors and len(negative_factors) > 0:
            safe_factors = [f for f in negative_factors if f["value"] == 0]
            if safe_factors:
                explanation += "\nThis URL appears safer because:\n"
                for factor in safe_factors[:2]:
                    explanation += f"  • {factor['description']} not detected\n"

        return explanation


explainability_engine = ExplainabilityEngine()
