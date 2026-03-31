"""
Deep Learning Service - Statistical Obfuscation Detection
Fallback for when PyTorch is unavailable
"""

import re
import math
from typing import Dict, List, Tuple
from collections import Counter

logger_present = True
try:
    from ..core.logging import setup_logging

    logger = setup_logging("deep_learning")
except:
    logger_present = False


class DeepLearningService:
    """
    Deep learning obfuscation detection service.
    Falls back to statistical analysis when PyTorch unavailable.
    """

    _instance = None
    _is_loaded = False

    SUSPICIOUS_SUBSTITUTIONS = {
        "0": ["o", "O"],
        "1": ["i", "I", "l", "L"],
        "3": ["e", "E"],
        "4": ["a", "A"],
        "5": ["s", "S"],
        "7": ["t", "T"],
        "$": ["s", "S"],
        "@": ["a", "A"],
    }

    KNOWN_LEGITIMATE_DOMAINS = {
        "google.com",
        "google.org",
        "google.net",
        "facebook.com",
        "instagram.com",
        "whatsapp.com",
        "amazon.com",
        "apple.com",
        "microsoft.com",
        "paypal.com",
        "netflix.com",
        "linkedin.com",
        "twitter.com",
        "github.com",
        "dropbox.com",
    }

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self):
        self.device = "cpu"
        self.max_length = 200
        self.encoder = None
        self._is_loaded = True

    def load_model(self, model_path=None) -> bool:
        """Load the model - uses statistical fallback"""
        self._is_loaded = True
        return True

    def predict(self, url: str) -> Tuple[float, Dict]:
        """
        Predict phishing probability using statistical analysis
        Returns: (probability, metadata)
        """
        char_analysis = self._analyze_characters(url)
        obfuscation_score = self._calculate_obfuscation_score(url, char_analysis)
        probability = min(1.0, obfuscation_score)

        metadata = {
            "model_type": "statistical_fallback",
            "device": "cpu",
            "url_length": len(url),
            "char_analysis": char_analysis,
        }

        return probability, metadata

    def predict_batch(self, urls: List[str]) -> List[Tuple[float, Dict]]:
        """Predict on batch of URLs"""
        return [self.predict(url) for url in urls]

    def explain_prediction(self, url: str) -> Dict:
        """Generate explanation for prediction"""
        probability, metadata = self.predict(url)

        explanation = {
            "probability": probability,
            "risk_factors": [],
            "pattern_detected": None,
        }

        char_analysis = metadata["char_analysis"]

        if char_analysis["digit_substitution_score"] > 0.3:
            explanation["risk_factors"].append(
                "Character substitution detected (numbers for letters)"
            )
            explanation["pattern_detected"] = "digit_substitution"

        if char_analysis["entropy"] > 4.0:
            explanation["risk_factors"].append("High character entropy (randomness)")

        if char_analysis["special_char_ratio"] > 0.2:
            explanation["risk_factors"].append("Unusual character distribution")

        return explanation

    def _analyze_characters(self, url: str) -> Dict:
        """Analyze character patterns in URL"""
        text = url.lower()

        digit_count = sum(c.isdigit() for c in text)
        letter_count = sum(c.isalpha() for c in text)
        alpha_count = digit_count + letter_count

        digit_ratio = digit_count / alpha_count if alpha_count > 0 else 0

        counter = Counter(text)
        entropy = 0.0
        if text:
            for count in counter.values():
                freq = count / len(text)
                entropy -= freq * math.log2(freq)

        special_chars = sum(
            1 for c in text if not c.isalnum() and c not in [".", "/", ":", "-", "_"]
        )
        special_ratio = special_chars / len(text) if len(text) > 0 else 0

        suspicious_substitutions = self.SUSPICIOUS_SUBSTITUTIONS
        sub_count = sum(1 for c in text if c in suspicious_substitutions)
        digit_substitution_score = sub_count / alpha_count if alpha_count > 0 else 0

        return {
            "digit_ratio": digit_ratio,
            "entropy": entropy,
            "special_char_ratio": special_ratio,
            "digit_substitution_score": digit_substitution_score,
            "suspicious_chars": sub_count,
        }

    def _calculate_obfuscation_score(self, url: str, char_analysis: Dict) -> float:
        """Calculate overall obfuscation score"""
        score = 0.0

        digit_sub = char_analysis["digit_substitution_score"]
        if digit_sub > 0.1:
            score += digit_sub * 0.5

        if char_analysis["entropy"] > 4.5:
            score += 0.2

        domain = self._extract_domain(url)
        if domain:
            domain_lower = domain.lower()

            for legit in self.KNOWN_LEGITIMATE_DOMAINS:
                base = legit.split(".")[0]
                if base in domain_lower:
                    domain_base = domain_lower.split(".")[0]
                    similarity = self._calculate_similarity(base, domain_base)
                    if similarity > 0.6 and similarity < 1.0:
                        score += (1 - similarity) * 0.4
                    break

        encoded_count = len(re.findall(r"%[0-9A-Fa-f]{2}", url))
        if encoded_count > 5:
            score += min(0.2, encoded_count * 0.02)

        suspicious_tlds = [
            ".tk",
            ".xyz",
            ".top",
            ".work",
            ".click",
            ".ml",
            ".ga",
            ".cf",
            ".gq",
        ]
        for tld in suspicious_tlds:
            if domain and domain.endswith(tld):
                score += 0.15
                break

        return min(1.0, score)

    def _extract_domain(self, url: str) -> str:
        """Extract domain from URL"""
        match = re.search(r"https?://([^/]+)", url)
        if match:
            domain = match.group(1)
            domain = domain.split(":")[0]
            domain = domain.split("@")[-1]
            return domain
        return ""

    def _calculate_similarity(self, s1: str, s2: str) -> float:
        """Calculate string similarity using Jaccard"""
        if s1 == s2:
            return 1.0

        set1 = set(s1)
        set2 = set(s2)

        intersection = len(set1 & set2)
        union = len(set1 | set2)

        if union == 0:
            return 0.0

        return intersection / union

    @property
    def is_loaded(self) -> bool:
        return self._is_loaded


deep_learning_service = DeepLearningService()
