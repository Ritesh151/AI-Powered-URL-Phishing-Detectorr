"""
Brand Impersonation Detector - Detect typosquatting and brand impersonation attacks
"""

import re
from typing import Dict, List, Tuple, Optional
from urllib.parse import urlparse

from ..models.data import BRAND_LIST
from ..core.logging import setup_logging

logger = setup_logging("brand_detector")


class BrandImpersonationDetector:
    """
    Detect brand impersonation using multiple techniques:
    - Levenshtein distance
    - Keyboard proximity
    - Character substitution
    - Homoglyph detection
    """

    def __init__(self):
        self.brands = self._load_brands()
        self.known_good_domains = self._get_known_good_domains()

    def _load_brands(self) -> Dict:
        """Load brand data"""
        brand_dict = {}
        for brand_info in BRAND_LIST:
            name = brand_info["name"]
            brand_dict[name] = {
                "name": name,
                "aliases": brand_info.get("aliases", []),
                "domains": [f"{name}.com", f"{name}.org", f"{name}.net"],
                "keywords": self._get_brand_keywords(name),
            }
        return brand_dict

    def _get_brand_keywords(self, brand: str) -> List[str]:
        """Get related keywords for brand"""
        keywords = {
            "google": ["search", "mail", "drive", "docs", "login", "account"],
            "facebook": ["social", "friend", "post", "message", "profile"],
            "amazon": ["shop", "cart", "order", "prime", "aws"],
            "apple": ["icloud", "id", "music", "store", "pay"],
            "microsoft": ["office", "azure", "outlook", "teams", "365"],
            "paypal": ["payment", "send", "money", "transfer", "secure"],
            "netflix": ["watch", "stream", "movie", "series", "show"],
            "bankofamerica": ["banking", "account", "transfer", "payment"],
            "chase": ["banking", "credit", "chase", "account"],
            "linkedin": ["job", "network", "professional", "connection"],
        }
        return keywords.get(brand, [])

    def _get_known_good_domains(self) -> List[str]:
        """List of known legitimate domains"""
        return [
            "google.com",
            "google.org",
            "google.net",
            "facebook.com",
            "instagram.com",
            "whatsapp.com",
            "amazon.com",
            "aws.amazon.com",
            "apple.com",
            "icloud.com",
            "microsoft.com",
            "office.com",
            "outlook.com",
            "paypal.com",
            "netflix.com",
            "linkedin.com",
            "twitter.com",
            "github.com",
            "gitlab.com",
            "bitbucket.org",
            "dropbox.com",
            "adobe.com",
            "spotify.com",
            "youtube.com",
            "reddit.com",
            "wikipedia.org",
        ]

    def analyze(self, url: str) -> Dict:
        """
        Comprehensive brand impersonation analysis
        Returns detailed analysis with scores
        """
        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        if not domain:
            domain = url.split("/")[0].lower() if "/" in url else url.lower()

        domain = self._clean_domain(domain)

        base_domain = self._extract_base_domain(domain)

        results = {
            "is_impersonation": False,
            "matched_brand": None,
            "similarity_score": 0.0,
            "techniques_detected": [],
            "risk_level": "none",
            "details": {},
        }

        exact_match = self._check_exact_match(domain)
        if exact_match:
            results["is_impersonation"] = False
            results["matched_brand"] = exact_match
            results["similarity_score"] = 1.0
            results["risk_level"] = "none"
            return results

        for brand_name, brand_data in self.brands.items():
            similarity = self._calculate_similarity(base_domain, brand_name)

            if similarity > 0.7:
                results["is_impersonation"] = True
                results["matched_brand"] = brand_name
                results["similarity_score"] = similarity
                results["details"]["primary_match"] = True

                techniques = self._detect_impersonation_technique(
                    base_domain, brand_name
                )
                results["techniques_detected"] = techniques

                results["risk_level"] = self._calculate_risk_level(
                    similarity, techniques
                )
                break

            for alias in brand_data.get("aliases", []):
                if alias in base_domain:
                    results["is_impersonation"] = True
                    results["matched_brand"] = brand_name
                    results["similarity_score"] = 0.85
                    results["techniques_detected"].append("known_alias")
                    results["risk_level"] = "high"
                    break

        suspicious_substrings = [
            "-login",
            "-secure",
            "-verify",
            "-account",
            "-update",
            "-support",
            "-help",
            "-service",
            "-official",
        ]
        for substring in suspicious_substrings:
            if substring in base_domain:
                for brand_name in self.brands:
                    if brand_name in base_domain.replace(substring, ""):
                        results["techniques_detected"].append(
                            f"suspicious_subdomain:{substring}"
                        )
                        results["risk_level"] = (
                            "high"
                            if results["risk_level"] != "critical"
                            else "critical"
                        )

        return results

    def _clean_domain(self, domain: str) -> str:
        """Clean and normalize domain"""
        domain = domain.replace("www.", "")
        domain = re.sub(r":\d+", "", domain)
        return domain

    def _extract_base_domain(self, domain: str) -> str:
        """Extract base domain without TLD"""
        parts = domain.split(".")
        if len(parts) >= 2:
            return parts[-2] if len(parts) > 2 else parts[0]
        return domain

    def _check_exact_match(self, domain: str) -> Optional[str]:
        """Check if domain exactly matches known good domain"""
        for known in self.known_good_domains:
            if known in domain or domain in known:
                return known.split(".")[0]
        return None

    def _calculate_similarity(self, domain: str, brand: str) -> float:
        """Calculate multiple similarity metrics"""
        lev_dist = self._levenshtein_distance(domain, brand)
        max_len = max(len(domain), len(brand))
        lev_sim = 1 - (lev_dist / max_len) if max_len > 0 else 0

        jaro = self._jaro_winkler_similarity(domain, brand)

        keyboard_sim = self._keyboard_proximity_similarity(domain, brand)

        weighted_sim = lev_sim * 0.4 + jaro * 0.4 + keyboard_sim * 0.2

        return min(1.0, weighted_sim)

    def _levenshtein_distance(self, s1: str, s2: str) -> int:
        """Calculate Levenshtein distance"""
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)

        if len(s2) == 0:
            return len(s1)

        prev_row = list(range(len(s2) + 1))
        for i, c1 in enumerate(s1):
            curr_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = prev_row[j + 1] + 1
                deletions = curr_row[j] + 1
                substitutions = prev_row[j] + (c1 != c2)
                curr_row.append(min(insertions, deletions, substitutions))
            prev_row = curr_row

        return prev_row[-1]

    def _jaro_winkler_similarity(self, s1: str, s2: str) -> float:
        """Calculate Jaro-Winkler similarity"""
        if s1 == s2:
            return 1.0

        len1, len2 = len(s1), len(s2)
        if len1 == 0 or len2 == 0:
            return 0.0

        match_distance = max(len1, len2) // 2 - 1
        match_distance = max(0, match_distance)

        s1_matches = [False] * len1
        s2_matches = [False] * len2

        matches = 0
        transpositions = 0

        for i in range(len1):
            start = max(0, i - match_distance)
            end = min(i + match_distance + 1, len2)

            for j in range(start, end):
                if s2_matches[j] or s1[i] != s2[j]:
                    continue
                s1_matches[i] = True
                s2_matches[j] = True
                matches += 1
                break

        if matches == 0:
            return 0.0

        k = 0
        for i in range(len1):
            if not s1_matches[i]:
                continue
            while not s2_matches[k]:
                k += 1
            if s1[i] != s2[k]:
                transpositions += 1
            k += 1

        jaro = (
            matches / len1 + matches / len2 + (matches - transpositions / 2) / matches
        ) / 3

        prefix_len = 0
        for i in range(min(4, len1, len2)):
            if s1[i] == s2[i]:
                prefix_len += 1
            else:
                break

        return jaro + prefix_len * 0.1 * (1 - jaro)

    def _keyboard_proximity_similarity(self, domain: str, brand: str) -> float:
        """Check similarity based on keyboard proximity of substituted characters"""
        keyboard_groups = [
            ["q", "w", "e", "r", "t", "y", "u", "i", "o", "p"],
            ["a", "s", "d", "f", "g", "h", "j", "k", "l"],
            ["z", "x", "c", "v", "b", "n", "m"],
        ]

        proximity_map = {}
        for group in keyboard_groups:
            for i, c1 in enumerate(group):
                for j, c2 in enumerate(group):
                    dist = abs(i - j)
                    proximity_map[(c1, c2)] = 1.0 / (1 + dist)

        num_substitutions = 0
        total_similarity = 0.0

        for c1, c2 in zip(domain, brand):
            if c1 != c2 and c1.isalpha() and c2.isalpha():
                num_substitutions += 1
                sim = proximity_map.get((c1.lower(), c2.lower()), 0)
                total_similarity += sim

        if num_substitutions == 0:
            return 1.0

        return total_similarity / num_substitutions if num_substitutions > 0 else 0.0

    def _detect_impersonation_technique(self, domain: str, brand: str) -> List[str]:
        """Detect specific impersonation technique used"""
        techniques = []

        digit_substitutions = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s"}
        has_digit_sub = False
        for d, l in digit_substitutions.items():
            if d in domain and l in brand:
                has_digit_sub = True
                break
        if has_digit_sub:
            techniques.append("digit_substitution")

        special_substitutions = {"@": "a", "$": "s", "0": "o"}
        for s, l in special_substitutions.items():
            if s in domain and l in brand:
                techniques.append("special_char_substitution")
                break

        if len(domain) != len(brand):
            techniques.append("length_difference")

        common_prefix = 0
        for c1, c2 in zip(domain, brand):
            if c1 == c2:
                common_prefix += 1
            else:
                break

        if common_prefix < min(len(domain), len(brand)) * 0.5:
            techniques.append("different_prefix")

        if domain.startswith(brand) or brand.startswith(domain):
            techniques.append("prefix_match")

        return techniques

    def _calculate_risk_level(self, similarity: float, techniques: List[str]) -> str:
        """Calculate risk level based on similarity and techniques"""
        if similarity >= 0.9 and len(techniques) >= 2:
            return "critical"
        elif similarity >= 0.8 or "digit_substitution" in techniques:
            return "high"
        elif similarity >= 0.7 or len(techniques) >= 1:
            return "medium"
        else:
            return "low"


brand_detector = BrandImpersonationDetector()
