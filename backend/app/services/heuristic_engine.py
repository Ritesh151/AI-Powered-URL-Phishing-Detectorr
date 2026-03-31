"""
Heuristic Detection Engine - Rule-based phishing detection
"""

import re
from typing import Dict, List, Tuple
from urllib.parse import urlparse

from ..models.data import BRAND_LIST


class HeuristicEngine:
    """Rule-based detection engine with weighted scoring"""

    def __init__(self):
        self.rules = self._initialize_rules()

    def _initialize_rules(self) -> List[Dict]:
        """Initialize detection rules with weights"""
        return [
            {
                "id": "ip_in_domain",
                "name": "IP Address in Domain",
                "check": lambda p: bool(
                    re.match(r"^(\d{1,3}\.){3}\d{1,3}", p["domain"])
                ),
                "weight": 0.9,
                "severity": "high",
            },
            {
                "id": "suspicious_tld",
                "name": "Suspicious TLD",
                "check": lambda p: any(
                    p["domain"].endswith(tld)
                    for tld in [
                        ".tk",
                        ".ml",
                        ".ga",
                        ".cf",
                        ".gq",
                        ".xyz",
                        ".top",
                        ".work",
                    ]
                ),
                "weight": 0.6,
                "severity": "medium",
            },
            {
                "id": "excessive_subdomains",
                "name": "Excessive Subdomains",
                "check": lambda p: p["subdomain_count"] > 3,
                "weight": 0.5,
                "severity": "medium",
            },
            {
                "id": "at_symbol",
                "name": "URL Contains @ Symbol",
                "check": lambda p: p["has_at"],
                "weight": 0.7,
                "severity": "high",
            },
            {
                "id": "double_slash_redirect",
                "name": "Suspicious Double Slash Path",
                "check": lambda p: "//" in p["path"] and p["path"].find("//") > 2,
                "weight": 0.5,
                "severity": "medium",
            },
            {
                "id": "url_shortener",
                "name": "URL Shortener Service",
                "check": lambda p: p["is_shortener"],
                "weight": 0.4,
                "severity": "low",
            },
            {
                "id": "brand_typosquatting",
                "name": "Brand Typosquatting Detected",
                "check": lambda p: p["has_typosquatting"],
                "weight": 0.85,
                "severity": "high",
            },
            {
                "id": "suspicious_keywords",
                "name": "Multiple Suspicious Keywords",
                "check": lambda p: p["suspicious_kw_count"] >= 2,
                "weight": 0.5,
                "severity": "medium",
            },
            {
                "id": "encoded_chars",
                "name": "Excessive URL Encoding",
                "check": lambda p: p["encoded_ratio"] > 0.1,
                "weight": 0.4,
                "severity": "low",
            },
            {
                "id": "digit_substitution",
                "name": "Number Substitution in Domain",
                "check": lambda p: p["digit_ratio"] > 0.3 and p["domain"],
                "weight": 0.7,
                "severity": "high",
            },
            {
                "id": "long_url",
                "name": "Excessively Long URL",
                "check": lambda p: p["url_length"] > 200,
                "weight": 0.3,
                "severity": "low",
            },
            {
                "id": "fake_https",
                "name": "HTTPS Indicator Without Secure Connection",
                "check": lambda p: (
                    p["has_https"]
                    and any(
                        p["domain"].endswith(tld) for tld in [".tk", ".xyz", ".top"]
                    )
                ),
                "weight": 0.5,
                "severity": "medium",
            },
            {
                "id": "suspicious_path",
                "name": "Suspicious Path Keywords",
                "check": lambda p: any(
                    kw in p["path"].lower()
                    for kw in [
                        "login",
                        "signin",
                        "verify",
                        "secure",
                        "account",
                        "banking",
                        "update",
                        "confirm",
                    ]
                ),
                "weight": 0.45,
                "severity": "medium",
            },
            {
                "id": "no_path",
                "name": "No Path (Suspicious for Known Brands)",
                "check": lambda p: (
                    not p["path"] or p["path"] == "/" and p["has_brand_domain"]
                ),
                "weight": 0.3,
                "severity": "low",
            },
            {
                "id": "port_number",
                "name": "Non-Standard Port Number",
                "check": lambda p: p["port"] and p["port"] not in [80, 443, 8080],
                "weight": 0.4,
                "severity": "medium",
            },
        ]

    def analyze(self, url: str, parsed_info: Dict) -> Tuple[float, List[Dict]]:
        """
        Analyze URL with heuristic rules
        Returns: (risk_score 0-1, list of triggered rules)
        """
        total_weight = 0
        triggered_rules = []

        parsed_info["has_at"] = "@" in url
        parsed_info["is_shortener"] = self._is_shortener(parsed_info["domain"])
        parsed_info["has_typosquatting"] = self._check_typosquatting(
            parsed_info["domain"]
        )
        parsed_info["suspicious_kw_count"] = self._count_suspicious_keywords(url)
        parsed_info["encoded_ratio"] = parsed_info.get("encoded_ratio", 0)
        parsed_info["has_brand_domain"] = self._has_brand_domain(parsed_info["domain"])

        for rule in self.rules:
            try:
                if rule["check"](parsed_info):
                    triggered_rules.append(
                        {
                            "id": rule["id"],
                            "name": rule["name"],
                            "weight": rule["weight"],
                            "severity": rule["severity"],
                        }
                    )
                    total_weight += rule["weight"]
            except Exception:
                continue

        if triggered_rules:
            max_possible = sum(r["weight"] for r in self.rules)
            risk_score = min(1.0, total_weight / max_possible * 1.5)
        else:
            risk_score = 0.0

        return risk_score, triggered_rules

    def _is_shortener(self, domain: str) -> bool:
        """Check if domain is a known URL shortener"""
        if not domain:
            return False

        shorteners = {
            "bit.ly",
            "tinyurl.com",
            "goo.gl",
            "t.co",
            "ow.ly",
            "is.gd",
            "buff.ly",
            "adf.ly",
            "bit.do",
            "mcaf.ee",
            "su.pr",
            "tiny.cc",
            "tr.im",
            "cli.gs",
            "short.to",
            "cutt.ly",
            "rb.gy",
            "shorturl.at",
        }

        domain_lower = domain.lower()
        return any(s in domain_lower for s in shorteners)

    def _check_typosquatting(self, domain: str) -> bool:
        """Check for brand typosquatting"""
        if not domain:
            return False

        domain_lower = domain.lower()

        for brand_data in BRAND_LIST:
            brand_name = brand_data["name"]
            aliases = brand_data.get("aliases", [])

            if brand_name in domain_lower:
                return False

            for alias in aliases:
                if alias in domain_lower:
                    return True

            if (
                self._levenshtein_similarity(brand_name, domain_lower.split(".")[0])
                > 0.7
            ):
                return True

        return False

    def _has_brand_domain(self, domain: str) -> bool:
        """Check if domain matches a known brand"""
        if not domain:
            return False

        domain_lower = domain.lower()

        for brand_data in BRAND_LIST:
            if brand_data["name"] in domain_lower:
                return True
            for alias in brand_data.get("aliases", []):
                if alias in domain_lower:
                    return True

        return False

    def _count_suspicious_keywords(self, url: str) -> int:
        """Count suspicious keywords in URL"""
        keywords = [
            "login",
            "signin",
            "verify",
            "secure",
            "account",
            "update",
            "confirm",
            "banking",
            "password",
            "credential",
            "authenticate",
            "validation",
            "suspend",
            "restrict",
            "unusual",
            "alert",
            "limited",
            "reverify",
            "security",
            "paypal",
            "bank",
            "wallet",
            "payment",
        ]

        url_lower = url.lower()
        return sum(1 for kw in keywords if kw in url_lower)

    def _levenshtein_similarity(self, s1: str, s2: str) -> float:
        """Calculate similarity between two strings using Levenshtein distance"""
        if len(s1) == 0 and len(s2) == 0:
            return 1.0

        len1, len2 = len(s1), len(s2)
        max_len = max(len1, len2)

        if max_len == 0:
            return 1.0

        distance = self._levenshtein_distance(s1, s2)
        return 1.0 - (distance / max_len)

    def _levenshtein_distance(self, s1: str, s2: str) -> int:
        """Calculate Levenshtein distance between two strings"""
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)

        if len(s2) == 0:
            return len(s1)

        previous_row = range(len(s2) + 1)

        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row

        return previous_row[-1]


heuristic_engine = HeuristicEngine()
