"""
Threat Intelligence Service - Blacklist checking and threat lookup
"""

import hashlib
import time
from typing import Dict, List, Optional, Tuple

from ..models.data import BLACKLIST


class ThreatIntelService:
    """Threat intelligence service for phishing URL detection"""

    def __init__(self):
        self._blacklist = BLACKLIST.copy()
        self._cache = {}
        self._cache_ttl = 3600

    def check_blacklist(
        self, url: str, domain: str
    ) -> Tuple[bool, Optional[str], Dict]:
        """
        Check if URL/domain is in blacklist
        Returns: (is_blacklisted, threat_type, metadata)
        """
        cache_key = hashlib.md5(f"{url}:{domain}".encode()).hexdigest()

        if cache_key in self._cache:
            cached = self._cache[cache_key]
            if time.time() - cached["timestamp"] < self._cache_ttl:
                return cached["result"], cached["threat_type"], cached["metadata"]

        result = (False, None, {})

        domain_lower = domain.lower() if domain else ""
        base_domain = domain_lower.split(".")[0] if domain_lower else ""

        if domain_lower in self._blacklist:
            result = (
                True,
                "blacklisted_domain",
                {"source": "local_blacklist", "confidence": 1.0},
            )
        else:
            for blacklisted in self._blacklist:
                bl_base = blacklisted.split(".")[0]
                if bl_base == base_domain and len(bl_base) > 3:
                    result = (
                        True,
                        "similar_to_blacklisted",
                        {
                            "source": "local_blacklist",
                            "matched_domain": blacklisted,
                            "confidence": 0.85,
                        },
                    )
                    break

        self._cache[cache_key] = {
            "result": result[0],
            "threat_type": result[1],
            "metadata": result[2],
            "timestamp": time.time(),
        }

        return result

    def check_known_phishing_patterns(self, url: str) -> Tuple[bool, List[str]]:
        """Check URL against known phishing patterns"""
        patterns = [
            (r"paypal.*secure.*account", "paypal_phishing"),
            (r".*login.*google.*verify", "google_phishing"),
            (r"amazon.*update.*account", "amazon_phishing"),
        ]
        matches = []
        import re

        url_lower = url.lower()
        for pattern, phishing_type in patterns:
            if re.search(pattern, url_lower):
                matches.append(phishing_type)
        return len(matches) > 0, matches

    def get_domain_reputation(self, domain: str) -> Dict:
        """Get domain reputation score"""
        suspicious_tlds = [
            ".tk",
            ".ml",
            ".ga",
            ".cf",
            ".gq",
            ".xyz",
            ".top",
            ".work",
            ".click",
        ]

        reputation = {"score": 80, "age_days": 365, "is_new": False}

        if not domain:
            return reputation

        domain_lower = domain.lower()

        for tld in suspicious_tlds:
            if domain_lower.endswith(tld):
                reputation["score"] = 20
                reputation["is_new"] = True
                reputation["age_days"] = 30
                break

        known_good = [
            "google.com",
            "facebook.com",
            "amazon.com",
            "apple.com",
            "microsoft.com",
            "github.com",
            "linkedin.com",
            "twitter.com",
            "instagram.com",
        ]
        for good in known_good:
            if good in domain_lower or domain_lower in good:
                reputation["score"] = 95
                break

        return reputation

    def query_external_api(self, url: str) -> Dict:
        """Simulate external API query"""
        return {"found": False, "threats": [], "api": "local_simulation"}

    def add_to_blacklist(self, domain: str, threat_type: str = "manual"):
        """Add domain to blacklist"""
        self._blacklist.add(domain.lower())

    def remove_from_blacklist(self, domain: str):
        """Remove domain from blacklist"""
        self._blacklist.discard(domain.lower())

    def get_blacklist_stats(self) -> Dict:
        """Get blacklist statistics"""
        return {
            "total_entries": len(self._blacklist),
            "cache_entries": len(self._cache),
        }


threat_intel_service = ThreatIntelService()
