"""
Feature Extraction Engine - Advanced URL Feature Engineering
Extracts 50+ features for ML model input
"""

import math
import re
from typing import Dict, List, Tuple, Any
from urllib.parse import urlparse, parse_qs
from collections import Counter
import unicodedata


class FeatureExtractor:
    """Extract comprehensive features from URLs for phishing detection"""

    SUSPICIOUS_KEYWORDS = [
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
        "confirm-identity",
        "reverify",
        "security",
    ]

    SUSPICIOUS_TLDS = {
        ".tk",
        ".ml",
        ".ga",
        ".cf",
        ".gq",
        ".xyz",
        ".top",
        ".work",
        ".click",
        ".link",
        ".loan",
        ".online",
        ".site",
        ".website",
        ".space",
        ".pw",
        ".cc",
        ".buzz",
        ".gdn",
        ".bid",
    }

    SAFE_TLDS = {
        ".com",
        ".org",
        ".net",
        ".edu",
        ".gov",
        ".mil",
        ".int",
        ".io",
        ".co",
        ".us",
        ".uk",
        ".ca",
        ".au",
        ".de",
        ".fr",
        ".jp",
        ".cn",
        ".in",
        ".ru",
        ".br",
    }

    SHORTENER_DOMAINS = {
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
    }

    def __init__(self):
        self.feature_names = [
            "url_length",
            "domain_length",
            "path_length",
            "query_length",
            "num_subdomains",
            "num_dots",
            "num_hyphens",
            "num_underscores",
            "num_slashes",
            "num_at",
            "num_ampersand",
            "num_equals",
            "num_percent",
            "num_digits",
            "num_letters",
            "digit_ratio",
            "special_char_ratio",
            "entropy",
            "has_ip",
            "has_https",
            "has_port",
            "num_params",
            "num_segments",
            "subdomain_count",
            "has_suspicious_tld",
            "has_brand_in_domain",
            "has_suspicious_kw",
            "num_suspicious_kw",
            "url_shortener",
            "has_encoded_chars",
            "has_unicode",
            "has_login",
            "has_secure",
            "has_verify",
            "has_account",
            "has_update",
            "num_encoded_chars",
            "fragment_length",
            "domain_num_hyphens",
            "domain_num_digits",
            "has_double_slash",
            "path_depth",
            "has_ip_in_domain",
            "alexa_rank_estimate",
            "domain_age_days",
            "num_dots_in_domain",
            "has_suspicious_ext",
            "pct_encoded",
            "has_data_url",
            "has_script",
            "has_form",
        ]

    def extract(self, url: str) -> Dict[str, Any]:
        """Extract all features from URL"""
        features = {}

        url_lower = url.lower()
        parsed = self._parse_url(url)

        features["url_length"] = len(url)
        features["domain_length"] = len(parsed.get("domain", "") or "")
        features["path_length"] = len(parsed.get("path", "") or "")
        features["query_length"] = len(parsed.get("query", "") or "")

        features["num_subdomains"] = parsed.get("subdomain_count", 0)
        features["num_dots"] = url.count(".")
        features["num_hyphens"] = url.count("-")
        features["num_underscores"] = url.count("_")
        features["num_slashes"] = url.count("/")
        features["num_at"] = url.count("@")
        features["num_ampersand"] = url.count("&")
        features["num_equals"] = url.count("=")
        features["num_percent"] = url.count("%")

        digit_count = sum(c.isdigit() for c in url)
        letter_count = sum(c.isalpha() for c in url)
        features["num_digits"] = digit_count
        features["num_letters"] = letter_count
        features["digit_ratio"] = digit_count / len(url) if len(url) > 0 else 0

        special_chars = sum(1 for c in url if not c.isalnum()) - url.count(".")
        features["special_char_ratio"] = special_chars / len(url) if len(url) > 0 else 0

        features["entropy"] = self._calculate_entropy(url)

        features["has_ip"] = (
            1 if self._has_ip_address(parsed.get("domain", "") or "") else 0
        )
        features["has_https"] = 1 if url.startswith("https://") else 0
        features["has_port"] = 1 if parsed.get("port") else 0

        features["num_params"] = len(parsed.get("params", {}) or {})
        features["num_segments"] = len(parsed.get("segments", []) or [])

        features["subdomain_count"] = parsed.get("subdomain_count", 0)

        features["has_suspicious_tld"] = self._has_suspicious_tld(
            parsed.get("domain", "") or ""
        )
        features["has_brand_in_domain"] = self._has_brand_imitation(
            parsed.get("domain", "") or ""
        )
        features["has_suspicious_kw"] = self._has_suspicious_keywords(url_lower)
        features["num_suspicious_kw"] = self._count_suspicious_keywords(url_lower)

        features["url_shortener"] = self._is_shortened_url(
            parsed.get("domain", "") or ""
        )
        features["has_encoded_chars"] = self._has_encoded_chars(url)
        features["has_unicode"] = self._has_unicode_chars(url)

        features["has_login"] = 1 if "login" in url_lower else 0
        features["has_secure"] = 1 if "secure" in url_lower else 0
        features["has_verify"] = 1 if "verify" in url_lower else 0
        features["has_account"] = 1 if "account" in url_lower else 0
        features["has_update"] = 1 if "update" in url_lower else 0

        features["num_encoded_chars"] = len(re.findall(r"%[0-9A-Fa-f]{2}", url))
        features["fragment_length"] = len(parsed.get("fragment", "") or "")

        features["domain_num_hyphens"] = (parsed.get("domain", "") or "").count("-")
        features["domain_num_digits"] = sum(
            c.isdigit() for c in (parsed.get("domain", "") or "")
        )
        features["has_double_slash"] = 1 if "//" in url else 0

        features["path_depth"] = url.count("/") - 2 if "://" in url else url.count("/")

        features["has_ip_in_domain"] = features["has_ip"]

        features["alexa_rank_estimate"] = self._estimate_alexa_rank(
            parsed.get("domain", "") or ""
        )
        features["domain_age_days"] = self._estimate_domain_age(
            parsed.get("domain", "") or ""
        )

        features["num_dots_in_domain"] = (parsed.get("domain", "") or "").count(".")

        features["has_suspicious_ext"] = self._has_suspicious_file_ext(url_lower)

        features["pct_encoded"] = (
            features["num_encoded_chars"] / len(url) if len(url) > 0 else 0
        )

        features["has_data_url"] = 1 if url.startswith("data:") else 0
        features["has_script"] = (
            1 if any(k in url_lower for k in ["script", "eval", "alert"]) else 0
        )
        features["has_form"] = (
            1 if "<form" in url_lower or "action=" in url_lower else 0
        )

        return features

    def _parse_url(self, url: str) -> Dict[str, Any]:
        """Parse URL into components"""
        try:
            parsed = urlparse(url)

            domain = (
                parsed.netloc or parsed.path.split("/")[0]
                if "/" in parsed.path
                else parsed.path
            )

            if "@" in domain:
                domain = domain.split("@")[1]

            if ":" in domain:
                domain = domain.split(":")[0]

            subdomain_parts = domain.split(".")
            subdomain_count = max(0, len(subdomain_parts) - 2)

            path = parsed.path
            query = parsed.query
            fragment = parsed.fragment

            segments = [s for s in path.split("/") if s]

            params = parse_qs(query)

            return {
                "scheme": parsed.scheme,
                "domain": domain,
                "subdomain_count": subdomain_count,
                "path": path,
                "query": query,
                "fragment": fragment,
                "segments": segments,
                "params": params,
                "port": parsed.port,
            }
        except Exception:
            return {
                "scheme": "",
                "domain": "",
                "subdomain_count": 0,
                "path": "",
                "query": "",
                "fragment": "",
                "segments": [],
                "params": {},
                "port": None,
            }

    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text"""
        if not text:
            return 0.0

        counter = Counter(text)
        length = len(text)

        entropy = 0.0
        for count in counter.values():
            if count > 0:
                freq = count / length
                entropy -= freq * math.log2(freq)

        return round(entropy, 4)

    def _has_ip_address(self, domain: str) -> bool:
        """Check if domain is an IP address"""
        ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
        return bool(re.match(ip_pattern, domain))

    def _has_suspicious_tld(self, domain: str) -> int:
        """Check for suspicious TLDs"""
        domain_lower = domain.lower()
        for tld in self.SUSPICIOUS_TLDS:
            if domain_lower.endswith(tld):
                return 1
        return 0

    def _has_brand_imitation(self, domain: str) -> int:
        """Check for typosquatting of known brands"""
        domain_lower = domain.lower()

        brand_patterns = {
            "google": ["g00gle", "googel", "gogle", "gooogle", "go0gle"],
            "facebook": ["faceb00k", "facebok", "fac3book"],
            "amazon": ["amaz0n", "amazn", "aamazon"],
            "apple": ["app1e", "aple", "4pple"],
            "microsoft": ["micros0ft", "microsft", "m1crosoft"],
            "paypal": ["paypa1", "payp4l", "paypall"],
            "netflix": ["netfllx", "netflx", "n3tflix"],
        }

        for brand, typos in brand_patterns.items():
            for typo in typos:
                if typo in domain_lower:
                    return 1

        return 0

    def _has_suspicious_keywords(self, url: str) -> int:
        """Check for suspicious keywords in URL"""
        for keyword in self.SUSPICIOUS_KEYWORDS:
            if keyword in url:
                return 1
        return 0

    def _count_suspicious_keywords(self, url: str) -> int:
        """Count suspicious keywords in URL"""
        count = 0
        for keyword in self.SUSPICIOUS_KEYWORDS:
            count += url.count(keyword)
        return count

    def _is_shortened_url(self, domain: str) -> int:
        """Check if URL uses a known URL shortener"""
        domain_lower = domain.lower()
        for shortener in self.SHORTENER_DOMAINS:
            if shortener in domain_lower:
                return 1
        return 0

    def _has_encoded_chars(self, url: str) -> int:
        """Check for URL-encoded characters"""
        return 1 if re.search(r"%[0-9A-Fa-f]{2}", url) else 0

    def _has_unicode_chars(self, url: str) -> int:
        """Check for unicode/homograph characters"""
        for char in url:
            if ord(char) > 127:
                category = unicodedata.category(char)
                if category not in ("Pd", "Po", "Sm", "Sc", "So"):
                    return 1
        return 0

    def _has_suspicious_file_ext(self, url: str) -> int:
        """Check for suspicious file extensions"""
        suspicious_exts = [
            ".exe",
            ".scr",
            ".bat",
            ".cmd",
            ".pif",
            ".msi",
            ".vbs",
            ".js",
        ]
        for ext in suspicious_exts:
            if ext in url:
                return 1
        return 0

    def _estimate_alexa_rank(self, domain: str) -> float:
        """Estimate Alexa rank (simulated - high value = suspicious)"""
        suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top"]

        for tld in suspicious_tlds:
            if domain.endswith(tld):
                return 10000000.0

        return 50000.0

    def _estimate_domain_age(self, domain: str) -> float:
        """Estimate domain age in days (simulated)"""
        new_tlds = [".xyz", ".top", ".work", ".click", ".link", ".online"]

        for tld in new_tlds:
            if domain.endswith(tld):
                return 30.0

        return 2000.0

    def get_feature_vector(self, url: str) -> List[float]:
        """Get feature vector as list for model input"""
        features = self.extract(url)
        return [features.get(name, 0) for name in self.feature_names]

    def get_feature_names(self) -> List[str]:
        """Get list of feature names"""
        return self.feature_names


feature_extractor = FeatureExtractor()
