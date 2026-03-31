import re
import math
from urllib.parse import urlparse
from typing import Dict, List, Tuple
from collections import Counter

FEATURE_NAMES = [
    "url_length",
    "domain_length",
    "has_ip_address",
    "has_https",
    "special_char_count",
    "subdomain_count",
    "suspicious_keyword_count",
    "url_entropy",
    "has_at_symbol",
    "has_double_slash_redirect",
    "digit_count_ratio",
    "path_length",
]

SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "bank",
    "secure",
    "update",
    "account",
    "password",
    "signin",
    "confirm",
    "alert",
    "urgent",
    "suspend",
    "verify",
    "validate",
    "active",
    "unlock",
    "security",
    "paypal",
    "amazon",
    "apple",
    "microsoft",
    "google",
    "netflix",
    "facebook",
    "instagram",
    "twitter",
    "ebay",
    "pay",
    "billing",
    "support",
    "help",
    "customer",
    "service",
    "recovery",
    "reset",
    "access",
]


def preprocess_url(url: str) -> str:
    url = url.strip().lower()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def parse_url(url: str) -> Tuple[str, str, str, str, str]:
    try:
        parsed = urlparse(url)
        scheme = parsed.scheme
        netloc = parsed.netloc
        path = parsed.path
        query = parsed.query
        fragment = parsed.fragment
        return scheme, netloc, path, query, fragment
    except Exception:
        return "", "", "", "", ""


def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    counter = Counter(text)
    length = len(text)
    entropy = 0.0
    for count in counter.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 4)


def has_ip_address(netloc: str) -> int:
    ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    if re.match(ip_pattern, netloc):
        return 1
    octal_pattern = r"0x[0-9a-f]{1,2}(\.0x[0-9a-f]{1,2}){3}"
    if re.search(octal_pattern, netloc.lower()):
        return 1
    return 0


def count_subdomains(netloc: str) -> int:
    if has_ip_address(netloc):
        return 0
    parts = netloc.split(".")
    if len(parts) > 2:
        return len(parts) - 2
    return 0


def count_suspicious_keywords(url: str) -> int:
    url_lower = url.lower()
    count = 0
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in url_lower:
            count += 1
    return count


def extract_features(url: str) -> List[float]:
    url = preprocess_url(url)
    scheme, netloc, path, query, fragment = parse_url(url)

    url_length = len(url)
    domain_length = len(netloc)
    has_ip = has_ip_address(netloc)
    has_https = 1 if scheme == "https" else 0
    special_chars = len(re.findall(r'[!@#$%^&*(),.?":{}|<>]', url))
    subdomain_count = count_subdomains(netloc)
    suspicious_count = count_suspicious_keywords(url)
    entropy = calculate_entropy(url)
    has_at = 1 if "@" in url else 0
    has_redirect = 1 if "//" in path and path.count("//") > 1 else 0

    digit_count = sum(c.isdigit() for c in url)
    digit_ratio = round(digit_count / url_length, 4) if url_length > 0 else 0

    path_length = len(path)

    features = [
        float(url_length),
        float(domain_length),
        float(has_ip),
        float(has_https),
        float(special_chars),
        float(subdomain_count),
        float(suspicious_count),
        float(entropy),
        float(has_at),
        float(has_redirect),
        float(digit_ratio),
        float(path_length),
    ]

    return features


def get_feature_dict(url: str) -> Dict[str, float]:
    features = extract_features(url)
    return dict(zip(FEATURE_NAMES, features))


def explain_features(url: str) -> Dict[str, Dict[str, any]]:
    features = get_feature_dict(url)
    explanations = {}

    if features["url_length"] > 100:
        explanations["url_length"] = {
            "value": features["url_length"],
            "risk": "high",
            "reason": "URL is unusually long",
        }
    elif features["url_length"] > 50:
        explanations["url_length"] = {
            "value": features["url_length"],
            "risk": "medium",
            "reason": "URL is moderately long",
        }
    else:
        explanations["url_length"] = {
            "value": features["url_length"],
            "risk": "low",
            "reason": "URL length is normal",
        }

    if features["has_ip_address"]:
        explanations["has_ip_address"] = {
            "value": True,
            "risk": "high",
            "reason": "URL uses IP address instead of domain",
        }
    else:
        explanations["has_ip_address"] = {
            "value": False,
            "risk": "low",
            "reason": "URL uses domain name",
        }

    if features["has_https"] == 0:
        explanations["has_https"] = {
            "value": False,
            "risk": "medium",
            "reason": "URL does not use HTTPS encryption",
        }
    else:
        explanations["has_https"] = {
            "value": True,
            "risk": "low",
            "reason": "URL uses secure HTTPS",
        }

    if features["has_at_symbol"]:
        explanations["has_at_symbol"] = {
            "value": True,
            "risk": "high",
            "reason": "@ symbol is often used to disguise URLs",
        }
    else:
        explanations["has_at_symbol"] = {
            "value": False,
            "risk": "low",
            "reason": "No @ symbol found",
        }

    if features["has_double_slash_redirect"]:
        explanations["has_double_slash_redirect"] = {
            "value": True,
            "risk": "high",
            "reason": "Multiple // found indicating redirect",
        }
    else:
        explanations["has_double_slash_redirect"] = {
            "value": False,
            "risk": "low",
            "reason": "No suspicious redirect patterns",
        }

    if features["subdomain_count"] > 3:
        explanations["subdomain_count"] = {
            "value": features["subdomain_count"],
            "risk": "high",
            "reason": "Unusually high number of subdomains",
        }
    elif features["subdomain_count"] > 1:
        explanations["subdomain_count"] = {
            "value": features["subdomain_count"],
            "risk": "medium",
            "reason": "Moderate number of subdomains",
        }
    else:
        explanations["subdomain_count"] = {
            "value": features["subdomain_count"],
            "risk": "low",
            "reason": "Normal subdomain count",
        }

    if features["suspicious_keyword_count"] >= 3:
        explanations["suspicious_keyword_count"] = {
            "value": features["suspicious_keyword_count"],
            "risk": "high",
            "reason": "Multiple suspicious keywords detected",
        }
    elif features["suspicious_keyword_count"] >= 1:
        explanations["suspicious_keyword_count"] = {
            "value": features["suspicious_keyword_count"],
            "risk": "medium",
            "reason": "Some suspicious keywords found",
        }
    else:
        explanations["suspicious_keyword_count"] = {
            "value": features["suspicious_keyword_count"],
            "risk": "low",
            "reason": "No suspicious keywords",
        }

    if features["special_char_count"] > 10:
        explanations["special_char_count"] = {
            "value": features["special_char_count"],
            "risk": "high",
            "reason": "Unusually high special character count",
        }
    elif features["special_char_count"] > 5:
        explanations["special_char_count"] = {
            "value": features["special_char_count"],
            "risk": "medium",
            "reason": "Moderate special character usage",
        }
    else:
        explanations["special_char_count"] = {
            "value": features["special_char_count"],
            "risk": "low",
            "reason": "Normal character usage",
        }

    explanations["url_entropy"] = {
        "value": features["url_entropy"],
        "risk": "low",
        "reason": "Entropy indicates randomness in URL",
    }
    explanations["digit_count_ratio"] = {
        "value": features["digit_count_ratio"],
        "risk": "low",
        "reason": "Digit ratio in URL",
    }
    explanations["path_length"] = {
        "value": features["path_length"],
        "risk": "low",
        "reason": "Path length",
    }

    return explanations
