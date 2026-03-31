"""
Behavior Simulation Engine - Simulate URL behavior and detect malicious patterns
"""

import re
from typing import Dict, List, Tuple, Optional
from urllib.parse import urlparse, parse_qs, unquote

from ..core.logging import setup_logging

logger = setup_logging("behavior_sim")


class BehaviorSimulator:
    """
    Simulate what would happen if a URL is opened:
    - Detect login forms
    - Identify redirects
    - Find suspicious scripts
    - Analyze data collection patterns
    """

    SUSPICIOUS_PATHS = [
        "login",
        "signin",
        "sign-in",
        "log-in",
        "auth",
        "verify",
        "account",
        "update",
        "secure",
        "password",
        "credentials",
        "banking",
        "payment",
        "checkout",
        "confirm",
        "validate",
        "suspended",
        "limited",
        "alert",
        "warning",
        "urgent",
    ]

    SUSPICIOUS_PARAMS = [
        "username",
        "user",
        "email",
        "password",
        "pass",
        "pwd",
        "login",
        "token",
        "auth",
        "credential",
        "pin",
        "ssn",
        "credit",
        "card",
        "cvv",
        "cvc",
        "account",
        "routing",
    ]

    REDIRECT_PATTERNS = [
        r"redirect=",
        r"url=",
        r"next=",
        r"destination=",
        r"return=",
        r"returnTo=",
        r"callback=",
        r"continue=",
        r"redirectUrl=",
        r"returnUrl=",
        r"forward=",
        r"dest=",
    ]

    DATA_COLLECTION_PATTERNS = [
        (r"<form[^>]*>", "HTML form detected"),
        (r'<input[^>]*type=["\']password["\']', "Password input field"),
        (r'<input[^>]*name=["\'](username|email|user)["\']', "Username/email field"),
        (r'<input[^>]*autocomplete=["\']off["\']', "Autocomplete disabled"),
        (r'onSubmit=["\']return\s+false', "Form submission blocked"),
        (r"required[^>]*>", "Required field detected"),
    ]

    SUSPICIOUS_EXTENSIONS = [
        ".exe",
        ".scr",
        ".bat",
        ".cmd",
        ".pif",
        ".msi",
        ".vbs",
        ".js",
        ".jar",
    ]

    def __init__(self):
        self.behavior_rules = self._compile_rules()

    def _compile_rules(self) -> Dict:
        """Compile regex patterns for behavior detection"""
        return {
            "redirects": [re.compile(p, re.I) for p in self.REDIRECT_PATTERNS],
            "data_collection": [
                (re.compile(p, re.I), desc) for p, desc in self.DATA_COLLECTION_PATTERNS
            ],
        }

    def simulate(self, url: str) -> Dict:
        """
        Simulate URL behavior and return analysis
        """
        parsed = urlparse(url)

        result = {
            "simulated_behavior": {},
            "risk_indicators": [],
            "data_collection_detected": [],
            "redirect_targets": [],
            "final_risk_score": 0.0,
            "recommendations": [],
        }

        path_analysis = self._analyze_path(parsed.path)
        result["simulated_behavior"]["path"] = path_analysis

        if path_analysis["suspicious_path_score"] > 0.5:
            result["risk_indicators"].append("Suspicious path keywords")

        param_analysis = self._analyze_parameters(parsed.query)
        result["simulated_behavior"]["parameters"] = param_analysis

        if param_analysis["redirect_param"]:
            result["redirect_targets"].append(param_analysis["redirect_param"])
            result["risk_indicators"].append("Redirect parameter detected")

        if param_analysis["sensitive_params"]:
            result["data_collection_detected"].extend(
                param_analysis["sensitive_params"]
            )
            result["risk_indicators"].append("Sensitive data collection parameters")

        domain_analysis = self._analyze_domain(parsed.netloc)
        result["simulated_behavior"]["domain"] = domain_analysis

        extension_analysis = self._check_extensions(url)
        result["simulated_behavior"]["extensions"] = extension_analysis

        if extension_analysis["suspicious_extensions"]:
            result["risk_indicators"].append("Suspicious file extension")

        obfuscation = self._detect_obfuscation(url)
        result["simulated_behavior"]["obfuscation"] = obfuscation

        if obfuscation["encoded_ratio"] > 0.1:
            result["risk_indicators"].append(
                "Heavy URL encoding (possible obfuscation)"
            )

        result["final_risk_score"] = self._calculate_behavior_risk(result)

        result["recommendations"] = self._generate_recommendations(result)

        return result

    def _analyze_path(self, path: str) -> Dict:
        """Analyze URL path for suspicious patterns"""
        path_lower = path.lower()

        suspicious_keywords = []
        for keyword in self.SUSPICIOUS_PATHS:
            if keyword in path_lower:
                suspicious_keywords.append(keyword)

        path_segments = [s for s in path.split("/") if s]
        suspicious_segments = [
            s
            for s in path_segments
            if any(kw in s.lower() for kw in self.SUSPICIOUS_PATHS)
        ]

        depth = len(path_segments)

        suspicious_path_score = 0.0
        if len(suspicious_keywords) >= 2:
            suspicious_path_score += 0.3
        if len(suspicious_keywords) >= 3:
            suspicious_path_score += 0.2
        if depth > 5:
            suspicious_path_score += 0.1
        if suspicious_segments:
            suspicious_path_score += 0.2

        return {
            "path": path,
            "depth": depth,
            "suspicious_keywords": suspicious_keywords,
            "suspicious_segments": suspicious_segments,
            "suspicious_path_score": min(1.0, suspicious_path_score),
        }

    def _analyze_parameters(self, query: str) -> Dict:
        """Analyze URL query parameters"""
        if not query:
            return {
                "redirect_param": None,
                "sensitive_params": [],
                "param_count": 0,
                "suspicious_param_score": 0.0,
            }

        params = parse_qs(query)

        redirect_param = None
        for pattern in self.behavior_rules["redirects"]:
            match = pattern.search(query)
            if match:
                redirect_param = match.group(0)
                break

        sensitive_params = []
        for param_name in params.keys():
            if any(susp in param_name.lower() for susp in self.SUSPICIOUS_PARAMS):
                sensitive_params.append(param_name)

        suspicious_param_score = 0.0
        if redirect_param:
            suspicious_param_score += 0.3
        if len(sensitive_params) >= 2:
            suspicious_param_score += 0.3
        if len(sensitive_params) >= 4:
            suspicious_param_score += 0.2

        return {
            "redirect_param": redirect_param,
            "sensitive_params": sensitive_params,
            "param_count": len(params),
            "suspicious_param_score": min(1.0, suspicious_param_score),
        }

    def _analyze_domain(self, domain: str) -> Dict:
        """Analyze domain structure"""
        domain_lower = domain.lower()

        has_port = ":" in domain

        has_ip = bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}", domain.split(":")[0]))

        subdomain_count = domain.count(".") - 1 if "." in domain else 0

        suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".work"]
        has_suspicious_tld = any(domain_lower.endswith(tld) for tld in suspicious_tlds)

        domain_risk = 0.0
        if has_ip:
            domain_risk += 0.3
        if has_suspicious_tld:
            domain_risk += 0.2
        if subdomain_count > 3:
            domain_risk += 0.2

        return {
            "domain": domain,
            "has_port": has_port,
            "has_ip": has_ip,
            "subdomain_count": subdomain_count,
            "has_suspicious_tld": has_suspicious_tld,
            "domain_risk_score": min(1.0, domain_risk),
        }

    def _check_extensions(self, url: str) -> Dict:
        """Check for suspicious file extensions"""
        url_lower = url.lower()

        found_extensions = []
        for ext in self.SUSPICIOUS_EXTENSIONS:
            if ext in url_lower:
                found_extensions.append(ext)

        return {
            "suspicious_extensions": found_extensions,
            "has_suspicious_ext": len(found_extensions) > 0,
        }

    def _detect_obfuscation(self, url: str) -> Dict:
        """Detect URL obfuscation techniques"""
        encoded_chars = re.findall(r"%[0-9A-Fa-f]{2}", url)

        encoded_ratio = len(encoded_chars) / len(url) if len(url) > 0 else 0

        double_encoded = len(re.findall(r"%25", url))

        mixed_case = url != url.lower() and url != url.upper()

        path_manipulation = any(p in url.lower() for p in ["../", "./", "//", "/./"])

        obfuscation_score = 0.0
        if encoded_ratio > 0.1:
            obfuscation_score += 0.2
        if encoded_ratio > 0.2:
            obfuscation_score += 0.2
        if double_encoded > 0:
            obfuscation_score += 0.3
        if path_manipulation:
            obfuscation_score += 0.2

        return {
            "encoded_count": len(encoded_chars),
            "encoded_ratio": encoded_ratio,
            "double_encoded": double_encoded,
            "mixed_case": mixed_case,
            "path_manipulation": path_manipulation,
            "obfuscation_score": min(1.0, obfuscation_score),
        }

    def _calculate_behavior_risk(self, result: Dict) -> float:
        """Calculate overall behavior-based risk score"""
        weights = {
            "path": 0.25,
            "parameters": 0.30,
            "domain": 0.20,
            "extensions": 0.15,
            "obfuscation": 0.10,
        }

        behavior = result["simulated_behavior"]

        total_risk = (
            behavior["path"].get("suspicious_path_score", 0) * weights["path"]
            + behavior["parameters"].get("suspicious_param_score", 0)
            * weights["parameters"]
            + behavior["domain"].get("domain_risk_score", 0) * weights["domain"]
            + (1.0 if behavior["extensions"].get("has_suspicious_ext") else 0)
            * weights["extensions"]
            + behavior["obfuscation"].get("obfuscation_score", 0)
            * weights["obfuscation"]
        )

        if result["redirect_targets"]:
            total_risk += 0.1

        if len(result["data_collection_detected"]) > 3:
            total_risk += 0.15

        return min(1.0, total_risk)

    def _generate_recommendations(self, result: Dict) -> List[str]:
        """Generate actionable recommendations"""
        recommendations = []

        if result["redirect_targets"]:
            recommendations.append(
                "⚠️ This URL contains redirect parameters - could lead to malicious site"
            )

        if result["data_collection_detected"]:
            recommendations.append(
                "🔐 This URL collects sensitive data - verify legitimacy before entering information"
            )

        if result["simulated_behavior"]["obfuscation"].get("encoded_ratio", 0) > 0.1:
            recommendations.append(
                "🔍 High URL encoding detected - possible attempt to hide malicious content"
            )

        if result["simulated_behavior"]["domain"].get("has_ip"):
            recommendations.append(
                "⚡ IP address used instead of domain - unusual for legitimate sites"
            )

        if result["simulated_behavior"]["extensions"].get("suspicious_extensions"):
            exts = result["simulated_behavior"]["extensions"]["suspicious_extensions"]
            recommendations.append(
                f"📁 Contains executable extension(s): {', '.join(exts)} - HIGHLY SUSPICIOUS"
            )

        if not recommendations:
            recommendations.append("✓ No obvious malicious behavior patterns detected")

        return recommendations


behavior_simulator = BehaviorSimulator()
