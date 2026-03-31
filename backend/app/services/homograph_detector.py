"""
Homograph Attack Detection - Detect Unicode/IDN spoofing attacks
"""

import unicodedata
import re
from typing import Dict, List, Tuple, Set
from urllib.parse import urlparse

from ..core.logging import setup_logging

logger = setup_logging("homograph")


class HomographDetector:
    """
    Detect homograph attacks where malicious actors use lookalike Unicode characters
    to create deceptive URLs (e.g., "аррӏе.com" vs "apple.com")
    """

    CONFUSING_CHARACTERS = {
        "a": ["а", "ɑ", "α", "ạ", "ă", "ā", "ȧ", "ä", "á", "à", "å", "ã"],
        "e": ["е", "ё", "ē", "ė", "ę", "ê", "ë", "é", "è"],
        "i": ["і", "í", "ī", "ì", "ï", "ı", "ɪ"],
        "o": ["о", "ο", "ō", "õ", "ô", "ö", "ó", "ò", "0"],
        "u": ["υ", "ü", "ú", "ū", "ù", "û"],
        "c": ["с", "ć", "č", "ċ"],
        "p": ["р", "ρ", "р"],
        "x": ["х", "х"],
        "y": ["у", "ʏ", "ý"],
        "s": ["ѕ", "ś", "š"],
        "n": ["п", "ń", "ň"],
        "m": ["м", "ṁ", "ṃ"],
        "t": ["т", "ţ", "ť", "ț"],
        "b": ["ь", "ƅ"],
        "d": ["ԁ", "đ"],
        "g": ["ɡ", "ğ"],
        "h": ["һ", "ĥ", "ḥ"],
        "j": ["ј", "ĵ", "ʝ"],
        "k": ["κ", "k"],
        "l": ["Ӏ", "ӏ", "ł"],
        "r": ["г", "ŕ"],
        "v": ["ν", "ѵ"],
        "w": ["ш", "ŵ", "ẃ"],
        "z": ["ᴢ", "ź", "ž"],
        "0": ["ο", "о", "О", "0"],
        "1": ["і", "І", "1", "Ӏ"],
    }

    HIGHLY_SIMILAR_PAIRS = {
        ("Cyrillic", "Latin"),
        ("Greek", "Latin"),
        ("Latin Extended", "Latin"),
    }

    SUSPICIOUS_SCRIPTS = {"Cyrillic", "Greek", "Arabic", "Hebrew", "Thai", "Hangul"}

    def __init__(self):
        self._build_confusion_map()

    def _build_confusion_map(self):
        """Build reverse mapping of confusing characters"""
        self.char_to_letter = {}
        for letter, chars in self.CONFUSING_CHARACTERS.items():
            for char in chars:
                self.char_to_letter[char] = letter

    def analyze(self, url: str) -> Dict:
        """
        Analyze URL for homograph attack indicators
        """
        parsed = urlparse(url)
        domain = parsed.netloc

        if not domain:
            domain = url.split("/")[0] if "/" in url else url

        result = {
            "is_homograph_attack": False,
            "suspicious_chars": [],
            "scripts_detected": [],
            "confusable_matches": [],
            "risk_score": 0.0,
            "risk_level": "none",
            "details": {},
        }

        has_homograph_chars, details = self._check_homograph_chars(domain)

        if has_homograph_chars:
            result["suspicious_chars"] = details["suspicious_chars"]
            result["confusable_matches"] = details["confusable_matches"]
            result["is_homograph_attack"] = True

        scripts = self._detect_scripts(domain)
        if scripts:
            result["scripts_detected"] = scripts

        if len(scripts) > 1:
            result["details"]["mixed_script_warning"] = True
            result["risk_score"] += 0.3

        for script in scripts:
            if script in self.SUSPICIOUS_SCRIPTS:
                result["risk_score"] += 0.25

        if result["is_homograph_attack"]:
            result["risk_score"] += 0.4

        punycode = self._check_punycode(domain)
        if punycode:
            result["details"]["punycode_detected"] = punycode

        result["risk_score"] = min(1.0, result["risk_score"])
        result["risk_level"] = self._get_risk_level(result["risk_score"])

        return result

    def _check_homograph_chars(self, domain: str) -> Tuple[bool, Dict]:
        """Check for characters that look like ASCII but aren't"""
        suspicious = []
        matches = []

        for char in domain:
            if char.isascii():
                continue

            category = unicodedata.category(char)
            if category.startswith("C"):
                continue

            char_name = unicodedata.name(char, "UNKNOWN")

            if char in self.char_to_letter:
                ascii_equiv = self.char_to_letter[char]
                suspicious.append(
                    {
                        "char": char,
                        "unicode_name": char_name,
                        "looks_like": ascii_equiv,
                        "code_point": f"U+{ord(char):04X}",
                    }
                )
                matches.append(f"'{char}' (looks like '{ascii_equiv}')")

        return len(suspicious) > 0, {
            "suspicious_chars": suspicious,
            "confusable_matches": matches,
        }

    def _detect_scripts(self, domain: str) -> List[str]:
        """Detect which Unicode scripts are used in domain"""
        scripts = set()

        for char in domain:
            if char.isascii():
                continue

            script = unicodedata.script(char)
            scripts.add(script)

        return list(scripts)

    def _check_punycode(self, domain: str) -> str:
        """Check if domain uses punycode encoding"""
        if "xn--" in domain.lower():
            return domain
        return None

    def _get_risk_level(self, score: float) -> str:
        """Get risk level from score"""
        if score >= 0.8:
            return "critical"
        elif score >= 0.6:
            return "high"
        elif score >= 0.4:
            return "medium"
        elif score >= 0.2:
            return "low"
        else:
            return "none"

    def normalize_to_ascii(self, domain: str) -> str:
        """Try to normalize domain to ASCII representation"""
        try:
            import idna

            encoded = idna.encode(domain).decode("ascii")
            return encoded
        except Exception:
            pass

        result = []
        for char in domain:
            if char.isascii():
                result.append(char)
            elif char in self.char_to_letter:
                result.append(self.char_to_letter[char])
            else:
                result.append("?")

        return "".join(result)


homograph_detector = HomographDetector()
