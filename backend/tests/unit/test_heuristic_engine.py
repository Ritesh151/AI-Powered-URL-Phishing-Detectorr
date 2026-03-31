"""
Unit Tests - Heuristic Engine
"""

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from backend.app.services.heuristic_engine import HeuristicEngine


class TestHeuristicEngine:
    """Test suite for heuristic detection"""

    @pytest.fixture
    def engine(self):
        return HeuristicEngine()

    def test_ip_address_detection(self, engine):
        """Test IP address in domain detection"""
        score, rules = engine.analyze(
            "http://192.168.1.1/login",
            {
                "domain": "192.168.1.1",
                "subdomain_count": 0,
                "path": "/login",
                "has_at": False,
                "url_length": 25,
                "digit_ratio": 0.5,
                "is_shortener": False,
                "has_typosquatting": False,
                "suspicious_kw_count": 0,
                "encoded_ratio": 0,
                "has_https": False,
                "port": None,
                "has_brand_domain": False,
            },
        )

        assert score > 0.3
        rule_ids = [r["id"] for r in rules]
        assert "ip_in_domain" in rule_ids

    def test_typosquatting_detection(self, engine):
        """Test typosquatting brand imitation"""
        score, rules = engine.analyze(
            "https://g00gle-login.com/secure",
            {
                "domain": "g00gle-login.com",
                "subdomain_count": 0,
                "path": "/secure",
                "has_at": False,
                "url_length": 30,
                "digit_ratio": 0.2,
                "is_shortener": False,
                "has_typosquatting": True,
                "suspicious_kw_count": 1,
                "encoded_ratio": 0,
                "has_https": True,
                "port": None,
                "has_brand_domain": False,
            },
        )

        rule_ids = [r["id"] for r in rules]
        assert "brand_typosquatting" in rule_ids

    def test_suspicious_tld(self, engine):
        """Test suspicious TLD detection"""
        score, rules = engine.analyze(
            "http://malicious-site.xyz/login",
            {
                "domain": "malicious-site.xyz",
                "subdomain_count": 0,
                "path": "/login",
                "has_at": False,
                "url_length": 30,
                "digit_ratio": 0,
                "is_shortener": False,
                "has_typosquatting": False,
                "suspicious_kw_count": 0,
                "encoded_ratio": 0,
                "has_https": False,
                "port": None,
                "has_brand_domain": False,
            },
        )

        rule_ids = [r["id"] for r in rules]
        assert "suspicious_tld" in rule_ids

    def test_legitimate_url(self, engine):
        """Test legitimate URL passes with low score"""
        score, rules = engine.analyze(
            "https://www.google.com/search?q=test",
            {
                "domain": "www.google.com",
                "subdomain_count": 1,
                "path": "/search",
                "has_at": False,
                "url_length": 35,
                "digit_ratio": 0.1,
                "is_shortener": False,
                "has_typosquatting": False,
                "suspicious_kw_count": 0,
                "encoded_ratio": 0,
                "has_https": True,
                "port": None,
                "has_brand_domain": True,
            },
        )

        assert score < 0.3
        assert len(rules) < 3

    def test_at_symbol_detection(self, engine):
        """Test @ symbol detection"""
        score, rules = engine.analyze(
            "http://google.com@malicious.com/login",
            {
                "domain": "google.com",
                "subdomain_count": 0,
                "path": "/login",
                "has_at": True,
                "url_length": 45,
                "digit_ratio": 0,
                "is_shortener": False,
                "has_typosquatting": False,
                "suspicious_kw_count": 0,
                "encoded_ratio": 0,
                "has_https": False,
                "port": None,
                "has_brand_domain": False,
            },
        )

        rule_ids = [r["id"] for r in rules]
        assert "at_symbol" in rule_ids

    def test_url_shortener(self, engine):
        """Test URL shortener detection"""
        score, rules = engine.analyze(
            "https://bit.ly/abc123",
            {
                "domain": "bit.ly",
                "subdomain_count": 0,
                "path": "/abc123",
                "has_at": False,
                "url_length": 20,
                "digit_ratio": 0.3,
                "is_shortener": True,
                "has_typosquatting": False,
                "suspicious_kw_count": 0,
                "encoded_ratio": 0,
                "has_https": True,
                "port": None,
                "has_brand_domain": False,
            },
        )

        rule_ids = [r["id"] for r in rules]
        assert "url_shortener" in rule_ids

    def test_multiple_rules(self, engine):
        """Test multiple rules triggered"""
        score, rules = engine.analyze(
            "http://192.168.1.1-bank.g00gle-login.xyz/verify?account=update",
            {
                "domain": "192.168.1.1-bank.g00gle-login.xyz",
                "subdomain_count": 3,
                "path": "/verify",
                "has_at": False,
                "url_length": 60,
                "digit_ratio": 0.25,
                "is_shortener": False,
                "has_typosquatting": True,
                "suspicious_kw_count": 2,
                "encoded_ratio": 0,
                "has_https": False,
                "port": None,
                "has_brand_domain": False,
            },
        )

        assert len(rules) >= 3
        assert score > 0.5
