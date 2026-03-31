"""
Unit Tests - Feature Extraction
"""

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from backend.app.services.feature_extractor import FeatureExtractor


class TestFeatureExtractor:
    """Test suite for feature extraction"""

    @pytest.fixture
    def extractor(self):
        return FeatureExtractor()

    def test_basic_url(self, extractor):
        """Test basic URL feature extraction"""
        url = "https://www.google.com/search?q=test"
        features = extractor.extract(url)

        assert features["url_length"] == len(url)
        assert features["has_https"] == 1
        assert features["num_slashes"] >= 2

    def test_suspicious_url(self, extractor):
        """Test suspicious URL detection"""
        url = "http://g00gle-secure-login.tk/verify?account=update"
        features = extractor.extract(url)

        assert features["has_suspicious_tld"] == 1
        assert features["has_login"] == 1
        assert features["has_verify"] == 1

    def test_encoded_url(self, extractor):
        """Test URL with encoded characters"""
        url = "https://example.com/page%20with%20spaces?id=%3Dtest"
        features = extractor.extract(url)

        assert features["has_encoded_chars"] == 1
        assert features["num_encoded_chars"] > 0

    def test_typosquatting(self, extractor):
        """Test typosquatting detection"""
        url = "https://paypa1-secure.com/login"
        features = extractor.extract(url)

        assert features["has_brand_in_domain"] == 1

    def test_ip_address(self, extractor):
        """Test IP address in URL"""
        url = "http://192.168.1.1/login.php"
        features = extractor.extract(url)

        assert features["has_ip"] == 1

    def test_encoded_characters(self, extractor):
        """Test URL encoding detection"""
        url = "https://example.com/page%20with%20spaces?id=%3Dtest"
        features = extractor.extract(url)

        assert features["num_encoded_chars"] > 0

    def test_entropy_calculation(self, extractor):
        """Test entropy calculation"""
        low_entropy = "aaaaaaaaaa"
        high_entropy = "aBcDeFgHiJk"

        entropy_low = extractor._calculate_entropy(low_entropy)
        entropy_high = extractor._calculate_entropy(high_entropy)

        assert entropy_high > entropy_low

    def test_suspicious_keywords(self, extractor):
        """Test suspicious keyword detection"""
        url = "https://secure-bank-login.com/verify?account=update&password=confirm"
        features = extractor.extract(url)

        assert features["num_suspicious_kw"] >= 2
        assert features["has_login"] == 1

    def test_shortened_url(self, extractor):
        """Test URL shortener detection"""
        url = "https://bit.ly/abc123"
        features = extractor.extract(url)

        assert features["url_shortener"] == 1

    def test_unicode_detection(self, extractor):
        """Test unicode character detection"""
        url = "https://exаmple.com"  # Cyrillic 'а'
        features = extractor.extract(url)

        assert features["has_unicode"] == 1

    def test_feature_vector(self, extractor):
        """Test feature vector generation"""
        url = "https://www.example.com"
        vector = extractor.get_feature_vector(url)

        assert isinstance(vector, list)
        assert len(vector) == len(extractor.feature_names)
        assert all(isinstance(v, (int, float)) for v in vector)

    def test_edge_case_empty_url(self, extractor):
        """Test edge case with empty URL"""
        features = extractor.extract("")

        assert features["url_length"] == 0
        assert features["entropy"] == 0

    def test_edge_case_long_url(self, extractor):
        """Test with very long URL"""
        long_path = "a" * 1000
        url = f"https://example.com/{long_path}"
        features = extractor.extract(url)

        assert features["url_length"] > 1000
        assert features["path_length"] > 900
