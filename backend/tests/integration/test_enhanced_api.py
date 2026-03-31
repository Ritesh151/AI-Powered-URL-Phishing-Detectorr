"""
Integration Tests - Enhanced API Endpoints
"""

import pytest
import sys
from pathlib import Path
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from backend.app.main import app
from backend.app.security import rate_limiter


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    """Reset rate limiter before each test"""
    rate_limiter._requests.clear()
    yield


class TestEnhancedAPI:
    """Enhanced integration tests for 5-layer detection API"""

    @pytest.fixture
    def client(self):
        return TestClient(app)

    def test_health_check(self, client):
        """Test health endpoint returns layer status"""
        response = client.get("/api/v1/health")
        assert response.status_code == 200
        data = response.json()

        assert "status" in data
        assert "layers" in data
        assert "version" in data

    def test_layers_status(self, client):
        """Test detection layers status endpoint"""
        response = client.get("/api/v1/layers/status")
        assert response.status_code == 200
        data = response.json()

        assert "layers" in data
        assert len(data["layers"]) == 5

    def test_analyze_phishing_url(self, client):
        """Test phishing URL detection"""
        response = client.post(
            "/api/v1/analyze-url", json={"url": "http://g00gle-login.tk/secure"}
        )

        assert response.status_code == 200
        data = response.json()

        assert "prediction" in data
        assert data["prediction"] == "Phishing"
        assert "layers" in data
        assert "risk_score" in data
        assert "reasons" in data

    def test_analyze_safe_url(self, client):
        """Test legitimate URL detection"""
        response = client.post(
            "/api/v1/analyze-url", json={"url": "https://www.google.com/search?q=test"}
        )

        assert response.status_code == 200
        data = response.json()

        assert "prediction" in data
        assert data["prediction"] == "Safe"

    def test_brand_impersonation_detection(self, client):
        """Test brand impersonation detection"""
        phishing_urls = [
            "https://paypa1-secure.com/login",
            "https://amaz0n-verify.com/account",
        ]

        for url in phishing_urls:
            response = client.post("/api/v1/analyze-url", json={"url": url})
            data = response.json()

            assert data["prediction"] == "Phishing"
            assert data["layers"]["brand"]["is_impersonation"] == True

    def test_batch_analysis(self, client):
        """Test batch URL analysis"""
        response = client.post(
            "/api/v1/analyze-url/batch",
            json={
                "urls": [
                    "https://google.com",
                    "https://github.com",
                    "http://g00gle.tk/login",
                ]
            },
        )

        assert response.status_code == 200
        data = response.json()

        assert "results" in data
        assert "phishing_count" in data
        assert "safe_count" in data
        assert len(data["results"]) == 3

    def test_email_scanning(self, client):
        """Test email content scanning"""
        email_content = """
        Please verify your account:
        https://paypal-secure-verify.com/confirm
        Also check: https://amazon-orders-update.com
        """

        response = client.post(
            "/api/v1/scan-email", json={"email_content": email_content}
        )

        assert response.status_code == 200
        data = response.json()

        assert "urls_found" in data
        assert "scan_results" in data

    def test_unicode_url(self, client):
        """Test handling of unicode URLs"""
        response = client.post(
            "/api/v1/analyze-url", json={"url": "https://exаmple.com"}
        )

        assert response.status_code == 200
        data = response.json()
        assert "prediction" in data

    def test_encoded_url(self, client):
        """Test URL-encoded URL handling"""
        response = client.post(
            "/api/v1/analyze-url",
            json={"url": "https://example.com/page%20with%20spaces?id=%3Dtest"},
        )

        assert response.status_code == 200
        data = response.json()
        assert "prediction" in data

    def test_response_structure(self, client):
        """Test complete response structure"""
        response = client.post("/api/v1/analyze-url", json={"url": "https://test.com"})

        data = response.json()

        required_fields = [
            "url",
            "domain",
            "prediction",
            "confidence",
            "risk_score",
            "threat_level",
            "scan_time_ms",
            "layers",
            "reasons",
        ]

        for field in required_fields:
            assert field in data, f"Missing required field: {field}"

    def test_performance(self, client):
        """Test response time is under threshold"""
        response = client.post(
            "/api/v1/analyze-url", json={"url": "https://google.com"}
        )

        data = response.json()
        assert data["scan_time_ms"] < 2000

    def test_cache_behavior(self, client):
        """Test that same URL returns cached result"""
        url = "https://unique-test-phishshield.com"

        response1 = client.post("/api/v1/analyze-url", json={"url": url})
        time1 = response1.json()["scan_time_ms"]

        response2 = client.post("/api/v1/analyze-url", json={"url": url})
        time2 = response2.json()["scan_time_ms"]

        assert (
            time2 < time1 or response2.json()["detection_metadata"]["cache_hit"] == True
        )
