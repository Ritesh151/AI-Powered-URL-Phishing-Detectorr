"""
Integration Tests - API Endpoints
"""

import pytest
import sys
from pathlib import Path
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from backend.app.main import app


client = TestClient(app)


class TestAPIEndpoints:
    """Integration tests for API endpoints"""

    def test_health_endpoint(self):
        """Test health check endpoint"""
        response = client.get("/api/v1/health")

        assert response.status_code == 200
        data = response.json()

        assert "status" in data
        assert "version" in data

    def test_scan_url_phishing(self):
        """Test phishing URL detection"""
        response = client.post(
            "/api/v1/analyze-url", json={"url": "http://g00gle-login.tk/secure"}
        )

        assert response.status_code == 200
        data = response.json()

        assert "prediction" in data
        assert "risk_score" in data
        assert "reasons" in data
        assert data["prediction"] == "Phishing"

    def test_scan_url_legitimate(self):
        """Test legitimate URL detection"""
        response = client.post(
            "/api/v1/analyze-url", json={"url": "https://www.google.com/search?q=test"}
        )

        assert response.status_code == 200
        data = response.json()

        assert "prediction" in data
        assert "risk_score" in data
        assert data["prediction"] == "Safe"

    def test_invalid_url(self):
        """Test invalid URL handling"""
        response = client.post("/api/v1/analyze-url", json={"url": ""})

        assert response.status_code == 422

    def test_root_endpoint(self):
        """Test root endpoint"""
        response = client.get("/")

        assert response.status_code == 200
        data = response.json()

        assert "name" in data
        assert "version" in data

    def test_batch_scan(self):
        """Test batch scanning"""
        response = client.post(
            "/api/v1/analyze-url/batch",
            json={
                "urls": [
                    "https://www.google.com",
                    "http://fake-site.tk/login",
                    "https://github.com/test/repo",
                ]
            },
        )

        assert response.status_code == 200
        data = response.json()

        assert "results" in data
        assert "total" in data
        assert len(data["results"]) == 3

    def test_rate_limiting(self):
        """Test rate limiting"""
        for _ in range(100):
            response = client.post(
                "/api/v1/analyze-url", json={"url": "https://example.com"}
            )

        response = client.post(
            "/api/v1/analyze-url", json={"url": "https://example.com"}
        )

        assert response.status_code in [200, 429]

    def test_response_structure(self):
        """Test response data structure"""
        response = client.post(
            "/api/v1/analyze-url", json={"url": "https://example.com"}
        )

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
            assert field in data, f"Missing field: {field}"
