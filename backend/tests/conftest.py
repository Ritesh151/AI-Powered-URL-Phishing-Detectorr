"""
Test Configuration
"""

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))


@pytest.fixture(autouse=True)
def reset_services():
    """Reset services before each test"""
    try:
        from app.services.model_service import model_service

        model_service._is_loaded = False
    except:
        pass

    try:
        from app.security import rate_limiter

        rate_limiter._requests.clear()
    except:
        pass

    yield


@pytest.fixture(scope="session")
def test_urls():
    """Provide test URLs for testing"""
    return {
        "legitimate": [
            "https://www.google.com",
            "https://github.com/test/repo",
            "https://www.microsoft.com",
            "https://www.apple.com",
        ],
        "phishing": [
            "http://g00gle-login.tk/secure",
            "http://paypa1-secure.xyz/verify",
            "https://fake-amazon.com/update",
            "http://malicious-site.xyz/login",
        ],
    }


@pytest.fixture(scope="session")
def trained_model_path():
    """Path to trained model if available"""
    return "backend/model/phishing_model.pkl"
