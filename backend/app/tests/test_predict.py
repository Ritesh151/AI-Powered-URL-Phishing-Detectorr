import pytest
from app.services.prediction_service import predict_phishing

def test_predict_phishing():
    result = predict_phishing("http://example.com")
    assert "url" in result
    assert "is_phishing" in result
    assert "confidence" in result
    assert isinstance(result["is_phishing"], bool)
    assert 0.0 <= result["confidence"] <= 1.0

def test_predict_phishing_suspicious():
    result = predict_phishing("http://login-bank.com")
    assert result["url"] == "http://login-bank.com"
