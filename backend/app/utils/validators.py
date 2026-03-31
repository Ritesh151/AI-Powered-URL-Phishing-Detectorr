from .url_utils import is_valid_url

def validate_url(url: str) -> bool:
    return is_valid_url(url)

def validate_confidence(confidence: float) -> bool:
    return 0.0 <= confidence <= 1.0

def validate_result(result: str) -> bool:
    return result in ['safe', 'phishing']
