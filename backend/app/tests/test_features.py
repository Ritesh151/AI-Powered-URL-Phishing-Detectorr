from app.services.feature_extractor import extract_features

def test_extract_features():
    features = extract_features("http://example.com")
    assert len(features) == 8
    assert isinstance(features, list)
    assert all(isinstance(f, (int, float)) for f in features)

def test_extract_features_suspicious():
    features = extract_features("http://login-bank.com/update")
    assert len(features) == 8
    assert features[1] == 0  # no https
