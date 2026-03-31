from app.ml.model_loader import load_model
from app.utils.feature_extractor import FEATURE_NAMES, extract_features


def predict_phishing(url: str) -> dict:
    model_data = load_model()

    if isinstance(model_data, dict):
        model = model_data["model"]
        scaler = model_data.get("scaler", None)
        feature_names = model_data.get("feature_names", FEATURE_NAMES)
    else:
        model = model_data
        scaler = None
        feature_names = FEATURE_NAMES

    features_list = extract_features(url)

    prediction = model.predict([features_list])[0]
    probability = model.predict_proba([features_list])[0]
    confidence = float(max(probability))

    if confidence > 1:
        raise ValueError(f"Invalid confidence scaling: {confidence}")

    result = {
        "url": url,
        "is_phishing": bool(prediction),
        "confidence": confidence,
        "features": dict(zip(FEATURE_NAMES, features_list)),
    }
    return result
