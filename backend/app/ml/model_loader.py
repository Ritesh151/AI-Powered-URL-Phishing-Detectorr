import pickle
import json
import os
from pathlib import Path
from app.core.logger import logger

model = None
metadata = None


def get_model_path():
    base_dir = Path(__file__).parent.parent.parent
    return base_dir / "app" / "ml" / "phishing_model.pkl"


def get_dataset_path():
    base_dir = Path(__file__).parent.parent.parent
    return base_dir / "model_training" / "dataset" / "phishing_dataset.csv"


def load_model():
    global model, metadata
    if model is not None:
        return model

    model_path = get_model_path()
    dataset_path = get_dataset_path()

    def _load_from_disk(path):
        with open(path, "rb") as f:
            return pickle.load(f)

    def _save_metadata(path_str, model_obj):
        metadata_path = path_str.replace(".pkl", "_metadata.json")
        metadata = {
            "model_type": type(model_obj).__name__,
            "features_count": len(model_obj.feature_names)
            if hasattr(model_obj, "feature_names")
            else 12,
            "classes": ["safe", "phishing"],
            "trained": True,
        }
        with open(metadata_path, "w") as f:
            json.dump(metadata, f, indent=2)
        return metadata

    try:
        if not model_path.exists():
            logger.warning(f"Model not found at {model_path}, training new model...")
            if not dataset_path.exists():
                logger.warning(
                    f"Dataset not found at {dataset_path}, generating synthetic data..."
                )
                from training.generate_dataset import generate_dataset

                dataset_path = generate_dataset()

            from training.train_model import train_model

            model_path_str = str(model_path)
            train_model(str(dataset_path), model_path_str)

        model = _load_from_disk(model_path)
        metadata_path = str(model_path).replace(".pkl", "_metadata.json")
        if os.path.exists(metadata_path):
            with open(metadata_path, "r") as f:
                metadata = json.load(f)
        else:
            metadata = _save_metadata(str(model_path), model)

        logger.info(f"Model loaded from {model_path}")

    except Exception as e:
        logger.error(f"Error loading model: {e}")
        raise

    return model

    model_path = get_model_path()
    dataset_path = get_dataset_path()

    def _load_from_disk(path):
        with open(path, "rb") as f:
            return pickle.load(f)

    def _save_metadata(path, model_obj):
        metadata_path = path.replace(".pkl", "_metadata.json")
        metadata = {
            "model_type": type(model_obj).__name__,
            "features_count": len(model_obj.feature_names_)
            if hasattr(model_obj, "feature_names_")
            else 12,
            "classes": ["safe", "phishing"],
            "trained": True,
        }
        with open(metadata_path, "w") as f:
            json.dump(metadata, f, indent=2)
        return metadata

    try:
        if not model_path.exists():
            logger.warning(f"Model not found at {model_path}, training new model...")
            if not dataset_path.exists():
                logger.warning(
                    f"Dataset not found at {dataset_path}, generating synthetic data..."
                )
                from model_training.generate_dataset import generate_dataset

                dataset_path = generate_dataset()

            from model_training.train_model import train_model

            model_path_str = str(model_path)
            train_model(str(dataset_path), model_path_str)

        model = _load_from_disk(model_path)
        metadata_path = model_path.replace(".pkl", "_metadata.json")
        if os.path.exists(metadata_path):
            with open(metadata_path, "r") as f:
                metadata = json.load(f)
        else:
            metadata = _save_metadata(str(model_path), model)

        logger.info(f"Model loaded from {model_path}")

    except Exception as e:
        logger.error(f"Error loading model: {e}")
        raise

    return model


def get_model_info():
    load_model()
    if isinstance(model, dict):
        return (
            metadata
            if metadata
            else {"status": "loaded", "metrics": model.get("metrics", {})}
        )
    return metadata if metadata else {"status": "loaded"}


def reload_model():
    global model, metadata
    model = None
    metadata = None
    load_model()
    logger.info("Model reloaded")
