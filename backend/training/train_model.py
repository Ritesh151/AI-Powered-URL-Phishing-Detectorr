"""
Model Training Pipeline - Train and evaluate ML models for phishing detection
"""

import os
import sys
import pickle
import json
import time
from pathlib import Path
from typing import Dict, Tuple
import warnings

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split, cross_val_score, StratifiedKFold
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
)
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")

BASE_DIR = Path(__file__).parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.utils.feature_extractor import FEATURE_NAMES, extract_features


class ModelTrainer:
    """Train and evaluate ML models for phishing detection"""

    def __init__(self):
        self.best_model = None
        self.best_score = 0
        self.feature_names = FEATURE_NAMES
        self.scaler = StandardScaler()

    def load_data(self, data_path: str) -> Tuple[np.ndarray, np.ndarray]:
        """Load and prepare data"""
        print(f"Loading data from {data_path}...")

        df = pd.read_csv(data_path)
        print(f"Dataset size: {len(df)} samples")

        X = []
        y = df["label"].values

        print(f"Extracting features from {len(df)} URLs...")

        for i, url in enumerate(df["url"]):
            features = extract_features(str(url))
            X.append(features)

            if (i + 1) % 5000 == 0:
                print(f"  Processed {i + 1}/{len(df)} URLs")

        X = np.array(X)
        print(f"Data loaded: {X.shape[0]} samples, {X.shape[1]} features")

        return X, y

    def train_model(
        self, X_train: np.ndarray, y_train: np.ndarray
    ) -> RandomForestClassifier:
        """Train RandomForest model"""
        print("\n" + "=" * 60)
        print("TRAINING RANDOMFOREST MODEL")
        print("=" * 60)

        model = RandomForestClassifier(
            n_estimators=200,
            max_depth=15,
            min_samples_split=5,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1,
            class_weight="balanced",
        )

        print("Training...")
        start_time = time.time()
        model.fit(X_train, y_train)
        train_time = time.time() - start_time

        print(f"  Training completed in {train_time:.2f}s")
        self.best_model = model

        return model

    def evaluate(self, model, X_test: np.ndarray, y_test: np.ndarray) -> Dict:
        """Evaluate trained model"""
        print("\n" + "=" * 60)
        print("MODEL EVALUATION")
        print("=" * 60)

        y_pred = model.predict(X_test)
        y_proba = model.predict_proba(X_test)[:, 1]

        metrics = {
            "accuracy": float(accuracy_score(y_test, y_pred)),
            "precision": float(precision_score(y_test, y_pred, zero_division=0)),
            "recall": float(recall_score(y_test, y_pred, zero_division=0)),
            "f1": float(f1_score(y_test, y_pred, zero_division=0)),
            "roc_auc": float(roc_auc_score(y_test, y_proba)),
        }

        print(f"  Accuracy:  {metrics['accuracy']:.4f}")
        print(f"  Precision: {metrics['precision']:.4f}")
        print(f"  Recall:    {metrics['recall']:.4f}")
        print(f"  F1 Score: {metrics['f1']:.4f}")
        print(f"  ROC AUC:   {metrics['roc_auc']:.4f}")

        cm = confusion_matrix(y_test, y_pred)
        print(f"  Confusion Matrix:")
        print(f"    TN={cm[0][0]:5d}  FP={cm[0][1]:5d}")
        print(f"    FN={cm[1][0]:5d}  TP={cm[1][1]:5d}")

        self.best_score = metrics["accuracy"]
        return metrics

    def cross_validate(self, X: np.ndarray, y: np.ndarray, cv: int = 5) -> Dict:
        """Perform cross-validation"""
        print("\n" + "=" * 60)
        print("CROSS-VALIDATION")
        print("=" * 60)

        cv_model = RandomForestClassifier(
            n_estimators=100,
            max_depth=12,
            random_state=42,
            n_jobs=-1,
            class_weight="balanced",
        )

        scores = cross_val_score(
            cv_model, X, y, cv=StratifiedKFold(n_splits=cv), scoring="accuracy"
        )

        print(f"  CV Scores: {scores}")
        print(f"  Mean: {scores.mean():.4f} (+/- {scores.std() * 2:.4f})")

        return {"scores": scores.tolist(), "mean": scores.mean(), "std": scores.std()}

    def save_model(self, output_path: str, metrics: Dict):
        """Save the trained model"""
        print("\n" + "=" * 60)
        print("SAVING MODEL")
        print("=" * 60)

        Path(output_path).parent.mkdir(parents=True, exist_ok=True)

        model_data = {
            "model": self.best_model,
            "scaler": self.scaler,
            "feature_names": self.feature_names,
            "metrics": metrics,
            "training_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

        with open(output_path, "wb") as f:
            pickle.dump(model_data, f)

        print(f"Model saved to {output_path}")

        metadata = {
            "model_type": "RandomForestClassifier",
            "features_count": len(self.feature_names),
            "accuracy": metrics["accuracy"],
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "f1": metrics["f1"],
            "classes": ["safe", "phishing"],
            "training_time": model_data["training_time"],
        }

        metadata_path = output_path.replace(".pkl", "_metadata.json")
        with open(metadata_path, "w") as f:
            json.dump(metadata, f, indent=2)

        print(f"Metadata saved to {metadata_path}")

    def print_summary(self):
        """Print training summary"""
        print("\n" + "=" * 60)
        print("TRAINING SUMMARY")
        print("=" * 60)
        print(f"Best accuracy: {self.best_score:.4f}")

        if self.best_score >= 0.90:
            print("\n✓ TARGET ACCURACY (90%) ACHIEVED!")
        else:
            print(
                f"\n✗ Target accuracy (90%) NOT achieved. Current: {self.best_score:.4f}"
            )


def train_model(
    data_path: str = "backend/training/dataset.csv",
    output_path: str = "backend/app/ml/phishing_model.pkl",
):
    """Main training function"""
    trainer = ModelTrainer()

    if not os.path.exists(data_path):
        print(f"Dataset not found at {data_path}")
        print("Generating synthetic dataset...")
        from training.generate_dataset import generate_dataset

        generate_dataset()

    X, y = trainer.load_data(data_path)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    X_train_scaled = trainer.scaler.fit_transform(X_train)
    X_test_scaled = trainer.scaler.transform(X_test)

    trainer.train_model(X_train_scaled, y_train)

    metrics = trainer.evaluate(trainer.best_model, X_test_scaled, y_test)

    trainer.cross_validate(X, y, cv=5)

    trainer.save_model(output_path, metrics)

    trainer.print_summary()

    return trainer


def main():
    """Entry point for training"""
    data_path = str(BASE_DIR / "training" / "dataset" / "phishing_dataset.csv")
    output_path = str(BASE_DIR / "app" / "ml" / "phishing_model.pkl")

    if not os.path.exists(data_path):
        print(f"Dataset not found at {data_path}, generating...")
        from training.generate_dataset import generate_dataset

        generate_dataset(data_path.replace("phishing_dataset.csv", "dataset.csv"))
        data_path = data_path.replace("phishing_dataset.csv", "dataset.csv")

    train_model(data_path, output_path)


if __name__ == "__main__":
    main()
