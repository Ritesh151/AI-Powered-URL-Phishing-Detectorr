"""
Complete Training Pipeline - Train all models (ML + DL)
"""

import sys
import subprocess
from pathlib import Path


def main():
    print("=" * 70)
    print("PHISHSHIELD AI - COMPLETE TRAINING PIPELINE")
    print("=" * 70)

    print("\n[1/4] Generating URL dataset...")
    print("-" * 50)
    try:
        from generate_dataset import generate_dataset

        generate_dataset()
        print("✓ Dataset generated successfully")
    except Exception as e:
        print(f"✗ Dataset generation failed: {e}")
        return

    print("\n[2/4] Training ML models (LightGBM, XGBoost, RF)...")
    print("-" * 50)
    try:
        from train_model import train_model

        ml_trainer = train_model()
        print(
            f"✓ ML models trained. Best: {ml_trainer.best_model} ({ml_trainer.best_score:.4f})"
        )
    except Exception as e:
        print(f"✗ ML training failed: {e}")

    print("\n[3/4] Training Deep Learning model (LSTM)...")
    print("-" * 50)
    try:
        from train_lstm import train_lstm_model

        lstm_model, lstm_acc = train_lstm_model()
        print(f"✓ LSTM model trained. Accuracy: {lstm_acc:.4f}")
    except Exception as e:
        print(f"✗ LSTM training failed: {e}")
        print("  (LSTM is optional - fallback scoring will be used)")

    print("\n[4/4] Generating accuracy report...")
    print("-" * 50)

    report = f"""
================================================================================
                    PHISHSHIELD AI - TRAINING COMPLETE
================================================================================

Models Trained:
---------------
1. ML Model (LightGBM/XGBoost/RF)
   - Best Model: {ml_trainer.best_model if "ml_trainer" in dir() else "N/A"}
   - Accuracy: {ml_trainer.best_score:.2%} if 'ml_trainer' in dir() else 'N/A'
   
2. Deep Learning (LSTM Attention)
   - Accuracy: {lstm_acc:.2%} if 'lstm_acc' in dir() else 'N/A'

Target Accuracy: 98%
-------------------
"""

    if "ml_trainer" in dir() and hasattr(ml_trainer, "best_score"):
        if ml_trainer.best_score >= 0.98:
            report += "✓ TARGET ACHIEVED!\n"
        else:
            report += f"✗ Target not achieved. Current: {ml_trainer.best_score:.2%}\n"
            report += "  Recommendations:\n"
            report += "  - Increase dataset size\n"
            report += "  - Add more feature engineering\n"
            report += "  - Tune hyperparameters\n"
    else:
        report += "⚠ ML training did not complete successfully\n"

    report += """
================================================================================
Model Files:
------------
- ML Model: backend/model/phishing_model.pkl
- DL Model: backend/model/url_lstm_model.pt
- Dataset: backend/training/dataset.csv

Next Steps:
-----------
1. Start the API: cd backend && uvicorn app.main:app --reload
2. Test the API: curl -X POST http://localhost:8000/api/v1/analyze-url \\
   -H "Content-Type: application/json" \\
   -d '{"url": "https://g00gle-login.tk/secure"}'
3. Access API docs: http://localhost:8000/docs
================================================================================
"""

    print(report)

    with open("backend/training/TRAINING_REPORT.txt", "w") as f:
        f.write(report)

    print("\nReport saved to backend/training/TRAINING_REPORT.txt")


if __name__ == "__main__":
    main()
