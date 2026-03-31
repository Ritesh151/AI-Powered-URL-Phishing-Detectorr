import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
import pickle
import json
from app.services.feature_extractor import extract_features

def main():
    # Load dataset
    df = pd.read_csv('model_training/dataset/phishing_dataset.csv')
    
    # Extract features
    X = df['url'].apply(extract_features).tolist()
    y = df['is_phishing']
    
    # Train test split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    # Train model
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    
    # Evaluate
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"Model accuracy: {accuracy:.2f}")
    
    # Save model
    with open('app/ml/phishing_model.pkl', 'wb') as f:
        pickle.dump(model, f)
    
    # Save metadata
    metadata = {
        "accuracy": accuracy,
        "model_type": "RandomForestClassifier",
        "features": ["url_length", "has_https", "dot_count", "slash_count", "has_at_symbol", "has_query_params", "domain_length", "has_suspicious_words"],
        "dataset_size": len(df),
        "test_size": len(X_test)
    }
    with open('app/ml/model_metadata.json', 'w') as f:
        json.dump(metadata, f, indent=4)

if __name__ == "__main__":
    main()
