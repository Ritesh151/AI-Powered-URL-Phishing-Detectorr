import pickle
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix
from app.services.feature_extractor import extract_features

def main():
    # Load model
    with open('app/ml/phishing_model.pkl', 'rb') as f:
        model = pickle.load(f)
    
    # Load test data
    df = pd.read_csv('model_training/dataset/phishing_dataset.csv')
    X_test = df['url'].apply(extract_features).tolist()
    y_test = df['is_phishing']
    
    # Predict
    y_pred = model.predict(X_test)
    
    # Evaluate
    print("Classification Report:")
    print(classification_report(y_test, y_pred))
    
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

if __name__ == "__main__":
    main()
