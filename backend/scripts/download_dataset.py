import requests
import os

def download_dataset(url: str = "https://example.com/phishing_dataset.csv"):
    """Download phishing dataset from a given URL."""
    try:
        response = requests.get(url)
        response.raise_for_status()
        
        os.makedirs('model_training/dataset', exist_ok=True)
        with open('model_training/dataset/phishing_dataset.csv', 'wb') as f:
            f.write(response.content)
        
        print("Dataset downloaded successfully")
    except Exception as e:
        print(f"Error downloading dataset: {e}")

if __name__ == "__main__":
    download_dataset()
