# Phishing URL Detector Backend

This is the backend API for the Phishing URL Detector application built with FastAPI and machine learning.

## Features

- URL phishing detection using machine learning
- RESTful API
- SQLite database for scan history
- Docker support

## Setup

1. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```

2. Train the model (optional):
   ```bash
   python model_training/train_model.py
   ```

3. Run the application:
   ```bash
   python run.py
   ```

## API Documentation

Once running, visit `http://localhost:8000/docs` for interactive API documentation.

### Endpoints

- `GET /api/health/` - Health check
- `POST /api/predict/` - Predict phishing probability for a URL
- `GET /api/history/` - Retrieve scan history
- `POST /api/history/` - Save a scan result
- `GET /api/model/info` - Get model information
- `POST /api/model/reload` - Reload the ML model

## Development

Run tests:
```bash
pytest
```

## Docker

Build and run with Docker:
```bash
docker build -t phishing-detector .
docker run -p 8000:8000 phishing-detector
```
