# AI Powered Phishing URL Detection System

## Overview

This is a comprehensive full-stack web application designed to detect phishing URLs using advanced machine learning techniques. The system provides real-time URL analysis, classifies URLs as safe or phishing, and offers detailed security reports with confidence scores. Built with a modern cybersecurity-themed interface, it serves as a powerful tool for protecting against online threats.

## Features

### 🔍 Advanced URL Analysis
- Real-time phishing detection using machine learning
- Comprehensive feature extraction from URLs
- Confidence scoring for predictions
- Detailed security analysis reports

### 🎨 Modern Cyber Interface
- Dark cyber theme with neon accents
- Glassmorphism UI components
- Smooth animations and transitions
- Responsive design for all devices

### 📊 Data Visualization
- Interactive charts showing threat statistics
- Scan history with filtering capabilities
- Model performance metrics
- Feature importance analysis

### 🔧 Technical Capabilities
- RESTful API with FastAPI
- SQLite database for scan history
- Modular architecture for easy maintenance
- Comprehensive test coverage

## Tech Stack

### Frontend
- **React 18** - Modern JavaScript library
- **Vite** - Fast build tool and dev server
- **TailwindCSS** - Utility-first CSS framework
- **Framer Motion** - Animation library
- **React Router** - Client-side routing
- **Axios** - HTTP client for API calls
- **Chart.js** - Data visualization
- **React Icons** - Icon library

### Backend
- **Python 3.11+** - Programming language
- **FastAPI** - Modern web framework
- **Scikit-learn** - Machine learning library
- **SQLAlchemy** - ORM for database operations
- **Pydantic** - Data validation
- **SQLite** - Lightweight database
- **Joblib** - Model serialization

## Installation

### Prerequisites
- Node.js 18 or higher
- Python 3.11 or higher
- pip package manager

### Backend Setup

1. Navigate to the backend directory:
```bash
cd backend
```

2. Install Python dependencies:
```bash
pip install -r requirements.txt
```

3. (Optional) Train the ML model:
```bash
python model_training/train_model.py
```

4. Start the FastAPI server:
```bash
python run.py
```

The backend will be available at `http://localhost:8000`

### Frontend Setup

1. Navigate to the frontend directory:
```bash
cd frontend
```

2. Install Node.js dependencies:
```bash
npm install
```

3. Start the development server:
```bash
npm run dev
```

The frontend will be available at `http://localhost:5173`

## Usage

1. **Start the Backend**: Ensure the FastAPI server is running
2. **Start the Frontend**: Launch the React development server
3. **Access the Application**: Open `http://localhost:5173` in your browser
4. **Scan URLs**: Enter any URL in the scanner to analyze
5. **View Results**: See detailed analysis with confidence scores
6. **Check History**: Review previous scans in the history section

## API Documentation

### Base URL
```
http://localhost:8000/api
```

### Endpoints

#### POST /predict
Analyzes a URL for phishing characteristics.

**Request Body:**
```json
{
  "url": "https://example.com"
}
```

**Response:**
```json
{
  "prediction": "safe",
  "confidence": 0.95,
  "features": {
    "url_length": 54,
    "num_dots": 3,
    "https": true,
    "has_ip": false,
    "num_subdomains": 1,
    "special_chars_count": 2,
    "suspicious_keywords": 0
  }
}
```

#### GET /history
Retrieves the scan history.

**Response:**
```json
[
  {
    "url": "https://example.com",
    "prediction": "safe",
    "confidence": 0.88,
    "timestamp": "2024-03-10T10:30:00Z"
  }
]
```

#### GET /health
Health check endpoint.

**Response:**
```json
{
  "status": "ok"
}
```

#### GET /model-info
Returns information about the ML model.

**Response:**
```json
{
  "model": "RandomForestClassifier",
  "accuracy": "96%",
  "dataset": "Phishing Websites Dataset",
  "features": ["url_length", "https", "dots", "subdomains", "ip", "special_chars", "keywords"]
}
```

## Project Structure

### Frontend Structure
```
frontend/
├── src/
│   ├── assets/
│   │   ├── images/
│   │   └── icons/
│   ├── components/
│   │   ├── common/
│   │   │   ├── Navbar.jsx
│   │   │   ├── Footer.jsx
│   │   │   ├── Loader.jsx
│   │   │   ├── CyberCard.jsx
│   │   │   └── PageWrapper.jsx
│   │   ├── scanner/
│   │   │   ├── UrlScanner.jsx
│   │   │   ├── ScanButton.jsx
│   │   │   ├── ScanAnimation.jsx
│   │   │   └── UrlInput.jsx
│   │   ├── results/
│   │   │   ├── ResultCard.jsx
│   │   │   ├── RiskIndicator.jsx
│   │   │   ├── ConfidenceBar.jsx
│   │   │   └── FeatureTable.jsx
│   │   ├── charts/
│   │   │   ├── ThreatChart.jsx
│   │   │   └── ScanStatsChart.jsx
│   │   └── history/
│   │       ├── HistoryTable.jsx
│   │       ├── HistoryRow.jsx
│   │       └── HistoryFilters.jsx
│   ├── pages/
│   │   ├── Home.jsx
│   │   ├── Scanner.jsx
│   │   ├── Result.jsx
│   │   ├── History.jsx
│   │   ├── ModelInfo.jsx
│   │   └── About.jsx
│   ├── layouts/
│   │   └── MainLayout.jsx
│   ├── routes/
│   │   └── AppRoutes.jsx
│   ├── services/
│   │   ├── api.js
│   │   ├── scanService.js
│   │   └── historyService.js
│   ├── hooks/
│   │   ├── useScan.js
│   │   └── useHistory.js
│   ├── context/
│   │   └── ScanContext.jsx
│   ├── utils/
│   │   ├── validators.js
│   │   ├── constants.js
│   │   └── helpers.js
│   └── styles/
│       ├── global.css
│       └── cyberTheme.css
├── package.json
├── vite.config.js
├── tailwind.config.js
├── postcss.config.js
└── index.html
```

### Backend Structure
```
backend/
├── app/
│   ├── main.py
│   ├── core/
│   │   ├── config.py
│   │   └── logger.py
│   ├── api/
│   │   ├── api_router.py
│   │   └── routes/
│   │       ├── health_routes.py
│   │       ├── predict_routes.py
│   │       ├── history_routes.py
│   │       └── model_routes.py
│   ├── services/
│   │   ├── prediction_service.py
│   │   ├── feature_extractor.py
│   │   └── history_service.py
│   ├── ml/
│   │   ├── model_loader.py
│   │   ├── phishing_model.pkl
│   │   └── model_metadata.json
│   ├── schemas/
│   │   ├── predict_schema.py
│   │   └── history_schema.py
│   ├── database/
│   │   ├── db.py
│   │   ├── models.py
│   │   └── crud.py
│   ├── utils/
│   │   ├── url_utils.py
│   │   ├── validators.py
│   │   └── constants.py
│   └── tests/
│       ├── test_predict.py
│       └── test_features.py
├── model_training/
│   ├── dataset/
│   │   └── phishing_dataset.csv
│   ├── train_model.py
│   ├── evaluate_model.py
│   └── feature_engineering.py
├── requirements.txt
├── run.py
├── .env
└── README.md
```

## Machine Learning Pipeline

### Feature Extraction
The system extracts the following features from URLs:
- URL length
- Number of dots
- HTTPS presence
- Number of subdomains
- IP address presence
- Special characters count
- Suspicious keywords detection

### Model Training
1. Load phishing dataset
2. Extract features from URLs
3. Split data into training and testing sets
4. Train RandomForestClassifier
5. Evaluate model performance
6. Save trained model

### Prediction Process
1. Receive URL from API
2. Validate URL format
3. Extract features
4. Load trained model
5. Make prediction
6. Calculate confidence score
7. Store result in database
8. Return API response

## Development

### Running Tests
```bash
# Backend tests
cd backend
pytest

# Frontend tests (if implemented)
cd frontend
npm test
```

### Building for Production
```bash
# Frontend
cd frontend
npm run build

# Backend (using Docker)
cd backend
docker build -t phishing-detector .
docker run -p 8000:8000 phishing-detector
```

## Security Features

- Input validation and sanitization
- CORS protection
- Rate limiting capabilities
- Secure API key management
- Error handling without information leakage

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- Built with modern web technologies
- Machine learning powered by scikit-learn
- UI inspired by cybersecurity dashboards
- Dataset sourced from public phishing detection research

## Support

For questions or issues, please open an issue on GitHub or contact the development team.
