#!/bin/bash

echo "=============================================="
echo "   AI Phishing URL Detector - Project Run"
echo "=============================================="

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR"

show_menu() {
    echo ""
    echo "Choose an option:"
    echo "  1) Run with Docker Compose (Recommended)"
    echo "  2) Run Backend + Frontend separately"
    echo "  3) Run Backend only"
    echo "  4) Run Frontend only"
    echo "  5) Train ML Model"
    echo "  0) Exit"
    echo ""
    read -p "Enter option [0-5]: " option
}

run_docker() {
    echo ""
    echo "[Docker] Starting services with Docker Compose..."
    docker-compose up -d
    echo ""
    echo "=============================================="
    echo "Services started:"
    echo "  - API:       http://localhost:8000"
    echo "  - API Docs:  http://localhost:8000/docs"
    echo "  - Redis:     localhost:6379"
    echo "  - Prometheus: http://localhost:9090"
    echo "=============================================="
}

run_separate() {
    echo ""
    echo "[Backend] Starting FastAPI server..."
    cd "$PROJECT_DIR/backend"
    mkdir -p model logs cache training

    if [ -d "myenv" ]; then
        source myenv/bin/activate
        PYTHON_CMD=python
    elif command -v python3 &> /dev/null; then
        PYTHON_CMD=python3
    else
        PYTHON_CMD=python
    fi

    if [ -f "requirements.txt" ]; then
        $PYTHON_CMD -m pip install -r requirements.txt -q 2>/dev/null
    fi

    nohup $PYTHON_CMD -m uvicorn app.main:app --host 0.0.0.0 --port 8000 > /tmp/phishshield_api.log 2>&1 &
    BACKEND_PID=$!
    echo "Backend started with PID: $BACKEND_PID"

    echo ""
    echo "[Frontend] Starting React dev server..."
    cd "$PROJECT_DIR/frontend"
    if [ ! -f "package.json" ]; then
        echo "Error: package.json not found"
        return
    fi

    if command -v npm &> /dev/null; then
        npm install -q 2>/dev/null
        nohup npm run dev > /tmp/phishshield_frontend.log 2>&1 &
        FRONTEND_PID=$!
        echo "Frontend started with PID: $FRONTEND_PID"
    elif command -v yarn &> /dev/null; then
        yarn install -q 2>/dev/null
        nohup yarn dev > /tmp/phishshield_frontend.log 2>&1 &
        FRONTEND_PID=$!
        echo "Frontend started with PID: $FRONTEND_PID"
    else
        echo "Error: npm or yarn not found"
        return
    fi

    echo ""
    echo "=============================================="
    echo "Running:"
    echo "  - API:       http://localhost:8000"
    echo "  - Frontend:  http://localhost:5173"
    echo ""
    echo "To stop: kill $BACKEND_PID $FRONTEND_PID"
    echo "=============================================="
}

run_backend_only() {
    echo ""
    echo "[Backend] Starting FastAPI server..."
    cd "$PROJECT_DIR/backend"
    mkdir -p model logs cache training

    if [ -d "myenv" ]; then
        source myenv/bin/activate
    elif command -v python3 &> /dev/null; then
        PYTHON_CMD=python3
    else
        PYTHON_CMD=python
    fi

    $PYTHON_CMD -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
}

run_frontend_only() {
    echo ""
    echo "[Frontend] Starting React dev server..."
    cd "$PROJECT_DIR/frontend"

    if command -v npm &> /dev/null; then
        npm install -q 2>/dev/null
        npm run dev
    elif command -v yarn &> /dev/null; then
        yarn install -q 2>/dev/null
        yarn dev
    else
        echo "Error: npm or yarn not found"
    fi
}

train_model() {
    echo ""
    echo "[Training] Generating dataset and training model..."
    cd "$PROJECT_DIR/backend"
    mkdir -p model training

    if [ -d "myenv" ]; then
        source myenv/bin/activate
    fi

    cd training

    if command -v python3 &> /dev/null; then
        PYTHON_CMD=python3
    else
        PYTHON_CMD=python
    fi

    $PYTHON_CMD generate_dataset.py
    $PYTHON_CMD train_model.py
    echo ""
    echo "Model trained and saved to backend/model/"
}

while true; do
    show_menu
    case $option in
        1) run_docker ;;
        2) run_separate ;;
        3) run_backend_only ;;
        4) run_frontend_only ;;
        5) train_model ;;
        0) echo "Exiting."; exit 0 ;;
        *) echo "Invalid option" ;;
    esac
done