@echo off
REM PhishShield AI - Windows Quick Start

echo ==============================================
echo PhishShield AI - Quick Start
echo ==============================================

cd /d "%~dp0"

echo.
echo [1/4] Creating directories...
if not exist "backend\model" mkdir backend\model
if not exist "backend\logs" mkdir backend\logs
if not exist "backend\cache" mkdir backend\cache
if not exist "backend\training" mkdir backend\training
echo Directory structure created

echo.
echo [2/4] Installing Python dependencies...
cd backend
pip install -r requirements.txt --quiet
if errorlevel 1 (
    echo Failed to install dependencies
    exit /b 1
)
echo Dependencies installed

echo.
echo [3/4] Generating dataset and training models...
cd training
python generate_dataset.py
python train_model.py
echo Models trained

echo.
echo [4/4] Starting PhishShield API...
cd ..
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

echo.
echo ==============================================
echo PhishShield AI is ready!
echo API: http://localhost:8000
echo Docs: http://localhost:8000/docs
echo ==============================================
