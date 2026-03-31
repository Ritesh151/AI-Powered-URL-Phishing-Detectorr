import uvicorn
import time
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse

from app.api.api_router import api_router
from app.api.endpoints import router
from app.database.db import init_db
from app.core.config import settings
from app.core.logging import setup_logging

logger = setup_logging("app")

start_time = time.time()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager"""
    logger.info(f"Starting Phishing URL Detector v1.0.0")
    logger.info("Initializing database...")

    try:
        init_db()
        logger.info("Database initialized")
    except Exception as e:
        logger.warning(f"Database initialization failed: {e}")

    logger.info("Initializing ML Model...")

    try:
        from app.ml.model_loader import load_model

        load_model()
        logger.info("ML Model loaded successfully")
    except Exception as e:
        logger.warning(f"Model may not be loaded: {e}")

    logger.info("=" * 50)
    logger.info("Phishing URL Detector Ready!")
    logger.info("=" * 50)

    yield

    logger.info("Application shutdown complete")


app = FastAPI(
    title="Phishing URL Detector",
    description="AI-powered phishing URL detection system",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)

app.add_middleware(GZipMiddleware, minimum_size=1000)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Add security headers to all responses"""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    """Handle unexpected exceptions"""
    logger.error(f"Unexpected error: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"error": "Internal Server Error", "code": "INTERNAL_ERROR"},
    )


app.include_router(api_router, prefix="/api")
app.include_router(router)


@app.get("/", tags=["Root"])
async def root():
    """Root endpoint"""
    return {
        "name": "Phishing URL Detector",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/api/health",
    }


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
