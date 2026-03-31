"""
AI Phishing URL Detection System - Core Configuration
"""

import os
from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    app_name: str = "Phishing URL Detector"
    version: str = "1.0.0"
    debug: bool = False

    api_host: str = "0.0.0.0"
    api_port: int = 8000
    api_key: Optional[str] = None

    database_url: str = "sqlite:///./phishing_detector.db"
    model_path: str = "app/ml/phishing_model.pkl"
    model_threshold: float = 0.5
    ml_weight: float = 0.25
    heuristic_weight: float = 0.20
    blacklist_weight: float = 0.15

    redis_host: str = "localhost"
    redis_port: int = 6379
    redis_db: int = 0
    redis_password: Optional[str] = None
    cache_ttl: int = 3600

    max_url_length: int = 2048
    allowed_origins: list = ["*"]

    log_level: str = "INFO"
    log_file: str = "logs/app.log"

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = Settings()
