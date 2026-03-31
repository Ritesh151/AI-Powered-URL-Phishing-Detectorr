"""
Logging Configuration - Structured Logging for Security Events
"""

import logging
import sys
from pathlib import Path
from logging.handlers import RotatingFileHandler
from typing import Optional
from datetime import datetime

from .config import settings


class SecurityFormatter(logging.Formatter):
    """Custom formatter with security-focused output"""

    def __init__(self):
        super().__init__(
            fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

    def format(self, record):
        record.iso_timestamp = datetime.utcnow().isoformat()
        return super().format(record)


def setup_logging(name: Optional[str] = None) -> logging.Logger:
    """Configure logging for the application"""

    logger = logging.getLogger(name or settings.app_name)
    logger.setLevel(getattr(logging, settings.log_level.upper()))

    if logger.handlers:
        return logger

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(SecurityFormatter())

    log_dir = Path(settings.log_file).parent
    log_dir.mkdir(parents=True, exist_ok=True)

    file_handler = RotatingFileHandler(
        settings.log_file,
        maxBytes=10_000_000,  # 10MB
        backupCount=5,
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(SecurityFormatter())

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)

    return logger


class SecurityLogger:
    """Specialized logger for security events"""

    def __init__(self, logger_name: str = "security"):
        self.logger = setup_logging(logger_name)

    def log_scan_request(self, url: str, ip: str, user_agent: str):
        self.logger.info(
            f"SCAN_REQUEST | url={url[:100]} | ip={ip} | ua={user_agent[:50]}"
        )

    def log_threat_detected(self, url: str, threat_type: str, risk_score: float):
        self.logger.warning(
            f"THREAT_DETECTED | url={url[:100]} | type={threat_type} | risk={risk_score:.2f}"
        )

    def log_rate_limit_exceeded(self, ip: str, endpoint: str):
        self.logger.warning(f"RATE_LIMIT_EXCEEDED | ip={ip} | endpoint={endpoint}")

    def log_malformed_request(self, ip: str, reason: str):
        self.logger.warning(f"MALFORMED_REQUEST | ip={ip} | reason={reason}")

    def log_api_access(self, api_key: str, endpoint: str, success: bool):
        level = "INFO" if success else "WARNING"
        getattr(self.logger, level.lower())(
            f"API_ACCESS | key={api_key[:8]}*** | endpoint={endpoint} | success={success}"
        )


security_logger = SecurityLogger()
