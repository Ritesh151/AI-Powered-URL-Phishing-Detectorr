"""
Core Module - Configuration, Logging, Caching
"""

from .config import settings, get_settings, Settings
from .cache import cache, RedisCache

try:
    from .logging import setup_logging, security_logger
except Exception:
    import logging

    logging.basicConfig(level=logging.INFO)
    setup_logging = lambda name=None: logging.getLogger(name)
    security_logger = type(
        "obj", (object,), {"logger": logging.getLogger("security")}
    )()

__all__ = [
    "settings",
    "get_settings",
    "Settings",
    "setup_logging",
    "security_logger",
    "cache",
    "RedisCache",
]
