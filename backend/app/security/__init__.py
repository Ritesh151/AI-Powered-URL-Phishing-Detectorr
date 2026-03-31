"""
Security Layer - Input Validation, Rate Limiting, API Key Auth
"""

import re
import time
from typing import Optional, Tuple
from collections import defaultdict
from functools import wraps

from fastapi import Request, HTTPException, status
from fastapi.security import APIKeyHeader


class RateLimiter:
    """In-memory rate limiter with sliding window"""

    def __init__(self, max_requests: int = 100, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window = window_seconds
        self._requests: dict = defaultdict(list)

    def is_allowed(self, key: str) -> Tuple[bool, int]:
        """Check if request is allowed, returns (allowed, remaining)"""
        now = time.time()
        window_start = now - self.window

        self._requests[key] = [
            req_time for req_time in self._requests[key] if req_time > window_start
        ]

        if len(self._requests[key]) >= self.max_requests:
            return False, 0

        self._requests[key].append(now)
        remaining = self.max_requests - len(self._requests[key])
        return True, remaining

    def get_reset_time(self, key: str) -> int:
        """Get seconds until rate limit resets"""
        if not self._requests[key]:
            return 0
        oldest = min(self._requests[key])
        return int(self.window - (time.time() - oldest))


rate_limiter = RateLimiter(max_requests=100, window_seconds=60)


class URLValidator:
    """Strict URL validation for security"""

    SUSPICIOUS_PATTERNS = [
        r"javascript:",
        r"data:",
        r"vbscript:",
        r"<script",
        r"on\w+\s*=",
    ]

    DANGEROUS_TLDS = {
        ".tk",
        ".ml",
        ".ga",
        ".cf",
        ".gq",
        ".xyz",
        ".top",
        ".work",
        ".click",
        ".link",
    }

    MAX_LENGTH = 2048

    @classmethod
    def validate(cls, url: str) -> Tuple[bool, str]:
        """Validate URL with strict security rules"""
        if not url:
            return False, "URL is required"

        if len(url) > cls.MAX_LENGTH:
            return False, f"URL exceeds maximum length of {cls.MAX_LENGTH}"

        url_lower = url.lower().strip()

        for pattern in cls.SUSPICIOUS_PATTERNS:
            if re.search(pattern, url_lower, re.IGNORECASE):
                return False, f"Suspicious pattern detected: {pattern}"

        try:
            from urllib.parse import urlparse

            parsed = urlparse(url)

            if not parsed.scheme:
                return False, "URL must include a scheme (http:// or https://)"

            if parsed.scheme not in ("http", "https"):
                return False, f"Invalid scheme: {parsed.scheme}"

            if not parsed.netloc:
                return False, "URL must include a valid domain"

            if len(parsed.netloc) > 253:
                return False, "Domain name too long"

        except Exception as e:
            return False, f"Invalid URL format: {str(e)}"

        return True, "Valid"

    @classmethod
    def sanitize(cls, url: str) -> str:
        """Sanitize URL by removing dangerous characters"""
        url = url.strip()
        url = re.sub(r"[\r\n\t]", "", url)
        url = re.sub(r"\s+", "", url)
        return url


def get_client_ip(request: Request) -> str:
    """Extract client IP from request, handling proxies"""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        return real_ip
    if request.client:
        return request.client.host
    return "unknown"


def rate_limit_check(endpoint: str = "general"):
    """Decorator for rate limiting endpoints"""

    def decorator(func):
        @wraps(func)
        async def wrapper(request: Request, *args, **kwargs):
            ip = get_client_ip(request)
            allowed, remaining = rate_limiter.is_allowed(ip)
            if not allowed:
                reset_time = rate_limiter.get_reset_time(ip)
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail={"error": "Rate limit exceeded", "retry_after": reset_time},
                    headers={"Retry-After": str(reset_time)},
                )
            return await func(request, *args, **kwargs)

        return wrapper

    return decorator


def validate_url_input(url: str) -> Tuple[bool, str, str]:
    """Full validation pipeline for URL input"""
    sanitized = URLValidator.sanitize(url)
    is_valid, message = URLValidator.validate(sanitized)
    if not is_valid:
        return False, "", message
    return True, sanitized, ""
