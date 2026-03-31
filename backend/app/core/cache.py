"""
Cache Manager - In-memory fallback with optional Redis support
"""

import json
import hashlib
from typing import Optional, Dict, Any
from datetime import datetime, timedelta

from .config import settings

try:
    from redis.asyncio import Redis

    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False


class InMemoryCache:
    """In-memory cache fallback when Redis is unavailable"""

    def __init__(self):
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._hits = 0
        self._misses = 0

    def get(self, url: str) -> Optional[dict]:
        key = self._hash_key(url)
        if key in self._cache:
            entry = self._cache[key]
            if datetime.now() < entry["expires"]:
                self._hits += 1
                return entry["data"]
            else:
                del self._cache[key]
        self._misses += 1
        return None

    def set(self, url: str, result: dict, ttl: int = 3600) -> bool:
        key = self._hash_key(url)
        self._cache[key] = {
            "data": result,
            "expires": datetime.now() + timedelta(seconds=ttl),
        }
        return True

    def delete(self, url: str) -> bool:
        key = self._hash_key(url)
        if key in self._cache:
            del self._cache[key]
        return True

    def clear_all(self) -> bool:
        self._cache.clear()
        return True

    def _hash_key(self, url: str) -> str:
        return hashlib.sha256(url.encode()).hexdigest()

    @property
    def is_connected(self) -> bool:
        return True

    @property
    def hit_rate(self) -> float:
        total = self._hits + self._misses
        return self._hits / total if total > 0 else 0.0


class RedisCache:
    """Async Redis cache with in-memory fallback"""

    def __init__(self):
        self._redis_client = None
        self._use_memory = not REDIS_AVAILABLE
        self._memory_cache = InMemoryCache() if not REDIS_AVAILABLE else None

    async def connect(self) -> bool:
        if self._use_memory:
            print("Redis not available, using in-memory cache")
            return True

        try:
            self._redis_client = Redis(
                host=settings.redis_host,
                port=settings.redis_port,
                db=settings.redis_db,
                password=settings.redis_password,
                decode_responses=True,
                socket_connect_timeout=5,
                socket_timeout=5,
            )
            await self._redis_client.ping()
            print("Redis connection established")
            return True
        except Exception as e:
            print(f"Redis connection failed: {e}. Using in-memory cache.")
            self._use_memory = True
            self._memory_cache = InMemoryCache()
            return True

    async def disconnect(self):
        if self._redis_client:
            await self._redis_client.close()

    def _hash_key(self, url: str) -> str:
        return f"phish_scan:{hashlib.sha256(url.encode()).hexdigest()}"

    async def get(self, url: str) -> Optional[dict]:
        if self._use_memory:
            return self._memory_cache.get(url)

        try:
            key = self._hash_key(url)
            data = await self._redis_client.get(key)
            if data:
                return json.loads(data)
            return None
        except Exception:
            return self._memory_cache.get(url)

    async def set(self, url: str, result: dict, ttl: Optional[int] = None) -> bool:
        ttl = ttl or settings.cache_ttl

        if self._use_memory:
            return self._memory_cache.set(url, result, ttl)

        try:
            key = self._hash_key(url)
            await self._redis_client.setex(key, ttl, json.dumps(result))
            return True
        except Exception:
            return self._memory_cache.set(url, result, ttl)

    async def delete(self, url: str) -> bool:
        if self._use_memory:
            return self._memory_cache.delete(url)

        try:
            key = self._hash_key(url)
            await self._redis_client.delete(key)
            return True
        except Exception:
            return self._memory_cache.delete(url)

    async def clear_all(self) -> bool:
        if self._use_memory:
            return self._memory_cache.clear_all()

        try:
            keys = await self._redis_client.keys("phish_scan:*")
            if keys:
                await self._redis_client.delete(*keys)
            return True
        except Exception:
            return self._memory_cache.clear_all()

    @property
    def is_connected(self) -> bool:
        return True


cache = RedisCache()
