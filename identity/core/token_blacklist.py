import time
from typing import Protocol

from redis import Redis

from core.config import settings
 

class TokenBlacklist(Protocol):
    def revoke(self, jti: str, expires_at: int) -> None: ...
    def is_revoked(self, jti: str) -> bool: ...


class RedisTokenBlacklist:
    """Stocke les jti revoques dans Redis avec un TTL = duree de vie restante du token."""

    PREFIX = "revoked:"

    def __init__(self, client: Redis):
        self.client = client

    def revoke(self, jti: str, expires_at: int) -> None:
        ttl = max(int(expires_at - time.time()), 1)
        self.client.setex(f"{self.PREFIX}{jti}", ttl, "1")

    def is_revoked(self, jti: str) -> bool:
        return bool(self.client.exists(f"{self.PREFIX}{jti}"))


class InMemoryTokenBlacklist:
    """Implementation en memoire (tests / dev sans Redis)."""

    def __init__(self):
        self._revoked: dict[str, int] = {}

    def revoke(self, jti: str, expires_at: int) -> None:
        self._revoked[jti] = expires_at

    def is_revoked(self, jti: str) -> bool:
        expires_at = self._revoked.get(jti)
        return expires_at is not None and expires_at > time.time()


_redis_blacklist: RedisTokenBlacklist | None = None


def get_token_blacklist() -> TokenBlacklist:
    """Dependance FastAPI (surchargeable dans les tests)."""
    global _redis_blacklist
    if _redis_blacklist is None:
        client = Redis(host=settings.REDIS_HOST, port=settings.REDIS_PORT, db=settings.REDIS_DB)
        _redis_blacklist = RedisTokenBlacklist(client)
    return _redis_blacklist

#gerer tentative de connexion a redis avec retry et backoff