import asyncio
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import os


LOGIN_RATE_LIMIT = int(os.getenv("LOGIN_RATE_LIMIT", "10"))
PASSWORD_RESET_RATE_LIMIT = int(os.getenv("PASSWORD_RESET_RATE_LIMIT", "5"))
LOGIN_RATE_WINDOW_SECONDS = 60
MAX_FAILED_LOGIN_ATTEMPTS = int(os.getenv("MAX_FAILED_LOGIN_ATTEMPTS", "5"))
ACCOUNT_LOCKOUT_MINUTES = int(os.getenv("ACCOUNT_LOCKOUT_MINUTES", "15"))


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    retry_after: int = 0


class InMemoryLoginRateLimiter:
    """Process-local limiter; replace the store with Redis for multi-instance use."""

    def __init__(self, max_attempts: int = LOGIN_RATE_LIMIT) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        self.max_attempts = max_attempts
        self._attempts: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def check(self, client_ip: str) -> RateLimitResult:
        now = time.monotonic()
        cutoff = now - LOGIN_RATE_WINDOW_SECONDS
        async with self._lock:
            attempts = self._attempts[client_ip]
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()

            if len(attempts) >= self.max_attempts:
                retry_after = max(1, int(attempts[0] + LOGIN_RATE_WINDOW_SECONDS - now + 0.999))
                return RateLimitResult(False, retry_after)

            attempts.append(now)
            return RateLimitResult(True)

    def clear(self) -> None:
        self._attempts.clear()


login_rate_limiter = InMemoryLoginRateLimiter()
password_reset_rate_limiter = InMemoryLoginRateLimiter(PASSWORD_RESET_RATE_LIMIT)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def lockout_deadline() -> datetime:
    return utc_now() + timedelta(minutes=ACCOUNT_LOCKOUT_MINUTES)


def failure_delay(failed_attempts: int) -> float:
    return min(0.25 * (2 ** max(0, failed_attempts - 1)), 4.0)