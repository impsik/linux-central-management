"""Per-process rate limits for authentication steps."""
from threading import Lock

from fastapi import HTTPException, Request

from ..config import settings
from .rate_limit import FixedWindowRateLimiter


# Login and MFA handlers run on worker threads. Keep initialization, checks
# and cleanup atomic without holding the lock during password or LDAP work.
_lock = Lock()


def limit_auth_attempt(request: Request, identity: str, *, mfa: bool = False) -> None:
    ip = (getattr(request.client, "host", None) or "unknown").strip()
    # Local and AD passwords share a budget. A separate MFA budget lets a
    # successful password login continue with its second factor.
    phase = "mfa" if mfa else "login"
    account_key = identity if mfa else f"{ip}:{identity.lower()}"
    with _lock:
        for scope, key, limit in (
            ("ip", ip, settings.login_ip_rate_limit_per_minute),
            ("account", account_key, settings.login_rate_limit_per_minute),
        ):
            name = f"{phase}_{scope}_limiter"
            limiter = getattr(request.app.state, name, None)
            limit = max(1, limit)
            if limiter is None or limiter.limit != limit:
                limiter = FixedWindowRateLimiter(limit=limit, window_seconds=60)
                setattr(request.app.state, name, limiter)
            limiter.cleanup()
            result = limiter.check(key)
            if not result.allowed:
                retry = result.retry_after_seconds
                raise HTTPException(
                    429, f"Too many {phase} attempts. Try again in {retry}s",
                    headers={"Retry-After": str(retry)},
                )
