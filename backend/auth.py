import secrets
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.config import JWT_ALGORITHM, JWT_EXPIRATION_MINUTES, JWT_SECRET

security_scheme = HTTPBearer()

# Sliding-window brute-force rate limiter (IP / username -> list of failure timestamps)
AUTH_WINDOW_SECONDS = 60
AUTH_MAX_FAILURES = 8
_auth_failures: dict[str, list[float]] = defaultdict(list)

# Track consumed / failed 2FA temporary tokens (jti -> {"failures": int, "consumed": bool, "exp": float})
_temp_token_state: dict[str, dict] = {}
TEMP_TOKEN_MAX_ATTEMPTS = 5


def _prune_temp_tokens(now: float):
    expired = [jti for jti, st in _temp_token_state.items() if now > st["exp"]]
    for jti in expired:
        _temp_token_state.pop(jti, None)


def check_auth_rate_limit(client_key: str):
    """Raise HTTP 429 if client_key exceeded max failed authentication attempts within the window."""
    now = time.time()
    cutoff = now - AUTH_WINDOW_SECONDS
    recent = [ts for ts in _auth_failures.get(client_key, []) if ts > cutoff]
    if recent:
        _auth_failures[client_key] = recent
    else:
        _auth_failures.pop(client_key, None)

    if len(recent) >= AUTH_MAX_FAILURES:
        retry_after = max(1, int(AUTH_WINDOW_SECONDS - (now - recent[0])))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed authentication attempts. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )


def record_auth_failure(client_key: str):
    """Record a failed login or 2FA attempt for rate-limiting."""
    now = time.time()
    cutoff = now - AUTH_WINDOW_SECONDS
    recent = [ts for ts in _auth_failures.get(client_key, []) if ts > cutoff]
    recent.append(now)
    _auth_failures[client_key] = recent


def clear_auth_failures(client_key: str):
    """Clear recorded failures on successful authentication."""
    _auth_failures.pop(client_key, None)


def hash_password(password: str) -> str:
    """Hash a cleartext password using bcrypt."""
    pwd_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(pwd_bytes, salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a cleartext password against a bcrypt hash."""
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def create_access_token(data: dict) -> str:
    """Generate a stateless JWT token with expiration."""
    to_encode = data.copy()
    to_encode.update({"type": "access"})
    expire = datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRATION_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, JWT_SECRET, algorithm=JWT_ALGORITHM)


def create_temp_token(data: dict) -> str:
    """Generate a short-lived, attempt-bounded temporary token for 2FA/setup validation."""
    now = time.time()
    _prune_temp_tokens(now)
    jti = secrets.token_hex(16)
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=5)
    to_encode.update({"type": "2fa_temp", "jti": jti, "exp": expire})
    _temp_token_state[jti] = {"failures": 0, "consumed": False, "exp": now + 300}
    return jwt.encode(to_encode, JWT_SECRET, algorithm=JWT_ALGORITHM)


def verify_temp_token_usable(payload: dict) -> bool:
    """Check that a decoded 2fa_temp payload has not been consumed or exhausted."""
    if not payload or payload.get("type") != "2fa_temp":
        return False
    jti = payload.get("jti")
    if not jti:
        return True  # Backwards compatibility for legacy tokens without jti
    st = _temp_token_state.get(jti)
    if st is None:
        return True
    return not st["consumed"] and st["failures"] < TEMP_TOKEN_MAX_ATTEMPTS


def record_temp_token_failure(payload: dict):
    """Increment failure count on a 2fa_temp token, invalidating it after TEMP_TOKEN_MAX_ATTEMPTS."""
    jti = payload.get("jti") if payload else None
    if jti and jti in _temp_token_state:
        _temp_token_state[jti]["failures"] += 1


def consume_temp_token(payload: dict):
    """Mark a 2fa_temp token as consumed so it cannot be replayed."""
    jti = payload.get("jti") if payload else None
    if jti:
        _temp_token_state[jti] = {"failures": 0, "consumed": True, "exp": time.time() + 300}


def verify_token(token: str) -> dict:
    """Decode and verify a JWT token."""
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        return None


async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security_scheme)):
    """FastAPI dependency to protect endpoints using Bearer JWT authentication."""
    token = credentials.credentials
    payload = verify_token(token)
    if payload is None or payload.get("type") == "2fa_temp":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return payload
