from datetime import datetime, timedelta, timezone
import hashlib
import secrets
import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.models.models import User

ALGORITHM = "HS256"
PASSWORD_RESET_PURPOSE = "password_reset"
PASSWORD_RESET_EXPIRE_MINUTES = 15

# Tells FastAPI where the frontend sends login requests (for Swagger UI and dependency injection)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

import asyncio

def _hash_sync(password: str) -> str:
    salt = bcrypt.gensalt()
    hashed_bytes = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed_bytes.decode('utf-8')

def _verify_sync(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(
        plain_password.encode('utf-8'), 
        hashed_password.encode('utf-8')
    )

async def get_password_hash(password: str) -> str:
    """Non-blocking async password hashing via worker thread."""
    return await asyncio.to_thread(_hash_sync, password)

async def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Non-blocking async password verification via worker thread."""
    return await asyncio.to_thread(_verify_sync, plain_password, hashed_password)

# Synchronous aliases for backwards compatibility
get_password_hash_sync = _hash_sync
verify_password_sync = _verify_sync

def create_access_token(data: dict, expires_delta: timedelta = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta if expires_delta else timedelta(days=7))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=ALGORITHM)

def password_fingerprint(hashed_password: str) -> str:
    """Returns a short fingerprint of the current password hash to invalidate reset tokens after use."""
    return hashlib.sha256(hashed_password.encode("utf-8")).hexdigest()[:16]

def create_password_reset_token(user_id: int, hashed_password: str, expires_delta: timedelta | None = None) -> str:
    """Creates a short-lived, single-use JWT scoped exclusively to password resets."""
    expire = datetime.now(timezone.utc) + (
        expires_delta if expires_delta else timedelta(minutes=PASSWORD_RESET_EXPIRE_MINUTES)
    )
    payload = {
        "sub": str(user_id),
        "purpose": PASSWORD_RESET_PURPOSE,
        "pwd_fp": password_fingerprint(hashed_password),
        "exp": expire,
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=ALGORITHM)

def verify_password_reset_token(token: str) -> tuple[int, str] | None:
    """Validates a password reset JWT and returns (user_id, pwd_fp) or None if invalid/expired."""
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("purpose") != PASSWORD_RESET_PURPOSE:
            return None
        user_id = payload.get("sub")
        pwd_fp = payload.get("pwd_fp")
        if not user_id or not pwd_fp:
            return None
        return int(user_id), str(pwd_fp)
    except (jwt.InvalidTokenError, ValueError, TypeError):
        return None

def is_password_fingerprint_valid(hashed_password: str, expected_fp: str) -> bool:
    """Constant-time check that the user's password hash hasn't changed since token issuance."""
    return secrets.compare_digest(password_fingerprint(hashed_password), expected_fp)

async def get_current_user(
    token: str = Depends(oauth2_scheme), 
    db: AsyncSession = Depends(get_db)
) -> User:
    """Decodes the JWT token and fetches the logged-in user from the database."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        # Decode using the SECRET_KEY from your settings
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[ALGORITHM])
        # Reject scoped tokens (e.g. password reset tokens) from authenticating API sessions
        if payload.get("purpose") is not None:
            raise credentials_exception
        user_id = payload.get("sub")
        if user_id is None:
            raise credentials_exception
    except jwt.InvalidTokenError:
        raise credentials_exception
    except Exception:
        raise credentials_exception
        
    # Fetch user from database using the ID inside the token
    user = await db.get(User, int(user_id))
    if user is None:
        raise credentials_exception
        
    return user