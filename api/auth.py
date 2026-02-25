"""
User Authentication Module

Provides JWT-based authentication for the OpenSandbox API.
Supports user registration, login, and token-based access control.
"""

import hashlib
import hmac
import json
import os
import time
from typing import Optional

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

# Configuration
SECRET_KEY = os.environ.get("AUTH_SECRET_KEY", "opensandbox-change-me-in-production")
TOKEN_EXPIRY = int(os.environ.get("AUTH_TOKEN_EXPIRY", "86400"))  # 24 hours
AUTH_ENABLED = os.environ.get("AUTH_ENABLED", "false").lower() == "true"

security = HTTPBearer(auto_error=False)

# In-memory user store (backed by PostgreSQL in production)
_users: dict[str, dict] = {}


class UserCreate(BaseModel):
    username: str
    password: str
    role: str = "analyst"


class UserLogin(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = TOKEN_EXPIRY
    username: str
    role: str


def _hash_password(password: str, salt: str = "") -> str:
    """Hash a password with PBKDF2."""
    if not salt:
        salt = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000)
    return f"{salt}:{dk.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    """Verify password against stored hash."""
    salt, _ = stored.split(":", 1)
    return hmac.compare_digest(_hash_password(password, salt), stored)


def _create_token(username: str, role: str) -> str:
    """Create a simple HMAC-signed JWT-like token."""
    payload = {
        "sub": username,
        "role": role,
        "iat": int(time.time()),
        "exp": int(time.time()) + TOKEN_EXPIRY,
    }
    payload_b64 = json.dumps(payload, separators=(",", ":"))
    signature = hmac.new(SECRET_KEY.encode(), payload_b64.encode(), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{signature}"


def _verify_token(token: str) -> Optional[dict]:
    """Verify and decode a token."""
    try:
        parts = token.rsplit(".", 1)
        if len(parts) != 2:
            return None
        payload_str, signature = parts
        expected_sig = hmac.new(SECRET_KEY.encode(), payload_str.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected_sig):
            return None
        payload = json.loads(payload_str)
        if payload.get("exp", 0) < time.time():
            return None
        return payload
    except Exception:
        return None


def register_user(user: UserCreate) -> dict:
    """Register a new user."""
    if user.username in _users:
        raise HTTPException(status_code=409, detail="Username already exists")
    if len(user.username) < 3:
        raise HTTPException(status_code=400, detail="Username must be at least 3 characters")
    if len(user.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")

    _users[user.username] = {
        "username": user.username,
        "password_hash": _hash_password(user.password),
        "role": user.role,
        "created_at": int(time.time()),
    }
    return {"username": user.username, "role": user.role}


def login_user(creds: UserLogin) -> TokenResponse:
    """Authenticate user and return a token."""
    user = _users.get(creds.username)
    if not user or not _verify_password(creds.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = _create_token(user["username"], user["role"])
    return TokenResponse(
        access_token=token,
        username=user["username"],
        role=user["role"],
    )


async def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> Optional[dict]:
    """Dependency to get the current authenticated user.

    When AUTH_ENABLED is False, returns None (all requests allowed).
    When AUTH_ENABLED is True, validates the bearer token.
    """
    if not AUTH_ENABLED:
        return None

    if not credentials:
        raise HTTPException(status_code=401, detail="Authentication required")

    payload = _verify_token(credentials.credentials)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    return {"username": payload["sub"], "role": payload["role"]}


def require_role(required_role: str):
    """Dependency factory for role-based access control."""
    async def check_role(user: Optional[dict] = Depends(get_current_user)):
        if not AUTH_ENABLED:
            return None
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required")
        role_hierarchy = {"admin": 3, "analyst": 2, "viewer": 1}
        if role_hierarchy.get(user["role"], 0) < role_hierarchy.get(required_role, 0):
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user
    return check_role


# Create default admin user
def init_default_user():
    """Create default admin user if no users exist."""
    if not _users:
        default_pass = os.environ.get("ADMIN_PASSWORD", "admin")
        _users["admin"] = {
            "username": "admin",
            "password_hash": _hash_password(default_pass),
            "role": "admin",
            "created_at": int(time.time()),
        }
