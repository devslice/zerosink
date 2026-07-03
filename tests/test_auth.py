import pytest

from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from backend.auth import (
    hash_password,
    verify_password,
    create_access_token,
    create_temp_token,
    verify_token,
    get_current_user
)

def test_hash_password():
    password = "mysecretpassword"
    hashed = hash_password(password)

    assert hashed != password
    assert isinstance(hashed, str)
    assert hashed.startswith("$2b$") or hashed.startswith("$2a$")

def test_verify_password_correct():
    password = "mysecretpassword"
    hashed = hash_password(password)

    assert verify_password(password, hashed) is True

def test_verify_password_incorrect():
    password = "mysecretpassword"
    wrong_password = "wrongpassword"
    hashed = hash_password(password)

    assert verify_password(wrong_password, hashed) is False

def test_verify_password_invalid_hash():
    password = "mysecretpassword"
    invalid_hash = "not_a_bcrypt_hash"

    # verify_password catches exceptions internally and returns False
    assert verify_password(password, invalid_hash) is False

def test_create_access_token():
    data = {"sub": "admin"}
    token = create_access_token(data)

    assert isinstance(token, str)

    payload = verify_token(token)
    assert payload is not None
    assert payload["sub"] == "admin"
    assert payload["type"] == "access"
    assert "exp" in payload

def test_create_temp_token():
    data = {"sub": "admin"}
    token = create_temp_token(data)

    assert isinstance(token, str)

    payload = verify_token(token)
    assert payload is not None
    assert payload["sub"] == "admin"
    assert payload["type"] == "2fa_temp"
    assert "exp" in payload

def test_verify_token_invalid():
    invalid_token = "not.a.valid.jwt"

    assert verify_token(invalid_token) is None

@pytest.mark.asyncio
async def test_get_current_user_valid():
    token = create_access_token({"sub": "admin"})
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)

    payload = await get_current_user(credentials)

    assert payload is not None
    assert payload["sub"] == "admin"
    assert payload["type"] == "access"

@pytest.mark.asyncio
async def test_get_current_user_invalid():
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials="invalid_token")

    with pytest.raises(HTTPException) as exc_info:
        await get_current_user(credentials)

    assert exc_info.value.status_code == 401
    assert exc_info.value.detail == "Invalid or expired authentication token"

@pytest.mark.asyncio
async def test_get_current_user_temp_token():
    token = create_temp_token({"sub": "admin"})
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)

    with pytest.raises(HTTPException) as exc_info:
        await get_current_user(credentials)

    assert exc_info.value.status_code == 401
    assert exc_info.value.detail == "Invalid or expired authentication token"
