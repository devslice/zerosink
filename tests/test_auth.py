import pytest
from backend.auth import verify_password, hash_password

def test_verify_password_valid():
    """Test verify_password with a valid password and hash."""
    password = "secure_password123"
    hashed = hash_password(password)
    assert verify_password(password, hashed) is True

def test_verify_password_invalid():
    """Test verify_password with an invalid password."""
    password = "secure_password123"
    hashed = hash_password(password)
    assert verify_password("wrong_password", hashed) is False

def test_verify_password_invalid_hash():
    """Test verify_password with an invalid hash format (triggers the except block)."""
    assert verify_password("secure_password123", "not_a_valid_bcrypt_hash") is False

def test_verify_password_none_hash():
    """Test verify_password with None as hash.
    Since verify_password catches generic Exception, it should return False
    rather than raise an exception.
    """
    assert verify_password("secure_password123", None) is False
