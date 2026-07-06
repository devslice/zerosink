import os
import secrets
from unittest.mock import patch, mock_open
import pytest
import importlib

@pytest.fixture
def clean_config():
    # Make sure we can import and run the function without side effects from the global level
    import backend.config as config
    return config

def test_load_jwt_secret_from_env(clean_config):
    with patch.dict(os.environ, {"ZEROSINK_JWT_SECRET": "env_secret_123"}, clear=True):
        assert clean_config._load_or_create_jwt_secret() == "env_secret_123"

def test_load_jwt_secret_from_file(clean_config):
    with patch.dict(os.environ, {}, clear=True):
        with patch('os.makedirs') as mock_makedirs:
            with patch('os.path.exists', return_value=True):
                with patch('builtins.open', mock_open(read_data="file_secret_456")):
                    assert clean_config._load_or_create_jwt_secret() == "file_secret_456"
                    mock_makedirs.assert_called_once()

def test_create_jwt_secret_empty_file(clean_config):
    with patch.dict(os.environ, {}, clear=True):
        with patch('os.makedirs') as mock_makedirs:
            with patch('os.path.exists', return_value=True):
                # When reading, return empty. Then writing should happen.
                m = mock_open(read_data="")
                with patch('builtins.open', m):
                    with patch('secrets.token_hex', return_value="new_secret_789"):
                        assert clean_config._load_or_create_jwt_secret() == "new_secret_789"
                        mock_makedirs.assert_called_once()
                        # Should have been opened twice: once for read, once for write
                        assert m.call_count == 2
                        m().write.assert_called_once_with("new_secret_789")

def test_create_jwt_secret_no_file(clean_config):
    with patch.dict(os.environ, {}, clear=True):
        with patch('os.makedirs') as mock_makedirs:
            with patch('os.path.exists', return_value=False):
                m = mock_open()
                with patch('builtins.open', m):
                    with patch('secrets.token_hex', return_value="new_secret_abc"):
                        assert clean_config._load_or_create_jwt_secret() == "new_secret_abc"
                        mock_makedirs.assert_called_once()
                        m.assert_called_once()
                        m().write.assert_called_once_with("new_secret_abc")
