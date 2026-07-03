import os
import sqlite3
import pytest
import bcrypt
import backend.database
from backend.database import get_db_connection, hash_password, init_db
from backend.config import DEFAULT_ADMIN_USER, DEFAULT_ADMIN_PASSWORD

@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    """Provides a temporary database path and patches DB_PATH."""
    db_file = tmp_path / "test.db"
    monkeypatch.setattr(backend.database, "DB_PATH", str(db_file))
    return str(db_file)

def test_get_db_connection(temp_db):
    """Test that get_db_connection sets up SQLite properly with pragmas."""
    # Ensure directory exists as get_db_connection expects it if it exists or creates the file
    # get_db_connection doesn't create directories, init_db does.
    # But sqlite3.connect will just create the file in the existing tmp_path.
    conn = get_db_connection()
    assert isinstance(conn, sqlite3.Connection)

    # Check pragmas
    cursor = conn.cursor()
    cursor.execute("PRAGMA journal_mode;")
    journal_mode = cursor.fetchone()[0]
    assert journal_mode.lower() == "wal"

    cursor.execute("PRAGMA synchronous;")
    synchronous = cursor.fetchone()[0]
    # synchronous=NORMAL is typically 1 in SQLite
    assert synchronous in (1, "1", "NORMAL", "normal")

    cursor.execute("PRAGMA foreign_keys;")
    foreign_keys = cursor.fetchone()[0]
    assert foreign_keys == 1

    conn.close()

def test_hash_password():
    """Test that hash_password generates a valid bcrypt hash."""
    password = "mysecretpassword"
    hashed = hash_password(password)

    assert isinstance(hashed, str)
    assert hashed != password
    assert hashed.startswith("$2b$") or hashed.startswith("$2a$")

    # Verify the hash matches the original password
    assert bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def test_init_db_creates_tables_and_seeds(temp_db):
    """Test that init_db creates all required tables and seeds data."""
    init_db()

    conn = get_db_connection()
    cursor = conn.cursor()

    # Check that expected tables exist
    expected_tables = {
        "groups", "clients", "adlists", "custom_rules", "compiled_blocks",
        "query_logs", "users", "settings", "local_dns_records", "dhcp_leases",
        "downtime_schedules", "group_app_blocks"
    }
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
    tables = {row["name"] for row in cursor.fetchall()}

    for expected in expected_tables:
        assert expected in tables

    # Check default group seeded
    cursor.execute("SELECT name FROM groups WHERE id = 1")
    group = cursor.fetchone()
    assert group is not None
    assert group["name"] == "Default"

    # Check default user seeded
    cursor.execute("SELECT username, password_hash FROM users WHERE username = ?", (DEFAULT_ADMIN_USER,))
    user = cursor.fetchone()
    assert user is not None
    assert bcrypt.checkpw(DEFAULT_ADMIN_PASSWORD.encode('utf-8'), user["password_hash"].encode('utf-8'))

    # Check settings initial_setup_completed
    cursor.execute("SELECT value FROM settings WHERE key = 'initial_setup_completed'")
    setup_completed = cursor.fetchone()
    assert setup_completed is not None
    assert setup_completed["value"] == '0'

    # Check default adlists seeded
    cursor.execute("SELECT name, url FROM adlists WHERE group_id = 1")
    adlists = cursor.fetchall()
    assert len(adlists) == 2
    names = {row["name"] for row in adlists}
    assert "StevenBlack Base Unified" in names
    assert "AdGuard DNS Filter" in names

    conn.close()

def test_init_db_migrations(temp_db):
    """Test that init_db successfully applies migrations for older schemas."""
    conn = sqlite3.connect(temp_db)
    cursor = conn.cursor()

    # Create older version of tables without newer columns
    cursor.execute("""
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL
    );
    """)

    cursor.execute("""
    CREATE TABLE custom_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        group_id INTEGER NOT NULL,
        domain TEXT NOT NULL,
        type TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        UNIQUE(group_id, domain, type)
    );
    """)
    conn.commit()
    conn.close()

    # Run init_db which should apply migrations
    init_db()

    conn = get_db_connection()
    cursor = conn.cursor()

    # Check if 'totp_secret' and 'totp_enabled' columns were added to 'users'
    cursor.execute("PRAGMA table_info(users);")
    user_columns = {row["name"] for row in cursor.fetchall()}
    assert "totp_secret" in user_columns
    assert "totp_enabled" in user_columns

    # Check if 'is_regex' column was added to 'custom_rules'
    cursor.execute("PRAGMA table_info(custom_rules);")
    rules_columns = {row["name"] for row in cursor.fetchall()}
    assert "is_regex" in rules_columns

    conn.close()

def test_init_db_upgrade_scenario(temp_db):
    """Test the setting 'initial_setup_completed' logic when users already exist."""
    conn = sqlite3.connect(temp_db)
    cursor = conn.cursor()
    # Create users table with a user
    cursor.execute("""
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        totp_secret TEXT,
        totp_enabled INTEGER NOT NULL DEFAULT 0
    );
    """)
    cursor.execute("""
    CREATE TABLE settings (
        key TEXT PRIMARY KEY,
        value TEXT
    );
    """)
    cursor.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", ("existing_user", "hash"))
    conn.commit()
    conn.close()

    # Running init_db should see existing user and NOT seed default user,
    # and should set initial_setup_completed to 1.
    init_db()

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT value FROM settings WHERE key = 'initial_setup_completed'")
    setup = cursor.fetchone()
    assert setup is not None
    assert setup["value"] == '1'

    cursor.execute("SELECT COUNT(*) as count FROM users")
    count = cursor.fetchone()["count"]
    # Should still only be 1 user (the one we inserted)
    assert count == 1

    conn.close()
