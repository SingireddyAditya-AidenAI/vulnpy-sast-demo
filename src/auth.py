import os
import bcrypt

# Read secrets from environment variables instead of hardcoding them in source.
DB_PASSWORD = os.environ.get("DB_PASSWORD")
API_KEY = os.environ.get("API_KEY")


def hash_password(password: str) -> str:
    """Hash a password using bcrypt with a per-password salt."""
    # bcrypt works with bytes
    pw = password.encode("utf-8")
    hashed = bcrypt.hashpw(pw, bcrypt.gensalt())
    return hashed.decode("utf-8")


def check(password: str, stored: str) -> bool:
    """Check a plaintext password against a bcrypt hash."""
    if stored is None:
        return False
    return bcrypt.checkpw(password.encode("utf-8"), stored.encode("utf-8"))
