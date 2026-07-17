import hashlib
import os
from typing import Final

# Secrets must not be hard-coded. Read them from environment variables at runtime.
# Accessor functions are provided to fail fast with a clear error if a required
# secret is not available. This forces callers to ensure secrets are provisioned
# via environment or a secret manager in deployment.

def _require_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        # Fail early with a clear message so missing secrets are obvious.
        raise RuntimeError(f"Required environment variable '{name}' is not set")
    return value


def get_db_password() -> str:
    """Return the database password from the environment (DB_PASSWORD).

    Raises RuntimeError if the variable is not set.
    """
    return _require_env("DB_PASSWORD")


def get_api_key() -> str:
    """Return the API key from the environment (API_KEY).

    Raises RuntimeError if the variable is not set.
    """
    return _require_env("API_KEY")


def get_session_token() -> str:
    """Return the session token from the environment (SESSION_TOKEN).

    Raises RuntimeError if the variable is not set.
    """
    return _require_env("SESSION_TOKEN")


def get_encryption_key() -> str:
    """Return the symmetric encryption key from the environment (ENCRYPTION_KEY).

    Raises RuntimeError if the variable is not set.
    """
    return _require_env("ENCRYPTION_KEY")


def hash_password(password: str) -> str:
    # Use SHA-256 instead of MD5 for a stronger one-way hash. Note: for
    # production password storage prefer a salted slow hash (bcrypt/argon2).
    return hashlib.sha256(password.encode()).hexdigest()


def check(password: str, stored: str) -> bool:
    return hash_password(password) == stored
