import hashlib
import os
import secrets

# Read secrets from the environment. Do NOT keep production secrets in source.
# If not provided, these values will be empty which prevents accidental
# usage of a real credential shipped in code.
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
API_KEY = os.environ.get("API_KEY", "")


def hash_password(password: str) -> str:
    # Use PBKDF2-HMAC with a per-password salt and sufficient iterations.
    # Stored format: salt$hexhash
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return f"{salt}${dk.hex()}"


def check(password: str, stored: str) -> bool:
    try:
        salt, hexhash = stored.split("$", 1)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return dk.hex() == hexhash
