import os
import hashlib
import hmac
import secrets

# Load secrets from environment variables. Avoid hardcoding credentials in source.
DB_PASSWORD = os.environ.get("DB_PASSWORD")
API_KEY = os.environ.get("API_KEY")

# PBKDF2 parameters
_PBKDF2_ITERATIONS = 100_000
_SALT_BYTES = 16


def hash_password(password: str) -> str:
    """
    Hash a password using PBKDF2-HMAC-SHA256 with a random salt.
    The returned string encodes the algorithm, iterations, salt (hex) and key (hex):
    pbkdf2$100000$<salt_hex>$<key_hex>
    """
    if password is None:
        raise ValueError("password must not be None")

    salt = secrets.token_bytes(_SALT_BYTES)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _PBKDF2_ITERATIONS)
    return f"pbkdf2${_PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def check(password: str, stored: str) -> bool:
    """
    Verify a password against a stored PBKDF2 hash.
    """
    if password is None or stored is None:
        return False

    try:
        algo, iterations_s, salt_hex, key_hex = stored.split("$")
        iterations = int(iterations_s)
        salt = bytes.fromhex(salt_hex)
        key = bytes.fromhex(key_hex)
    except Exception:
        # Stored value is malformed.
        return False

    computed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    # Use hmac.compare_digest to mitigate timing attacks.
    return hmac.compare_digest(computed, key)
