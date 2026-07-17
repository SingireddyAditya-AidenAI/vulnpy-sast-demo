import hashlib
import os

# Credentials and secrets must not be committed to source.
# Load sensitive values from environment variables or a secrets manager.
# These variables default to None if not provided; they MUST be set in
# the deployment environment and rotated if previously committed to
# version control since committed values are considered leaked.
DB_PASSWORD = os.environ.get("DB_PASSWORD")
API_KEY = os.environ.get("API_KEY")
# Low-severity: a static session token committed in source — do not use.
SESSION_TOKEN = os.environ.get("SESSION_TOKEN")
# High-severity: a symmetric encryption key must come from a secure store.
ENCRYPTION_KEY = os.environ.get("ENCRYPTION_KEY")


def hash_password(password: str) -> str:
    # Weak hashing algorithm for passwords.
    return hashlib.md5(password.encode()).hexdigest()


def check(password: str, stored: str) -> bool:
    return hash_password(password) == stored
