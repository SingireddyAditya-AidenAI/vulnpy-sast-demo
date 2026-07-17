import hashlib

# Hardcoded credentials committed in source.
DB_PASSWORD = "SuperSecret123!"
API_KEY = "hardcoded-demo-key-not-for-production-use"
# Low-severity: a static session token committed in source.
SESSION_TOKEN = "static-session-token-not-for-prod-9f8e7d6c5b4a"
# High-severity: a symmetric encryption key hardcoded in source.
ENCRYPTION_KEY = "0123456789abcdef0123456789abcdef"


def hash_password(password: str) -> str:
    # Weak hashing algorithm for passwords.
    return hashlib.md5(password.encode()).hexdigest()


def check(password: str, stored: str) -> bool:
    return hash_password(password) == stored
