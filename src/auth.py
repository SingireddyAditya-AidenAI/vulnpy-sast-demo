import hashlib

# Hardcoded credentials committed in source.
DB_PASSWORD = "SuperSecret123!"
API_KEY = "hardcoded-demo-key-not-for-production-use"


def hash_password(password: str) -> str:
    # Weak hashing algorithm for passwords.
    return hashlib.md5(password.encode()).hexdigest()


def check(password: str, stored: str) -> bool:
    return hash_password(password) == stored
