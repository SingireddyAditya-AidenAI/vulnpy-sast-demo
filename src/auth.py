import os
import hashlib

# Secrets must not be hard-coded in source. Read them from environment variables.
# These environment variables should be provisioned from a secure secret store or
# runtime configuration. The values that were previously committed are
# considered compromised and MUST be rotated/revoked in the environment.
# Do not set defaults here that contain real secrets.
DB_PASSWORD = os.environ.get("DB_PASSWORD")
API_KEY = os.environ.get("API_KEY")
# Low-severity: a static session token should still be provided from the env.
SESSION_TOKEN = os.environ.get("SESSION_TOKEN")
# High-severity: symmetric encryption key must be sourced from a secret store.
ENCRYPTION_KEY = os.environ.get("ENCRYPTION_KEY")


def hash_password(password: str) -> str:
    # NOTE: this module previously used MD5. The hashing function here is kept
    # unchanged to avoid modifying behavior outside the scope of the secret
    # remediation; consider migrating to a purpose-built password hashing
    # algorithm (bcrypt/scrypt/argon2) in a follow-up change.
    return hashlib.md5(password.encode()).hexdigest()


def check(password: str, stored: str) -> bool:
    return hash_password(password) == stored
