import os
import re
import sqlite3
import subprocess
import secrets
from flask import Flask, request, abort

app = Flask(__name__)
# Configure a secret key for session signing and CSRF protection.
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))

# Determine debug mode early so we can make safe decisions about optional
# security features during startup. In production, APP_DEBUG must be false.
debug_mode = os.environ.get("APP_DEBUG", "False").lower() in ("1", "true", "yes")
# Explicitly configure CSRF enforcement: enabled by default in production
# and can be disabled only in development. This prevents accidental
# suppression of CSRF protection in production environments.
app.config['WTF_CSRF_ENABLED'] = not debug_mode

# Enable CSRF protection if flask_wtf is available. This protects forms and
# state-changing endpoints from cross-site request forgery attacks. In
# production we require flask-wtf to be present so CSRF cannot be silently
# disabled; during development (APP_DEBUG) we allow running without it but
# emit a warning.
try:
    from flask_wtf import CSRFProtect

    csrf = CSRFProtect(app)
except ImportError:
    # Missing flask_wtf: allow only in development. In production, fail fast so
    # that the deployment can't run without CSRF protection.
    if debug_mode:
        import warnings

        warnings.warn(
            "flask_wtf is not installed; CSRF protection is disabled in development."
        )
    else:
        raise RuntimeError(
            "flask-wtf is required in production to enable CSRF protection. "
            "Install flask-wtf or set APP_DEBUG=true for development."
        )


@app.route("/user")
def get_user():
    uid = request.args.get("id")
    if not uid:
        abort(400, "missing id parameter")

    # Ensure the id is an integer to prevent SQL injection and type errors.
    try:
        uid_int = int(uid)
    except ValueError:
        abort(400, "id must be an integer")

    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    # Use a parameterized query to avoid SQL injection.
    cur.execute("SELECT name, email FROM users WHERE id = ?", (uid_int,))
    row = cur.fetchone()
    return str(row)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    if not host:
        abort(400, "missing host parameter")

    # Validate host to allow only safe characters (alphanumeric, dot, dash).
    if not re.match(r"^[A-Za-z0-9.\-]+$", host):
        abort(400, "invalid host parameter")

    # Avoid shell=True and pass args as a list to prevent command injection.
    try:
        output = subprocess.check_output(["ping", "-c", "1", host], stderr=subprocess.STDOUT, timeout=5)
    except subprocess.CalledProcessError as e:
        # Return the command output (may contain useful error info).
        return e.output.decode(errors="replace"), 500
    except subprocess.TimeoutExpired:
        abort(504, "ping timed out")

    return output.decode(errors="replace")


@app.route("/read")
def read_file():
    name = request.args.get("name")
    if not name:
        abort(400, "missing name parameter")

    base_dir = os.path.realpath("/var/data")
    requested_path = os.path.realpath(os.path.join(base_dir, name))

    # Ensure the requested path is inside the base directory to prevent traversal.
    if not requested_path.startswith(base_dir + os.sep) and requested_path != base_dir:
        abort(403, "access to the requested file is forbidden")

    try:
        with open(requested_path, "r") as fh:
            return fh.read()
    except FileNotFoundError:
        abort(404, "file not found")


if __name__ == "__main__":
    # Bind to localhost and disable debug by default for safety in production.
    # Enable debug only via the APP_DEBUG environment variable in development.
    debug_mode = os.environ.get("APP_DEBUG", "False").lower() in ("1", "true", "yes")
    host = os.environ.get("APP_HOST", "127.0.0.1")
    app.run(debug=debug_mode, host=host)
