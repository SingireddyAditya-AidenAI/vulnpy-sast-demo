import os
import sqlite3
import subprocess
import re
from pathlib import Path
from flask import Flask, request, abort
from flask_wtf import CSRFProtect


app = Flask(__name__)

# Load secret key for session/CSRF from environment. If not provided, a
# non-production ephemeral key is used to avoid committing secrets to source.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", os.urandom(32))
# Enable CSRF protection for form-like endpoints. APIs that are JSON-only
# should still verify auth tokens; CSRFProtect here avoids accidental
# cross-site state-changing requests in typical Flask apps.
csrf = CSRFProtect(app)


@app.route("/user")
def get_user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    # Use a parameterized query to avoid SQL injection. We still validate
    # that the id is present and simple (digits) to avoid accidental queries.
    if not uid:
        abort(400, "missing id")
    if not uid.isdigit():
        abort(400, "invalid id")
    cur.execute("SELECT name, email FROM users WHERE id = ?", (uid,))
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # Validate host to a restricted character set (letters, digits, dash, dot)
    # to avoid shell metacharacters. Then call subprocess without shell.
    if not host:
        abort(400, "missing host")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", host):
        abort(400, "invalid host")
    try:
        out = subprocess.check_output(["ping", "-c", "1", host], stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as e:
        # Return a 502-like response for failed pings
        abort(502, f"ping failed: {e.output.decode(errors='ignore')}")
    return out


@app.route("/read")
def read_file():
    name = request.args.get("name")
    # Prevent path traversal by resolving and ensuring the target is within
    # the base directory.
    if not name:
        abort(400, "missing name")
    base = Path("/var/data").resolve()
    target = (base / name).resolve()
    try:
        # Ensure target is inside base and is a file
        if not str(target).startswith(str(base) + os.sep) and target != base:
            abort(403, "access denied")
        if not target.is_file():
            abort(404, "not found")
        return target.read_text()
    except (OSError, RuntimeError):
        abort(500, "failed to read file")


if __name__ == "__main__":
    # In production, do not enable debug and avoid binding to all interfaces.
    # Allow overriding for local development via environment variables.
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    app.run(debug=debug_mode, host=host)
