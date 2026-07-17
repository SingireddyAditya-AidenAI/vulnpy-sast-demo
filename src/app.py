import sqlite3
import subprocess
import re
import os
from flask import Flask, request, abort

app = Flask(__name__)


@app.route("/user")
def get_user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    # Use a parameterized query to avoid SQL injection.
    cur.execute("SELECT name, email FROM users WHERE id = ?", (uid,))
    rows = cur.fetchall()
    conn.close()
    return str(rows)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    if not host:
        abort(400, "missing host parameter")
    # Validate host to contain only safe characters (letters, digits, dot, hyphen)
    if not re.match(r"^[A-Za-z0-9.-]+$", host):
        abort(400, "invalid host")
    # Avoid invoking a shell; pass arguments as a list.
    try:
        out = subprocess.check_output(["ping", "-c", "1", host], stderr=subprocess.STDOUT)
        return out.decode(errors="replace")
    except subprocess.CalledProcessError as e:
        return e.output.decode(errors="replace"), 500


@app.route("/read")
def read_file():
    name = request.args.get("name")
    if not name:
        abort(400, "missing name parameter")
    base_dir = os.path.realpath("/var/data")
    requested_path = os.path.realpath(os.path.join(base_dir, name))
    # Ensure the requested file is inside the base directory to prevent path traversal.
    if not requested_path.startswith(base_dir + os.sep):
        abort(403, "access denied")
    try:
        with open(requested_path, "r", encoding="utf-8") as fh:
            return fh.read()
    except FileNotFoundError:
        abort(404, "file not found")


if __name__ == "__main__":
    # Bind to loopback and disable debug by default for safety.
    app.run(debug=False, host=os.environ.get("APP_HOST", "127.0.0.1"))
