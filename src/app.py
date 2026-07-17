import sqlite3
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def get_user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    # SQL injection: user input concatenated straight into the query.
    cur.execute("SELECT name, email FROM users WHERE id = '%s'" % uid)
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # Command injection: user input in a shell command with shell=True.
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/read")
def read_file():
    name = request.args.get("name")
    # Path traversal: user-controlled filename joined onto a base dir.
    with open("/var/data/" + name) as fh:
        return fh.read()


if __name__ == "__main__":
    # Debug server bound to all interfaces.
    app.run(debug=True, host="0.0.0.0")
