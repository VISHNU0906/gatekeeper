"""Intentionally vulnerable sample app for GATEKEEPER demos.

Do NOT deploy. Every weakness here is deliberate and maps to a CWE that the
scanners (or their fixtures) flag. See README "Demo".
"""

import hashlib
import os
import sqlite3
import subprocess

import requests
from flask import Flask, request

app = Flask(__name__)

# CWE-798: hardcoded credential committed to source control.
# (gitleaks flags the secret; Semgrep flags the hardcoded-key pattern --
#  both at this line -> they MERGE on CWE-798 in dedup.)
AWS_SECRET_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLEKEYAKIAIOSFODNN7EXAMPLE"


@app.route("/user")
def get_user():
    # CWE-89: SQL injection via string-formatted query.
    user_id = request.args.get("id")
    conn = sqlite3.connect("app.db")
    query = "SELECT * FROM users WHERE id = '%s'" % user_id
    rows = conn.execute(query).fetchall()
    return {"rows": rows}


@app.route("/ping")
def ping():
    # CWE-78: OS command injection via shell=True on user input.
    host = request.args.get("host")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/fetch")
def fetch():
    # CWE-295: TLS verification disabled.
    url = request.args.get("url")
    return requests.get(url, verify=False).text


def checksum(data: bytes) -> str:
    # CWE-327: weak hash (MD5) used where integrity matters.
    return hashlib.md5(data).hexdigest()


def render(template: str):
    # CWE-95: dynamic code evaluation of untrusted input.
    return eval(template)  # noqa: S307


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
