"""
CLEAN counterpart of the vulnerable app fixture. Secure patterns throughout —
the SAST scanner should report nothing here. Used for the "clean deployment"
demo scenario.
"""

import hashlib
import ipaddress
import shlex
import subprocess

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    # SAFE: validate input as an IP, pass args as a list, no shell.
    host = request.args.get("host", "")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "invalid host", 400
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True)
    return result.stdout


@app.route("/config")
def config():
    # SAFE: SafeLoader only constructs basic types.
    return str(yaml.safe_load(request.args.get("cfg", "")))


def hash_password(pw, salt):
    # SAFE: strong, salted key-derivation function.
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000).hex()


if __name__ == "__main__":
    # SAFE: debug disabled.
    app.run(host="0.0.0.0", port=8080, debug=False)
