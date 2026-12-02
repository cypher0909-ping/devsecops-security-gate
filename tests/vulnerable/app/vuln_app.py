"""
INTENTIONALLY VULNERABLE — test fixture for the Semgrep (SAST) scanner.
Do NOT deploy. Every function below contains a deliberate security flaw so the
scanner has something concrete to detect.
"""

import hashlib
import os
import pickle
import subprocess

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    # VULN: OS command injection — user input flows into a shell.
    host = request.args.get("host", "")
    return os.system("ping -c 1 " + host)


@app.route("/run")
def run():
    # VULN: subprocess with shell=True and untrusted input.
    cmd = request.args.get("cmd", "")
    return subprocess.check_output(cmd, shell=True)


@app.route("/calc")
def calc():
    # VULN: eval on user input — arbitrary code execution.
    expr = request.args.get("expr", "0")
    return str(eval(expr))


@app.route("/load")
def load():
    # VULN: insecure deserialization.
    data = request.args.get("data", "")
    return str(pickle.loads(bytes.fromhex(data)))


@app.route("/config")
def config():
    # VULN: yaml.load without SafeLoader allows arbitrary object construction.
    return str(yaml.load(request.args.get("cfg", ""), Loader=yaml.Loader))


def hash_password(pw):
    # VULN: weak hashing algorithm for passwords.
    return hashlib.md5(pw.encode()).hexdigest()


if __name__ == "__main__":
    # VULN: debug mode exposes the Werkzeug console in production.
    app.run(host="0.0.0.0", port=8080, debug=True)
