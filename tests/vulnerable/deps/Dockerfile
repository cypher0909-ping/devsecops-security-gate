# INTENTIONALLY VULNERABLE — test fixture for the Trivy (image) scanner.
# Old base image with known OS-package CVEs, and it runs as root.
FROM python:3.4-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

# VULN: no non-root USER; container runs as root.
CMD ["python", "vuln_app.py"]
