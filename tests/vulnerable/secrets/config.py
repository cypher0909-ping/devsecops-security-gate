"""
INTENTIONALLY VULNERABLE — test fixture for the Gitleaks (secret) scanner.
These are FAKE, non-functional credentials used only to prove detection.
This file maps to demo Test 2: "Hardcoded fake AWS key -> BLOCK".
"""

# VULN: hardcoded AWS access key id + secret.
# These are FAKE and non-functional, but deliberately NOT the AWS docs
# "AKIA...EXAMPLE" key — Gitleaks allowlists the EXAMPLE key, so using it would
# make the demo silently pass. A realistic-looking fake is what gets detected.
AWS_ACCESS_KEY_ID = "AKIAZX7QN3PLK9FJ2MWD"
AWS_SECRET_ACCESS_KEY = "bQp3hV8kLmR2tY6nW1xZ4cF7jD9sA0gEuH2iK3oP"

# VULN: hardcoded database connection string with inline password.
DATABASE_URL = "postgres://admin:SuperSecret123@db.internal:5432/prod"

# VULN: hardcoded third-party API token.
SLACK_TOKEN = "xoxb-123456789012-1234567890123-aBcDeFgHiJkLmNoPqRsTuVwX"
