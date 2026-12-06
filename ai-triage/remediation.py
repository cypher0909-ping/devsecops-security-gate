import json
import re
from http.client import HTTPException
from urllib.request import Request, urlopen

from jsonschema import Draft7Validator

DEFAULT_MODEL = "gemini-3.5-flash-lite"
MAX_FINDINGS = 12
LOCAL_FIX = {
    "secret": "Revoke or rotate the credential, remove it from source, and rescan.",
    "vulnerability": "Check the vendor advisory, upgrade to a fixed release, and rescan.",
    "iac": "Review the failed Terraform check, restrict the affected resource, and rerun Checkov.",
    "sast": "Review the flagged code, correct the insecure operation, and rerun Semgrep.",
}
URGENCY = {"critical": "immediate", "high": "soon", "medium": "planned",
           "low": "planned", "info": "planned"}
ADVICE_SCHEMA = {
    "type": "array",
    "items": {
        "type": "object", "required": ["index", "urgency", "guidance"],
        "additionalProperties": False,
        "properties": {
            "index": {"type": "integer", "minimum": 0},
            "urgency": {"enum": ["immediate", "soon", "planned"]},
            "guidance": {"type": "string", "minLength": 1, "maxLength": 1200},
        },
    },
}
INSTRUCTIONS = (
    "You assist developers reviewing security scanner results. Return a JSON array "
    "with one object per input index and exactly these fields: index (integer), "
    "urgency (immediate, soon, or planned), guidance (short plain text). "
    "Consider severity and potential exposure. Explain the fix and a verification step. "
    "Where reachability or exposure is unknown, say what the developer should check. "
    "Do not invent package versions or environment details."
)


def request_advice(findings, key, model):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}", model):
        raise ValueError("invalid model name")
    items = []
    for index, finding in enumerate(findings):
        item = {"index": index, "scanner": finding["scanner"], "category": finding["category"],
                "severity": finding["effective_severity"]}
        # Public check identifiers give context without sending paths, code or free text.
        if re.fullmatch(r"(?:CVE-[0-9]{4}-[0-9]{4,10}|CKV2?_AWS_[0-9]{1,5})", finding["rule_id"]):
            item["check"] = finding["rule_id"]
        items.append(item)
    payload = {
        "systemInstruction": {"parts": [{"text": INSTRUCTIONS}]},
        "contents": [{"role": "user", "parts": [{"text": json.dumps(items)}]}],
        "generationConfig": {"responseMimeType": "application/json"},
    }
    request = Request(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        data=json.dumps(payload).encode("utf-8"),
        # Pass API key via header rather than URL query parameters to prevent accidental logging.
        headers={"Content-Type": "application/json", "x-goog-api-key": key},
    )
    with urlopen(request, timeout=10) as response:
        body = response.read(262145)
    if len(body) > 262144:
        raise ValueError("oversized response")
    candidate = json.loads(body)["candidates"][0]
    if candidate["finishReason"] != "STOP":
        raise ValueError("incomplete response")
    parts = candidate["content"]["parts"]
    answer = json.loads("".join(part["text"] for part in parts if not part.get("thought")))
    if not Draft7Validator(ADVICE_SCHEMA).is_valid(answer):
        raise ValueError("invalid advice")
    if (len(answer) != len(items) or
            {entry["index"] for entry in answer} != set(range(len(items))) or
            any(type(entry["index"]) is not int or not entry["guidance"].strip() for entry in answer)):
        raise ValueError("invalid recommendation index or text")
    return answer


def advise(findings, key, model=DEFAULT_MODEL):
    """Return advisory fields only. Each index identifies a row in the gate report."""
    rows = []
    for index, finding in enumerate(findings):
        scanner_fix = finding.get("remediation")
        rows.append({
            "index": index, "finding_id": finding["id"],
            "urgency": URGENCY[finding["effective_severity"]],
            "guidance": scanner_fix or LOCAL_FIX[finding["category"]],
            "source": "scanner" if scanner_fix else "local",
        })
    result = {"status": "offline", "recommendations": rows}
    if not key or not rows:
        return result
    try:
        advice = request_advice(findings[:MAX_FINDINGS], key, model)
    except (OSError, HTTPException, ValueError, LookupError, TypeError, AttributeError, RecursionError):
        # Network and provider failures are advisory. Never include a response body or key in logs.
        result["status"] = "fallback"
        return result
    for entry in advice:
        rows[entry["index"]].update(urgency=entry["urgency"], guidance=entry["guidance"], source="gemini")
    result.update(status="gemini", model=model)
    return result