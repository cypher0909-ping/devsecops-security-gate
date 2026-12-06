import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "reports" / "samples"
sys.path.insert(0, str(ROOT / "scanners" / "common"))
from normalize import build_report


def sample(name):
    return json.loads((SAMPLES / f"consolidated.{name}.json").read_text(encoding="utf-8"))


class GateCLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.report = self.folder / "scan.json"
        self.output = self.folder / "gate.json"
        self.vulnerable = sample("vulnerable")["findings"]

    def invoke(self, *options):
        return subprocess.run(
            [sys.executable, str(ROOT / "policy-engine/main.py"), str(self.report),
             "--output", str(self.output), *options],
            cwd=self.folder, capture_output=True, text=True,
            env={**os.environ, "GEMINI_API_KEY": ""},
        )

    def run_gate(self, report, code, *options):
        self.report.write_text(json.dumps(report), encoding="utf-8")
        result = self.invoke(*options)
        self.assertEqual(result.returncode, code, result.stderr)
        return json.loads(self.output.read_text(encoding="utf-8"))

    def test_clean_vulnerable_fixed(self):
        clean = sample("clean")
        for report, code, blocked in [(clean, 0, 0), (sample("vulnerable"), 1, 18), (clean, 0, 0)]:
            with self.subTest(code=code):
                result = self.run_gate(report, code)
                self.assertEqual(result["decision"], ["PASS", "BLOCK"][code])
                self.assertEqual(result["counts"]["block"], blocked)
                self.assertEqual(result["counts"]["warn"], len(report["findings"]) - blocked)
                self.assertEqual(result["pipeline"], report["pipeline"])
                self.assertEqual(result["triage"]["status"], "offline")

    def test_all_severity_levels_in_isolation(self):
        for severity in ("critical", "high", "medium", "low", "info"):
            with self.subTest(severity=severity):
                finding = {**self.vulnerable[0], "severity": severity}
                code = int(severity in ("critical", "high"))
                self.run_gate(build_report([finding]), code)

    def test_public_read_override_is_scanner_specific(self):
        finding = next(f for f in self.vulnerable if f["rule_id"] == "CKV_AWS_20")
        result = self.run_gate(build_report([finding]), 1)
        row = result["findings"][0]
        self.assertEqual((row["severity"], row["effective_severity"]), ("medium", "high"))
        self.assertIn("CKV_AWS_20", row["reason"])
        self.run_gate(build_report([{**finding, "scanner": "semgrep", "category": "sast"}]), 0)
        row = self.run_gate(build_report([{**finding, "severity": "critical"}]), 1)["findings"][0]
        self.assertEqual(row["effective_severity"], "critical")

    def test_public_write_acl_and_missing_access_block(self):
        finding = next(f for f in self.vulnerable if f["rule_id"] == "CKV_AWS_20")
        self.run_gate(build_report([{**finding, "rule_id": "CKV_AWS_57"}]), 1)
        self.run_gate(build_report([{**finding, "rule_id": "CKV2_AWS_6"}]), 0)

    def test_add_then_remove_fake_secret(self):
        findings = sample("clean")["findings"]
        secret = next(f for f in self.vulnerable if f["rule_id"] == "aws-access-token")
        self.run_gate(build_report(findings.copy()), 0)
        result = self.run_gate(build_report([*findings, secret]), 1)
        self.assertEqual(result["findings"][0]["id"], secret["id"])
        self.assertIn("rotate", result["triage"]["recommendations"][0]["guidance"].lower())
        self.run_gate(build_report(findings), 0)

    def test_custom_policy_and_invalid_policy(self):
        policy = self.folder / "policy.json"
        settings = {"block_at": "critical", "severity_floors": {}}
        policy.write_text(json.dumps(settings), encoding="utf-8")
        high = next(f for f in self.vulnerable if f["severity"] == "high")
        self.run_gate(build_report([high]), 0, "--policy", str(policy))
        policy.write_text('{"block_at":"typo","severity_floors":{}}', encoding="utf-8")
        self.assertEqual(self.invoke("--policy", str(policy)).returncode, 2)
        self.assertEqual(json.loads(self.output.read_text())["decision"], "ERROR")

    def test_missing_malformed_version_and_inconsistent_counts(self):
        self.run_gate(build_report([]), 0)
        self.report.unlink()
        self.assertEqual(self.invoke().returncode, 2)
        self.assertEqual(json.loads(self.output.read_text())["decision"], "ERROR")
        self.report.write_text("{", encoding="utf-8")
        self.assertEqual(self.invoke().returncode, 2)
        report = sample("clean")
        for invalid in ({**report, "schema_version": "2.0"}, {**report, "findings": [{}]},
                        {**report, "findings": []}):
            self.assertEqual(self.run_gate(invalid, 2)["decision"], "ERROR")

    def test_ambiguous_duplicate_json_keys_are_rejected(self):
        report = json.dumps(sample("clean")).replace('"schema_version":', '"schema_version":"2.0","schema_version":')
        self.report.write_text(report, encoding="utf-8")
        self.assertEqual(self.invoke().returncode, 2)

    def test_input_cannot_be_output(self):
        report = json.dumps(sample("clean"))
        self.report.write_text(report, encoding="utf-8")
        self.assertEqual(self.invoke("--output", str(self.report)).returncode, 2)
        self.assertEqual(self.report.read_text(), report)

    def test_upstream_normalizer_handoff(self):
        args = [sys.executable, str(ROOT / "scanners/common/normalize.py")]
        for scanner in ("semgrep", "gitleaks", "trivy", "checkov"):
            args.extend(["--" + scanner, str(SAMPLES / f"{scanner}.native.json")])
        subprocess.run([*args, "--out", str(self.report)], check=True, capture_output=True)
        result = self.invoke()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(self.output.read_text())["counts"]["block"], 18)


class GeminiAdvice(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / "ai-triage"))
        self.addCleanup(sys.path.pop, 0)
        import remediation
        self.module = remediation
        self.findings = [{**sample("vulnerable")["findings"][0], "effective_severity": "critical"}]

    @contextmanager
    def provider(self, answer):
        envelope = {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": json.dumps(answer)}]}}]}
        with patch.object(self.module, "urlopen", return_value=BytesIO(json.dumps(envelope).encode())) as call:
            yield call

    def test_model_guidance_is_advisory_and_payload_is_minimized(self):
        answer = [{"index": 0, "urgency": "immediate", "guidance": "Rotate the affected credential."}]
        with self.provider(answer) as call:
            result = self.module.advise(self.findings, "unit-test-key", "test-model")
        request = call.call_args.args[0]
        self.assertNotIn(b"tests/vulnerable", request.data)
        self.assertNotIn(b"unit-test-key", request.data)
        self.assertNotIn("unit-test-key", request.full_url)
        self.assertEqual(result["recommendations"][0]["guidance"], answer[0]["guidance"])
        self.assertEqual(result["status"], "gemini")
        self.assertNotIn("decision", result)

    def test_invalid_response_and_network_failure_keep_local_guidance(self):
        for bad in ([{"index": 0, "decision": "PASS"}], [], [None], {"decision": "PASS"}):
            with self.provider(bad):
                result = self.module.advise(self.findings, "test", "test-model")
                self.assertEqual(result["status"], "fallback")
                self.assertIn("rotate", result["recommendations"][0]["guidance"].lower())
        with patch.object(self.module, "urlopen", side_effect=TimeoutError):
            self.assertEqual(self.module.advise(self.findings, "test", "test-model")["status"], "fallback")

    def test_request_budget_keeps_guidance_for_every_finding(self):
        count = self.module.MAX_FINDINGS
        findings = self.findings * (count + 2)
        answer = [{"index": i, "urgency": "soon", "guidance": "Verify rotation."} for i in range(count)]
        with self.provider(answer) as call:
            rows = self.module.advise(findings, "test", "test-model")["recommendations"]
        call.assert_called_once()
        self.assertEqual(len(rows), count + 2)
        self.assertEqual([row["source"] for row in rows], ["gemini"] * count + ["scanner"] * 2)

    def test_empty_report_makes_no_request(self):
        with patch.object(self.module, "urlopen") as call:
            self.assertEqual(self.module.advise([], "test", "test-model")["recommendations"], [])
            call.assert_not_called()
