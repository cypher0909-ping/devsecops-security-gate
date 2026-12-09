import hashlib
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "reports" / "samples"
NORMALIZER = ROOT / "scanners" / "common" / "normalize.py"
APP_SPEC = importlib.util.spec_from_file_location(
    "devsecops_flask_app", ROOT / "app" / "src" / "app.py"
)
FLASK_MODULE = importlib.util.module_from_spec(APP_SPEC)
APP_SPEC.loader.exec_module(FLASK_MODULE)
sys.path.insert(0, str(ROOT / "scanners" / "common"))
from normalize import build_report
sys.path.insert(0, str(ROOT / "scripts"))
from wait_for_ecs_health import wait_for_healthy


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

    def test_duplicate_finding_ids_are_rejected_by_policy(self):
        report = sample("clean")
        finding = report["findings"][0]
        report["findings"] = [*report["findings"], finding]
        report["summary"]["total"] += 1
        report["summary"]["by_severity"][finding["severity"]] += 1
        report["summary"]["by_scanner"][finding["scanner"]] += 1
        self.assertEqual(self.run_gate(report, 2)["decision"], "ERROR")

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


class ScannerReports(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.reports = {
            "semgrep": self.folder / "semgrep.json",
            "gitleaks": self.folder / "gitleaks.json",
            "trivy": self.folder / "trivy.json",
            "checkov": self.folder / "checkov.json",
        }
        self.output = self.folder / "consolidated.json"
        self.write_reports()

    def write_reports(self, values=None):
        values = values or {
            "semgrep": {"results": []},
            "gitleaks": [],
            "trivy": {"Results": []},
            "checkov": {"results": {"failed_checks": []}},
        }
        for name, path in self.reports.items():
            path.write_text(json.dumps(values[name]), encoding="utf-8")

    def normalize(self, omit=()):
        args = [sys.executable, str(NORMALIZER)]
        for name, path in self.reports.items():
            if name not in omit:
                args.extend([f"--{name}", str(path)])
        args.extend(["--out", str(self.output)])
        return subprocess.run(args, capture_output=True, text=True)

    def test_valid_empty_native_reports_are_accepted(self):
        result = self.normalize()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["total"], 0)

    def test_missing_native_report_is_rejected(self):
        self.reports["trivy"].unlink()
        result = self.normalize()
        self.assertEqual(result.returncode, 2)
        self.assertIn("trivy report", result.stderr)
        self.assertFalse(self.output.exists())

    def test_missing_report_argument_is_rejected(self):
        result = self.normalize(omit=("gitleaks",))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--gitleaks", result.stderr)

    def test_malformed_and_wrong_shape_reports_are_rejected(self):
        for content in ("{", json.dumps({"results": {}})):
            with self.subTest(content=content):
                self.reports["semgrep"].write_text(content, encoding="utf-8")
                result = self.normalize()
                self.assertEqual(result.returncode, 2)
                self.assertIn("semgrep report", result.stderr)

    def test_synthetic_gitleaks_finding_is_preserved(self):
        finding = {
            "RuleID": "aws-access-token",
            "Description": "AWS Access Key",
            "File": "tests/vulnerable/secrets/config.py",
            "StartLine": 4,
            "EndLine": 4,
            "Fingerprint": "synthetic-fingerprint",
        }
        self.write_reports({"semgrep": {"results": []}, "gitleaks": [finding],
                            "trivy": {"Results": []},
                            "checkov": {"results": {"failed_checks": []}}})
        result = self.normalize()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["total"], 1)
        self.assertEqual(report["findings"][0]["scanner"], "gitleaks")
        self.assertEqual(report["findings"][0]["severity"], "critical")
        self.assertEqual(report["findings"][0]["location"]["file"], finding["File"])
        schema_check = subprocess.run(
            [sys.executable, str(ROOT / "scanners/common/validate_report.py"),
             str(self.output)],
            capture_output=True, text=True,
        )
        self.assertEqual(schema_check.returncode, 0, schema_check.stderr)

    def test_duplicate_findings_are_collapsed_and_counted(self):
        finding = {
            "RuleID": "aws-access-token",
            "Description": "AWS Access Key",
            "File": "synthetic.env",
            "StartLine": 1,
            "EndLine": 1,
            "Fingerprint": "synthetic-fingerprint",
        }
        self.write_reports({
            "semgrep": {"results": []},
            "gitleaks": [finding, finding],
            "trivy": {"Results": []},
            "checkov": {"results": {"failed_checks": []}},
        })
        result = self.normalize()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["total"], 1)
        self.assertEqual(report["findings"][0]["metadata"]["duplicate_count"], 2)
        self.assertEqual(
            report["findings"][0]["metadata"]["fingerprint"],
            "synthetic-fingerprint",
        )
        schema_check = subprocess.run(
            [sys.executable, str(ROOT / "scanners/common/validate_report.py"),
             str(self.output)],
            capture_output=True, text=True,
        )
        self.assertEqual(schema_check.returncode, 0, schema_check.stderr)

    def test_findings_on_distinct_columns_keep_distinct_fingerprints(self):
        result_row = {
            "check_id": "python.test.rule",
            "path": "app.py",
            "start": {"line": 7, "col": 2},
            "end": {"line": 7, "col": 8},
            "extra": {"severity": "ERROR", "message": "Test finding"},
        }
        self.write_reports({
            "semgrep": {"results": [
                result_row,
                {**result_row, "start": {"line": 7, "col": 12},
                 "end": {"line": 7, "col": 18}},
            ]},
            "gitleaks": [],
            "trivy": {"Results": []},
            "checkov": {"results": {"failed_checks": []}},
        })
        result = self.normalize()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["total"], 2)
        self.assertNotEqual(
            report["findings"][0]["id"], report["findings"][1]["id"]
        )

    def test_conflicting_duplicate_ids_fail_closed(self):
        base = {
            "RuleID": "aws-access-token",
            "Description": "AWS Access Key",
            "File": "synthetic.env",
            "StartLine": 1,
            "EndLine": 1,
            "Fingerprint": "same-fingerprint",
        }
        self.write_reports({
            "semgrep": {"results": []},
            "gitleaks": [base, {**base, "Description": "Different evidence"}],
            "trivy": {"Results": []},
            "checkov": {"results": {"failed_checks": []}},
        })
        result = self.normalize()
        self.assertEqual(result.returncode, 2)
        self.assertIn("conflicting evidence", result.stderr)
        self.assertFalse(self.output.exists())

    def test_report_validator_rejects_duplicate_ids_and_bad_summary(self):
        finding = {
            "RuleID": "aws-access-token",
            "Description": "AWS Access Key",
            "File": "synthetic.env",
            "StartLine": 1,
            "EndLine": 1,
            "Fingerprint": "synthetic-fingerprint",
        }
        self.write_reports({
            "semgrep": {"results": []},
            "gitleaks": [finding],
            "trivy": {"Results": []},
            "checkov": {"results": {"failed_checks": []}},
        })
        self.assertEqual(self.normalize().returncode, 0)
        report = json.loads(self.output.read_text(encoding="utf-8"))
        row = report["findings"][0]
        report["findings"].append(row)
        report["summary"]["total"] += 1
        report["summary"]["by_severity"][row["severity"]] += 1
        report["summary"]["by_scanner"][row["scanner"]] += 1
        self.output.write_text(json.dumps(report), encoding="utf-8")
        command = [sys.executable, str(ROOT / "scanners/common/validate_report.py"),
                   str(self.output)]
        duplicate = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(duplicate.returncode, 1)
        self.assertIn("finding ids must be unique", duplicate.stderr)

        report["findings"].pop()
        report["summary"]["total"] -= 1
        report["summary"]["by_severity"][row["severity"]] -= 1
        report["summary"]["by_scanner"][row["scanner"]] -= 1
        report["summary"]["total"] += 1
        self.output.write_text(json.dumps(report), encoding="utf-8")
        inconsistent = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(inconsistent.returncode, 1)
        self.assertIn("summary.total disagrees", inconsistent.stderr)

    def test_uploaded_gitleaks_report_redacts_secret_material(self):
        secret = "AKIA" + "IOSFODNN7EXAMPLE"
        report_path = self.reports["gitleaks"]
        report_path.write_text(json.dumps([{
            "RuleID": "aws-access-token",
            "File": "synthetic.env",
            "Fingerprint": "safe-fingerprint",
            "Match": f"AWS_ACCESS_KEY_ID={secret}",
            "Secret": secret,
        }]), encoding="utf-8")
        redactor = ROOT / "scanners/common/redact_gitleaks_report.py"
        result = subprocess.run(
            [sys.executable, str(redactor), str(report_path)],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        redacted = report_path.read_text(encoding="utf-8")
        row = json.loads(redacted)[0]
        self.assertNotIn("Match", row)
        self.assertNotIn("Secret", row)
        self.assertNotIn(secret, redacted)
        self.assertEqual(row["Fingerprint"], "safe-fingerprint")

    def test_redactor_rejects_malformed_report_without_replacing_it(self):
        report_path = self.reports["gitleaks"]
        report_path.write_text("{", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(ROOT / "scanners/common/redact_gitleaks_report.py"),
             str(report_path)],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(report_path.read_text(encoding="utf-8"), "{")

    def test_checkov_exit_codes_are_validated_against_report(self):
        validator = ROOT / "scanners/common/validate_checkov.py"
        report = self.reports["checkov"]
        report.write_text(json.dumps({"results": {"failed_checks": []}}), encoding="utf-8")
        clean = subprocess.run(
            [sys.executable, str(validator), "0", str(report)],
            capture_output=True, text=True,
        )
        self.assertEqual(clean.returncode, 0, clean.stderr)
        finding = {"check_id": "CKV_TEST_1"}
        report.write_text(json.dumps({"results": {"failed_checks": [finding]}}),
                          encoding="utf-8")
        findings_exit = subprocess.run(
            [sys.executable, str(validator), "1", str(report)],
            capture_output=True, text=True,
        )
        self.assertEqual(findings_exit.returncode, 0, findings_exit.stderr)
        report.write_text(json.dumps({"results": {"failed_checks": []}}), encoding="utf-8")
        unexplained_exit = subprocess.run(
            [sys.executable, str(validator), "1", str(report)],
            capture_output=True, text=True,
        )
        self.assertEqual(unexplained_exit.returncode, 2)
        execution_error = subprocess.run(
            [sys.executable, str(validator), "2", str(report)],
            capture_output=True, text=True,
        )
        self.assertEqual(execution_error.returncode, 2)
        report.write_text(json.dumps({
            "results": {"failed_checks": []},
            "summary": {"parsing_errors": 1},
        }), encoding="utf-8")
        parsing_error = subprocess.run(
            [sys.executable, str(validator), "0", str(report)],
            capture_output=True, text=True,
        )
        self.assertEqual(parsing_error.returncode, 2)

    def test_checkov_missing_or_malformed_report_fails(self):
        validator = ROOT / "scanners/common/validate_checkov.py"
        missing = subprocess.run(
            [sys.executable, str(validator), "0", str(self.folder / "missing.json")],
            capture_output=True, text=True,
        )
        self.assertEqual(missing.returncode, 2)
        self.reports["checkov"].write_text("{", encoding="utf-8")
        malformed = subprocess.run(
            [sys.executable, str(validator), "0", str(self.reports["checkov"])],
            capture_output=True, text=True,
        )
        self.assertEqual(malformed.returncode, 2)

    def test_image_artifact_digest_and_commit_tag_are_verified(self):
        helper = ROOT / "scanners/common/verify_image_artifact.py"
        image_dir = self.folder / "image"
        image_dir.mkdir()
        archive = image_dir / "devsecops-app.tar"
        archive.write_bytes(b"synthetic docker archive")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        metadata = image_dir / "image-metadata.json"
        metadata.write_text(json.dumps({
            "image_tag": "commit-sha",
            "image_id": "sha256:" + "a" * 64,
            "archive_sha256": digest,
        }), encoding="utf-8")

        valid = subprocess.run(
            [sys.executable, str(helper), "commit-sha", str(image_dir)],
            capture_output=True, text=True,
        )
        self.assertEqual(valid.returncode, 0, valid.stderr)
        wrong_commit = subprocess.run(
            [sys.executable, str(helper), "other-sha", str(image_dir)],
            capture_output=True, text=True,
        )
        self.assertEqual(wrong_commit.returncode, 2)
        archive.write_bytes(b"changed image archive")
        changed_digest = subprocess.run(
            [sys.executable, str(helper), "commit-sha", str(image_dir)],
            capture_output=True, text=True,
        )
        self.assertEqual(changed_digest.returncode, 2)


class ScannerWorkflow(unittest.TestCase):
    def test_scanner_execution_errors_are_not_masked_and_coverage_is_correct(self):
        workflow = (ROOT / ".github/workflows/security-scans.yml").read_text(
            encoding="utf-8"
        )
        pipeline = (ROOT / ".github/workflows/security-pipeline.yml").read_text(
            encoding="utf-8"
        )
        local_runner = (ROOT / "scanners/run_all.sh").read_text(encoding="utf-8")
        for content in (workflow, local_runner):
            self.assertNotIn("|| true", content)
            self.assertNotIn("2>/dev/null", content)
        self.assertIn("gitleaks dir .", workflow)
        self.assertIn("scripts/test_gitleaks_detection.py", workflow)
        self.assertIn("redact_gitleaks_report.py", workflow)
        self.assertIn("download-artifact@v4", workflow)
        self.assertIn("verify_image_artifact.py", workflow)
        self.assertIn('trivy image "devsecops-sample-app:${GITHUB_SHA}"', workflow)
        self.assertIn('docker image inspect --format', workflow)
        self.assertNotIn("docker build", workflow)
        self.assertEqual(pipeline.count("docker build"), 1)
        self.assertIn("validate_checkov.py", workflow)
        self.assertIn("gitleaks dir .", local_runner)
        self.assertIn("docker build --tag devsecops-sample-app:scan ./app", local_runner)
        self.assertIn("trivy image devsecops-sample-app:scan", local_runner)
        config = (ROOT / "scanners/gitleaks/.gitleaks.toml").read_text(
            encoding="utf-8"
        )
        self.assertIn("[extend]", config)
        self.assertIn("useDefault = true", config)
        self.assertIn("tests/vulnerable/secrets/config", config)
        self.assertIn("reports/samples/gitleaks", config)
        self.assertLess(
            workflow.index("name: Validate report schema"),
            workflow.index("redact_gitleaks_report.py"),
        )
        self.assertLess(
            workflow.index("redact_gitleaks_report.py"),
            workflow.index("name: Upload security report"),
        )


class DeploymentWorkflow(unittest.TestCase):
    def setUp(self):
        self.workflow = (ROOT / ".github/workflows/security-pipeline.yml").read_text(
            encoding="utf-8"
        )

    def test_deploy_is_authorized_main_only_and_policy_gated(self):
        deploy = self.workflow[self.workflow.index("  deploy:"):]
        build_and_test = self.workflow[
            self.workflow.index("  build-and-test:"):self.workflow.index("  security-scans:")
        ]
        self.assertIn("github.event_name == 'push'", deploy)
        self.assertIn("github.ref == 'refs/heads/main'", deploy)
        self.assertIn("vars.ENABLE_ECS_DEPLOY == 'true'", deploy)
        self.assertIn("needs: policy-gate", deploy)
        self.assertIn("if report.get(\"decision\") != \"PASS\"", deploy)
        self.assertIn("id-token: write", deploy)
        self.assertIn('devsecops-sample-app:${GITHUB_SHA}', build_and_test)
        self.assertIn("docker save", build_and_test)
        self.assertIn("archive_sha256", build_and_test)
        self.assertIn("name: scanned-app-image", build_and_test)

    def test_policy_failure_preserves_reports_and_skips_deploy(self):
        policy_gate = self.workflow[
            self.workflow.index("  policy-gate:"):self.workflow.index("  deploy:")
        ]
        deploy = self.workflow[self.workflow.index("  deploy:"):]
        scanner = (ROOT / ".github/workflows/security-scans.yml").read_text(
            encoding="utf-8"
        )

        self.assertIn('exit "$status"', policy_gate)
        self.assertIn("if: always()", policy_gate)
        self.assertIn("name: gate-report", policy_gate)
        self.assertIn("name: security-report", scanner)
        self.assertIn("      - security-scans", policy_gate)
        self.assertIn("needs: policy-gate", deploy)
        deploy_condition = next(
            line.strip() for line in deploy.splitlines()
            if line.strip().startswith("if:")
        )
        self.assertEqual(
            deploy_condition,
            "if: github.event_name == 'push' && github.ref == 'refs/heads/main' "
            "&& vars.ENABLE_ECS_DEPLOY == 'true'",
        )
        self.assertNotIn("always()", deploy_condition)

    def test_deploy_reuses_existing_ecs_and_health_configuration(self):
        deploy = self.workflow[self.workflow.index("  deploy:"):]
        for expected in (
            "devsecops-app",
            "devsecops-cluster",
            "devsecops-service",
            "devsecops-task",
            "ECS_CONTAINER_PORT: \"8080\"",
            "docker push",
            "register-task-definition",
            "wait services-stable",
            "container health",
            "127.0.0.1:8080/health",
            "download-artifact@v4",
            "verify_image_artifact.py",
            "docker load",
            "docker tag",
        ):
            self.assertIn(expected, deploy + (ROOT / "app/Dockerfile").read_text(
                encoding="utf-8"
            ) + (ROOT / "infrastructure/ecs.tf").read_text(encoding="utf-8"))
        self.assertNotIn("docker build", deploy)

    def test_deploy_uses_expected_role_and_checks_account_before_ecr_or_ecs(self):
        deploy = self.workflow[self.workflow.index("  deploy:"):]
        self.assertIn(
            "arn:aws:iam::653240455492:role/github-actions-deploy-role", deploy
        )
        self.assertIn('account_id" != "653240455492"', deploy)
        sts_position = deploy.index("aws sts get-caller-identity")
        for aws_action in ("aws ecr get-login-password", "aws ecs describe-task-definition",
                           "aws ecs register-task-definition", "aws ecs update-service"):
            self.assertLess(sts_position, deploy.index(aws_action))

    def test_oidc_permission_is_not_granted_to_non_deploy_jobs(self):
        before_deploy = self.workflow[:self.workflow.index("  deploy:")]
        self.assertNotIn("id-token: write", before_deploy)

    def test_ecs_health_permissions_are_scoped_to_project_cluster(self):
        policy = (ROOT / "infrastructure/github_permissions.tf").read_text(
            encoding="utf-8"
        )
        list_tasks = policy[
            policy.index("ECSListTasks"):policy.index("ECSDescribeTasks")
        ]
        describe_tasks = policy[
            policy.index("ECSDescribeTasks"):policy.index("PassECSTaskRoles")
        ]

        self.assertRegex(list_tasks, r'Action\s*=\s*"ecs:ListTasks"')
        self.assertRegex(list_tasks, r'Resource\s*=\s*"\*"')
        self.assertRegex(
            list_tasks,
            r'"ecs:cluster"\s*=\s*aws_ecs_cluster\.main\.arn',
        )
        self.assertRegex(describe_tasks, r'Action\s*=\s*"ecs:DescribeTasks"')
        self.assertRegex(
            describe_tasks,
            r'Resource\s*=\s*"arn:aws:ecs:\$\{var\.aws_region\}:'
            r'\$\{data\.aws_caller_identity\.current\.account_id\}:task/'
            r'\$\{aws_ecs_cluster\.main\.name\}/\*"',
        )
        self.assertNotRegex(describe_tasks, r'Resource\s*=\s*"\*"')
        self.assertRegex(
            describe_tasks,
            r'"ecs:cluster"\s*=\s*aws_ecs_cluster\.main\.arn',
        )

    def test_ecs_health_retry_waits_then_succeeds(self):
        deploy = self.workflow[self.workflow.index("  deploy:"):]
        self.assertIn("scripts/wait_for_ecs_health.py", deploy)
        snapshots = iter((
            [
                {"health": "HEALTHY", "containers": [{
                    "name": "devsecops-app",
                    "health": "HEALTHY",
                    "status": "RUNNING",
                }]},
                {"health": "UNKNOWN", "containers": [{
                    "name": "devsecops-app",
                    "health": "UNKNOWN",
                    "status": "RUNNING",
                }]},
            ],
            [
                {"health": "HEALTHY", "containers": [{
                    "name": "devsecops-app",
                    "health": "HEALTHY",
                    "status": "RUNNING",
                }]},
                {"health": "HEALTHY", "containers": [{
                    "name": "devsecops-app",
                    "health": "HEALTHY",
                    "status": "RUNNING",
                }]},
            ],
        ))
        calls = []
        waits = []

        def fetch_tasks():
            calls.append(True)
            return next(snapshots)

        healthy = wait_for_healthy(
            fetch_tasks, "devsecops-app", attempts=3, interval_seconds=15,
            sleep=waits.append,
        )
        self.assertTrue(healthy)
        self.assertEqual(len(calls), 2)
        self.assertEqual(waits, [15])


class WorkflowQuality(unittest.TestCase):
    def setUp(self):
        self.workflow = (ROOT / ".github/workflows/security-pipeline.yml").read_text(
            encoding="utf-8"
        )

    def test_concurrency_serializes_runs_without_cancelling_deployments(self):
        self.assertIn("concurrency:", self.workflow)
        self.assertIn("github.event.pull_request.number || github.ref", self.workflow)
        self.assertIn("cancel-in-progress: false", self.workflow)

    def test_python_and_terraform_checks_gate_the_policy_job(self):
        policy_gate = self.workflow[self.workflow.index("  policy-gate:"):]
        self.assertIn("      - python-tests", policy_gate)
        self.assertIn("      - terraform-validation", policy_gate)
        self.assertIn("unittest discover -s tests/policy-tests", self.workflow)
        self.assertIn("terraform fmt -check -recursive infrastructure", self.workflow)
        self.assertIn("init -backend=false -input=false -lockfile=readonly", self.workflow)
        self.assertIn("terraform -chdir=infrastructure validate -no-color", self.workflow)

    def test_build_job_asserts_runtime_is_non_root(self):
        dockerfile = (ROOT / "app/Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER app", dockerfile)
        self.assertIn("adduser -S -G app app", dockerfile)
        self.assertIn('CMD ["gunicorn", "--bind", "0.0.0.0:8080"', dockerfile)
        self.assertIn("gunicorn==23.0.0", (ROOT / "app/src/requirements.txt").read_text())
        self.assertIn("Require non-root image user", self.workflow)


class FlaskApplication(unittest.TestCase):
    def setUp(self):
        self.client = FLASK_MODULE.app.test_client()

    def test_production_wsgi_server_serves_existing_routes(self):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]

        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "gunicorn",
                "--bind",
                f"127.0.0.1:{port}",
                "--workers",
                "1",
                "--log-level",
                "warning",
                "app:app",
            ],
            cwd=ROOT / "app" / "src",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    self.fail(f"Gunicorn exited early:\n{process.stdout.read()}")
                try:
                    with urlopen(
                        f"http://127.0.0.1:{port}/health", timeout=0.25
                    ) as response:
                        self.assertEqual(response.status, 200)
                        self.assertEqual(
                            json.load(response), {"status": "OK"}
                        )
                    break
                except (URLError, TimeoutError):
                    time.sleep(0.1)
            else:
                self.fail("Gunicorn did not become ready within 10 seconds")

            with urlopen(f"http://127.0.0.1:{port}/", timeout=1) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(
                    json.load(response),
                    {
                        "message": "DevSecOps Security Gate Running",
                        "status": "healthy",
                    },
                )
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            process.stdout.close()

    def test_health_endpoint(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "OK"})

    def test_root_endpoint(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.get_json(),
            {"message": "DevSecOps Security Gate Running", "status": "healthy"},
        )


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
