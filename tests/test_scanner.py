"""Fixture checks for the post-quantum inventory scanner."""

import json
import os
import subprocess
import sys
import unittest

from pqc_scan.report import to_text
from pqc_scan.scanner import include_directory, scan_path

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "fixtures", "repo"))


class ScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan_path(ROOT)
        cls.text = to_text(cls.result)

    def _algorithms(self, path):
        return {(item.algorithm, item.kind) for item in self.result.findings if item.path == path}

    def test_jwt_rs256_and_es256_are_flagged(self):
        found = self._algorithms("src/auth/jwt_config.py")
        self.assertIn(("RS256", "classical"), found)
        self.assertIn(("ES256", "classical"), found)
        rs = next(item for item in self.result.findings if item.algorithm == "RS256" and item.path.endswith("jwt_config.py"))
        self.assertEqual(rs.severity, "high")
        self.assertEqual(rs.line, 5)

    def test_nested_rsa_and_ecdsa(self):
        found = self._algorithms("src/crypto/legacy.go")
        self.assertIn(("RSA", "classical"), found)
        self.assertIn(("ECDSA", "classical"), found)

    def test_tls_cipher_policy(self):
        found = [item for item in self.result.findings if item.path == "src/net/tls.conf"]
        algorithms = {item.algorithm for item in found}
        self.assertIn("ECDHE-RSA-AES128-GCM-SHA256", algorithms)
        self.assertIn("ECDHE-ECDSA-AES256-GCM-SHA384", algorithms)
        self.assertTrue(all(item.family == "tls" and item.severity == "high" for item in found))

    def test_pqc_names_are_not_review_findings(self):
        found = [item for item in self.result.findings if item.path == "src/crypto/pqc.py"]
        self.assertTrue(found)
        self.assertTrue(all(item.kind == "pqc" and item.severity == "info" for item in found))
        self.assertFalse(any(item.kind == "classical" for item in found))

    def test_hybrid_line_is_review_not_a_pure_miss(self):
        found = [item for item in self.result.findings if item.path == "src/crypto/hybrid.ts"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].algorithm, "ES256")
        self.assertEqual(found[0].kind, "hybrid")
        self.assertEqual(found[0].severity, "low")

    def test_environment_and_private_key_files_are_not_opened(self):
        skipped = {item["path"]: item["reason"] for item in self.result.skipped}
        self.assertEqual(skipped.get(".env"), "secret-filename")
        self.assertEqual(skipped.get("config/.env.production"), "secret-filename")
        self.assertEqual(skipped.get("keys/id_rsa"), "secret-filename")
        self.assertEqual(skipped.get("src/oops/embedded.py"), "embedded-private-key")
        self.assertNotIn("supersecretshouldnotappear", self.text)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", self.text)
        leaked = [
            item.path
            for item in self.result.findings
            if item.path in {".env", "config/.env.production", "keys/id_rsa", "src/oops/embedded.py"}
        ]
        self.assertEqual(leaked, [])

    def test_vendored_and_ordinary_files_stay_quiet(self):
        paths = {item.path for item in self.result.findings}
        self.assertNotIn("node_modules/lib/index.js", paths)
        self.assertNotIn("src/noise/ordinary.py", paths)

    def test_github_workflow_is_scanned(self):
        found = self._algorithms(".github/workflows/ci.yml")
        self.assertIn(("RS256", "classical"), found)

    def test_git_directory_is_skipped_github_is_not(self):
        self.assertFalse(include_directory(".git"))
        self.assertTrue(include_directory(".github"))
        self.assertTrue(include_directory(".gitlab"))

    def test_cli_exit_code_and_json(self):
        repo = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        completed = subprocess.run(
            [sys.executable, "-m", "pqc_scan", ROOT, "--format", "json"],
            cwd=repo,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 1)
        payload = json.loads(completed.stdout)
        self.assertTrue(payload["needs_review"])
        self.assertIn("not a certification result", payload["compliance_note"])
        self.assertNotIn("supersecretshouldnotappear", completed.stdout)


if __name__ == "__main__":
    unittest.main()
