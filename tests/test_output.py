"""
Tests for whole-file scanning, identifiers and the scan report.

All credentials below are fabricated: assembled at run time so the file
itself never holds a credential-shaped literal.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import report  # noqa: E402
from run import BUNDLED_RULES  # noqa: E402
from run import scan_file  # noqa: E402
from ruleset import Ruleset  # noqa: E402

ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
HEX = "0123456789abcdef"


def _fill(alphabet: str, length: int) -> str:
    return (alphabet * (length // len(alphabet) + 1))[:length]


FAKE_AWS_KEY = "AKIA" + _fill(UPPER, 16)
FAKE_HCLOUD = _fill(ALNUM, 64)
FAKE_KEY_ID = _fill(HEX, 40)
FAKE_PASSWORD = "Xq7" + _fill(ALNUM[10:], 13)
SA_EMAIL = "deployer@acme-prod-1234.iam.gserviceaccount.com"

SERVICE_ACCOUNT_FILE = "\n".join(
    [
        "{",
        '  "type": "service_account",',
        '  "project_id": "acme-prod-1234",',
        f'  "private_key_id": "{FAKE_KEY_ID}",',
        '  "private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEv'
        + _fill(ALNUM, 40)
        + '\\n-----END PRIVATE KEY-----\\n",',
        f'  "client_email": "{SA_EMAIL}",',
        '  "client_id": "123456789012345678901"',
        "}",
    ]
)


class ScanCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(BUNDLED_RULES, encoding="utf-8") as f:
            cls.rules = Ruleset(f.read())

    def scan(self, text: str, name: str = "sample.txt"):
        return scan_file(self.rules, name, text.encode("utf-8"))

    def errors(self, text: str):
        return [f for f in self.scan(text) if f["severity"] == "error"]


class TestWholeFile(ScanCase):
    """
    Exclusions apply per match, and the first look at a whole file never sees
    less than matching each line would.
    """

    def test_digest_elsewhere_does_not_hide_terraform_token(self):
        text = "\n".join(
            [
                f'checksum = "{_fill(HEX, 64)}"',
                'provider "hcloud" {',
                f'  token = "{FAKE_HCLOUD}"',
                "}",
            ]
        )
        findings = self.errors(text)
        self.assertEqual([3], [f["line"] for f in findings])
        self.assertEqual("$hetzner_tf_token", findings[0]["pattern"])

    def test_digest_token_is_still_not_a_finding(self):
        self.assertEqual([], self.errors(f'x = 1\n  token = "{_fill(HEX, 64)}"\n'))

    def test_placeholder_elsewhere_does_not_hide_a_real_connection_string(self):
        text = (
            "# example: postgres://user:password@localhost/db\n"
            f"DATABASE_URL=postgres://app:{FAKE_PASSWORD}@db.internal/app\n"
        )
        findings = self.errors(text)
        self.assertEqual([2], [f["line"] for f in findings])

    def test_placeholder_only_is_quiet(self):
        self.assertEqual([], self.errors("url = 'postgres://user:password@localhost/db'\n"))

    def test_placeholder_beside_a_real_connection_string_does_not_hide_it(self):
        real = f"postgres://app:{FAKE_PASSWORD}@db.internal/app"
        findings = self.errors(f"a = 'postgres://user:password@localhost/db'; b = '{real}'\n")
        self.assertEqual([len("a = 'postgres://user:password@localhost/db'; b = '") + 1],
                         [f["column"] for f in findings])

    def test_match_across_lines_does_not_hide_the_next_line(self):
        # `\s` lets the first pattern run over the newline and swallow the
        # start of the second line in the whole-file pass
        text = f"aws_secret_access_key =\n{FAKE_AWS_KEY}\n{_fill(ALNUM, 40)}\n"
        self.assertEqual([2], [f["line"] for f in self.errors(text)])

    def test_line_and_column_count_characters(self):
        text = f"# é\r\nclé = '{FAKE_AWS_KEY}'\r\n"
        (finding,) = self.errors(text)
        self.assertEqual(2, finding["line"])
        self.assertEqual(len("clé = '") + 1, finding["column"])

    def test_indented_line(self):
        (finding,) = self.errors(f"\n\n    key = '{FAKE_AWS_KEY}'\n")
        self.assertEqual((3, len("    key = '") + 1), (finding["line"], finding["column"]))


class TestIdentifiers(ScanCase):
    def ids(self, finding, source=None):
        return {
            (i["type"], i["value"])
            for i in finding["identifiers"]
            if source is None or i["source"] == source
        }

    def test_service_account_key_file_names_its_account(self):
        findings = self.errors(SERVICE_ACCOUNT_FILE)
        by_rule = {f["rule"]: f for f in findings}
        self.assertIn("PRIVATE_KEY", by_rule)
        self.assertIn("GCP_KEY_ID", by_rule)
        expected = {
            ("gcp_service_account_key_id", FAKE_KEY_ID),
            ("gcp_service_account_email", SA_EMAIL),
            ("gcp_project_id", "acme-prod-1234"),
        }
        for finding in by_rule.values():
            with self.subTest(rule=finding["rule"]):
                self.assertTrue(expected <= self.ids(finding, "structure"))

    def test_compact_service_account_file(self):
        compact = json.dumps(json.loads(SERVICE_ACCOUNT_FILE))
        (key_id,) = [f for f in self.errors(compact) if f["rule"] == "GCP_KEY_ID"]
        self.assertIn(("gcp_service_account_email", SA_EMAIL), self.ids(key_id, "structure"))

    def test_aws_key_id_identifies_itself(self):
        (finding,) = self.errors(f"AWS_ACCESS_KEY_ID={FAKE_AWS_KEY}\n")
        self.assertEqual("identifier", finding["kind"])
        self.assertEqual("aws", finding["provider"])
        self.assertIn(("aws_access_key_id", FAKE_AWS_KEY), self.ids(finding, "structure"))
        self.assertIn(("variable", "AWS_ACCESS_KEY_ID"), self.ids(finding, "context"))

    def test_connection_string_names_user_and_host(self):
        (finding,) = self.errors(f"DATABASE_URL=postgres://app:{FAKE_PASSWORD}@DB.internal/app\n")
        self.assertEqual(
            {("username", "app"), ("host", "db.internal")}, self.ids(finding, "structure")
        )

    def test_context_names_nearby_resources(self):
        text = "\n".join(
            [
                'PROJECT = "acme-data-42"',
                'BUCKET = "gs://acme-exports"',
                f'API_KEY = "AIza{_fill(ALNUM, 35)}"',
                'ROLE = "arn:aws:iam::123456789012:role/loader"',
            ]
        )
        (finding,) = self.errors(text)
        self.assertEqual(
            {
                ("gcp_project_id", "acme-data-42"),
                ("gcs_bucket", "acme-exports"),
                ("aws_account_id", "123456789012"),
                ("variable", "API_KEY"),
            },
            self.ids(finding, "context"),
        )

    def test_context_is_only_the_neighbourhood(self):
        far = "\n" * 20
        text = f'BUCKET = "gs://acme-exports"{far}API_KEY = "AIza{_fill(ALNUM, 35)}"\n'
        (finding,) = self.errors(text)
        self.assertNotIn("gcs_bucket", {t for t, _ in self.ids(finding)})

    def test_private_key_body_is_masked_in_context(self):
        for finding in self.scan(SERVICE_ACCOUNT_FILE):
            with self.subTest(rule=finding["rule"]):
                self.assertNotIn("MIIEv", finding["context"])

    def test_no_identifier_holds_the_secret(self):
        secrets = [
            "AIza" + _fill(ALNUM, 35),
            "ghp_" + _fill(ALNUM, 36),
            FAKE_PASSWORD,
            FAKE_HCLOUD,
        ]
        text = "\n".join(
            [
                f'key = "{secrets[0]}"',
                f"token: {secrets[1]}",
                f"url = 'postgres://app:{secrets[2]}@db/app'",
                f"HCLOUD_TOKEN={secrets[3]}",
            ]
        )
        findings = self.scan(text)
        self.assertTrue(findings)
        for finding in findings:
            for identifier in finding["identifiers"]:
                for secret in secrets:
                    self.assertNotIn(secret, identifier["value"])


class TestReport(ScanCase):
    METADATA = {
        "schema_version": report.SCHEMA_VERSION,
        "tool": "fides",
        "scanned_at": "2026-12-17T12:00:00Z",
        "ruleset": "abc123",
        "repository": "acme/app",
        "commit": "deadbeef",
        "ref": "refs/heads/main",
        "workflow": None,
        "run_id": None,
        "run_attempt": None,
    }

    def build(self, text):
        return report.build_report(self.METADATA, self.scan(text, "src/app.py"), 1, 0)

    def test_report_shape(self):
        built = self.build(f"KEY = '{FAKE_AWS_KEY}'\n")
        self.assertEqual(1, built["schema_version"])
        self.assertEqual("fail", built["verdict"])
        (finding,) = built["findings"]
        self.assertEqual(
            {
                "id",
                "file",
                "line",
                "column",
                "rule",
                "provider",
                "kind",
                "description",
                "importance",
                "severity",
                "pattern",
                "match",
                "match_length",
                "context",
                "identifiers",
                "ignored_by",
            },
            set(finding),
        )

    def test_finding_id_survives_lines_moving(self):
        first = self.build(f"KEY = '{FAKE_AWS_KEY}'\n")["findings"][0]
        moved = self.build(f"# a\n# b\n\nKEY = '{FAKE_AWS_KEY}'\n")["findings"][0]
        self.assertNotEqual(first["line"], moved["line"])
        self.assertEqual(first["id"], moved["id"])

    def test_finding_id_differs_by_file(self):
        finding = self.scan(f"KEY = '{FAKE_AWS_KEY}'\n", "a.py")[0]
        other = dict(finding, file="b.py")
        self.assertNotEqual(
            report.finding_id("acme/app", finding), report.finding_id("acme/app", other)
        )

    def test_remote_credentials_are_dropped(self):
        for remote, expected in [
            ("https://x-access-token:ghs_secret@github.com/acme/app.git", "acme/app"),
            ("git@github.com:acme/app.git", "acme/app"),
            ("https://github.com/acme/app", "acme/app"),
            (
                "https://user:pw@gitlab.example.com/acme/app.git",
                "https://gitlab.example.com/acme/app.git",
            ),
        ]:
            with self.subTest(remote=remote):
                self.assertEqual(expected, report.normalise_repository(remote))

    def test_actions_metadata(self):
        env = {
            "GITHUB_ACTIONS": "true",
            "GITHUB_REPOSITORY": "acme/app",
            "GITHUB_SHA": "cafe",
            "GITHUB_REF": "refs/pull/7/merge",
            "GITHUB_WORKFLOW": "ci",
            "GITHUB_RUN_ID": "99",
            "GITHUB_RUN_ATTEMPT": "2",
        }
        with patch.dict(os.environ, env, clear=True):
            meta = report.scan_metadata(".", "r")
        self.assertEqual(
            ("acme/app", "cafe", "refs/pull/7/merge", "ci", 99, 2),
            (
                meta["repository"],
                meta["commit"],
                meta["ref"],
                meta["workflow"],
                meta["run_id"],
                meta["run_attempt"],
            ),
        )


class TestRecords(TestReport):
    def columns(self):
        return [c["name"] for c in report.load_record_schema()]

    def test_one_row_per_identifier(self):
        built = self.build(f"AWS_ACCESS_KEY_ID={FAKE_AWS_KEY}\n")
        rows = report.to_records(built)
        self.assertEqual(len(built["findings"][0]["identifiers"]), len(rows))
        for row in rows:
            self.assertEqual(self.columns(), list(row))
            self.assertEqual("AWS_KEY_ID", row["rule"])
        self.assertIn(FAKE_AWS_KEY, {r["identifier_value"] for r in rows})

    def test_clean_scan_leaves_one_row(self):
        (row,) = report.to_records(self.build("nothing to see\n"))
        self.assertEqual("pass", row["verdict"])
        self.assertIsNone(row["finding_id"])

    def test_ignored_findings_leave_no_row(self):
        built = self.build('ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        self.assertTrue(built["findings"], "the JSON report still lists it")
        (row,) = report.to_records(built)
        self.assertIsNone(row["finding_id"])

    def test_rows_carry_no_context_or_secret(self):
        secret = "ghp_" + _fill(ALNUM, 36)
        rows = report.to_records(self.build(f"x = '{FAKE_AWS_KEY}'  # {secret}\n"))
        self.assertNotIn("context", self.columns())
        self.assertNotIn(secret, json.dumps(rows))

    def test_types_match_the_schema(self):
        types = {c["name"]: c["type"] for c in report.load_record_schema()}
        python = {"VARCHAR": str, "INT64": int, "TIMESTAMP": str, "BOOLEAN": bool}
        for row in report.to_records(self.build(SERVICE_ACCOUNT_FILE)):
            for column, value in row.items():
                if value is not None:
                    self.assertIsInstance(value, python[types[column]], column)


class TestCommandLine(unittest.TestCase):
    def test_json_and_records_are_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "repo")
            os.makedirs(target)
            with open(os.path.join(target, ".env"), "w", encoding="utf-8") as f:
                f.write(f"AWS_ACCESS_KEY_ID={FAKE_AWS_KEY}\n")
            out_json = os.path.join(tmp, "report.json")
            out_rows = os.path.join(tmp, "rows.jsonl")
            env = {k: v for k, v in os.environ.items() if not k.startswith("GITHUB_")}
            result = subprocess.run(
                [
                    sys.executable,
                    os.path.join(ROOT, "run.py"),
                    "--path",
                    target,
                    "--no-color",
                    "--json",
                    out_json,
                    "--records",
                    out_rows,
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(1, result.returncode, result.stdout + result.stderr)
            with open(out_json, encoding="utf-8") as f:
                built = json.load(f)
            self.assertEqual(1, built["schema_version"])
            self.assertEqual(".env", built["findings"][0]["file"])
            self.assertNotIn(tmp, json.dumps(built))
            with open(out_rows, encoding="utf-8") as f:
                rows = [json.loads(line) for line in f]
            self.assertTrue(rows)
            self.assertTrue(all(r["finding_id"] == built["findings"][0]["id"] for r in rows))


if __name__ == "__main__":
    unittest.main(verbosity=2)
