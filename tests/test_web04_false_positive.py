import tempfile
import unittest
from pathlib import Path

from core.vulnerability_scanner import VulnerabilityScanner


def _web04(findings):
    return [f for f in findings if f["pattern_id"] == "WEB-04"]


class TestWeb04FalsePositive(unittest.TestCase):
    def _tmp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def test_web04_ignores_quoted_identifier(self):
        tmp = self._tmp()
        (tmp / "quoted.ts").write_text(
            "await pool.query(`CREATE SCHEMA IF NOT EXISTS "
            "${quotePostgresIdentifier(schema)}`);\n",
            encoding="utf-8")
        findings = VulnerabilityScanner().scan_directory(tmp)
        self.assertEqual(_web04(findings), [])

    def test_web04_still_flags_raw_interpolation(self):
        tmp = self._tmp()
        (tmp / "app.ts").write_text(
            "await pool.query(`SELECT * FROM t WHERE id = ${userId}`);\n",
            encoding="utf-8")
        findings = VulnerabilityScanner().scan_directory(tmp)
        self.assertEqual(len(_web04(findings)), 1)

    def test_web04_ignores_test_utils_dirs(self):
        tmp = self._tmp()
        sub = tmp / "test-utils"
        sub.mkdir()
        (sub / "test-instance.ts").write_text(
            "pool.query(`CREATE SCHEMA IF NOT EXISTS ${postgresSchema}`);\n",
            encoding="utf-8")
        findings = VulnerabilityScanner().scan_directory(tmp)
        self.assertEqual(_web04(findings), [])

    def test_web04_still_flags_non_allowlisted_quote_name(self):
        tmp = self._tmp()
        (tmp / "evil.ts").write_text(
            "await pool.query(`CREATE SCHEMA ${fakeQuoteIdentifier(s)}`);\n",
            encoding="utf-8")
        findings = VulnerabilityScanner().scan_directory(tmp)
        self.assertEqual(len(_web04(findings)), 1)

    def test_web04_quoted_later_does_not_suppress_earlier_raw(self):
        tmp = self._tmp()
        target = tmp / "mixed.ts"
        target.write_text(
            "await pool.query(`SELECT * FROM t WHERE id = ${userId}`);\n"
            "await pool.query(`CREATE SCHEMA "
            "${quotePostgresIdentifier(schema)}`);\n",
            encoding="utf-8")
        findings = VulnerabilityScanner().scan_file(target)
        self.assertEqual(len(_web04(findings)), 1)

    def test_web04_mixed_interpolations_still_flagged(self):
        tmp = self._tmp()
        (tmp / "mixed2.ts").write_text(
            "await pool.query(`CREATE SCHEMA "
            "${quotePostgresIdentifier(s)}${raw}`);\n",
            encoding="utf-8")
        findings = VulnerabilityScanner().scan_directory(tmp)
        self.assertEqual(len(_web04(findings)), 1)

    def test_web04_multiline_template_raw_later_still_flagged(self):
        tmp = self._tmp()
        (tmp / "multi.ts").write_text(
            "await pool.query(`\n"
            "CREATE SCHEMA ${quotePostgresIdentifier(schema)};\n"
            "SELECT * FROM t WHERE id = ${userId}\n"
            "`);\n",
            encoding="utf-8")
        findings = VulnerabilityScanner().scan_directory(tmp)
        self.assertEqual(len(_web04(findings)), 1)

    def test_web04_concat_bypass_still_flagged(self):
        tmp = self._tmp()
        (tmp / "concat.ts").write_text(
            "await pool.query(`CREATE SCHEMA "
            "${quotePostgresIdentifier(s) + raw}`);\n",
            encoding="utf-8")
        findings = VulnerabilityScanner().scan_directory(tmp)
        self.assertEqual(len(_web04(findings)), 1)

    def test_web04_operator_argument_still_flagged(self):
        tmp = self._tmp()
        (tmp / "argop.ts").write_text(
            "await pool.query(`CREATE SCHEMA "
            "${quotePostgresIdentifier(s + suffix)}`);\n",
            encoding="utf-8")
        findings = VulnerabilityScanner().scan_directory(tmp)
        self.assertEqual(len(_web04(findings)), 1)
