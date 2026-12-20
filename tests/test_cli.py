"""End-to-end tests for the command line interface."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
ALL_RULE_IDS = [f"NMP-{number:03d}" for number in range(1, 17)]


def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "nmapreport", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "nmapreport 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_unknown_command_is_usage_error(self):
        proc = run_cli("frobnicate")
        self.assertEqual(proc.returncode, 2)


class ParseExitCodeTests(unittest.TestCase):
    def test_web_server_exits_zero_at_default_threshold(self):
        proc = run_cli("parse", "examples/web-server.xml")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("nmapreport 1.0.0: examples/web-server.xml: 1 host (1 up, 0 down), 3 open ports, 1 finding", proc.stdout)
        self.assertIn("[LOW] NMP-008 Cleartext HTTP service exposed", proc.stdout)

    def test_web_server_fails_at_low_threshold(self):
        proc = run_cli("parse", "examples/web-server.xml", "--min-severity", "low")
        self.assertEqual(proc.returncode, 1)

    def test_exposed_db_exits_one(self):
        proc = run_cli("parse", "examples/exposed-db.xml")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("16 open ports, 18 findings (critical 5, high 7, medium 4, low 2)", proc.stdout)
        self.assertIn("[CRITICAL] NMP-001 Telnet service exposed - 10.0.0.9 23/tcp", proc.stdout)

    def test_mixed_network_exits_one(self):
        proc = run_cli("parse", "examples/mixed-network.xml")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("4 hosts (3 up, 1 down), 23 open ports, 5 findings", proc.stdout)
        self.assertIn("[HIGH] NMP-011 Known-vulnerable service version - 10.0.0.5 80/tcp", proc.stdout)
        self.assertIn("10.0.0.99 down", proc.stdout)

    def test_legacy_network_exits_one(self):
        proc = run_cli("parse", "examples/legacy-network.xml")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("3 hosts (3 up, 0 down), 15 open ports, 18 findings", proc.stdout)
        self.assertIn("[CRITICAL] NMP-016 Container or cluster API exposed", proc.stdout)

    def test_mixed_network_passes_at_critical_threshold(self):
        proc = run_cli("parse", "examples/mixed-network.xml", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("5 findings", proc.stdout)

    def test_web_server_passes_at_critical_threshold(self):
        proc = run_cli("parse", "examples/web-server.xml", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)

    def test_exposed_db_fails_at_critical_threshold(self):
        proc = run_cli("parse", "examples/exposed-db.xml", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 1)

    def test_invalid_min_severity_is_usage_error(self):
        proc = run_cli("parse", "examples/web-server.xml", "--min-severity", "severe")
        self.assertEqual(proc.returncode, 2)


class ReportOutputTests(unittest.TestCase):
    def test_json_format_stdout(self):
        proc = run_cli("parse", "examples/exposed-db.xml", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["tool"], "nmapreport")
        self.assertEqual(report["summary"]["total"], 18)
        self.assertEqual(len(report["findings"]), 18)
        self.assertEqual(report["summary"]["hosts_up"], 1)

    def test_json_format_clean_scan(self):
        markup = (
            '<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap -sV"><host><status state="up"/>'
            '<address addr="10.0.0.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="22">'
            '<state state="open"/><service name="ssh" product="OpenSSH" version="9.6p1"/></port></ports></host>'
            '<runstats><finished elapsed="1.0"/></runstats></nmaprun>'
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "clean.xml"
            path.write_text(markup, encoding="utf-8")
            proc = run_cli("parse", str(path), "--format", "json")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["total"], 0)

    def test_output_file_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            proc = run_cli("parse", "examples/exposed-db.xml", "--format", "json", "-o", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["total"], 18)

    def test_output_file_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.txt"
            proc = run_cli("parse", "examples/legacy-network.xml", "-o", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            text = out.read_text(encoding="utf-8")
        self.assertIn("nmapreport 1.0.0: examples/legacy-network.xml", text)

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nope" / "report.txt"
            proc = run_cli("parse", "examples/web-server.xml", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("parse", "examples/web-server.xml", "--format", "yaml")
        self.assertEqual(proc.returncode, 2)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_path_exits_two(self):
        proc = run_cli("parse", "examples/does-not-exist.xml")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("nmapreport: error:", proc.stderr)
        self.assertIn("no such file or directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_directory_path_exits_two(self):
        proc = run_cli("parse", "examples")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("is a directory", proc.stderr)

    def test_invalid_xml_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.xml"
            bad.write_text("<nmaprun><host>", encoding="utf-8")
            proc = run_cli("parse", str(bad))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid XML", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_wrong_root_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            wrong = Path(tmp) / "wrong.xml"
            wrong.write_text("<report/>", encoding="utf-8")
            proc = run_cli("parse", str(wrong))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("root element must be <nmaprun>", proc.stderr)

    def test_empty_file_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.xml"
            empty.write_text("", encoding="utf-8")
            proc = run_cli("parse", str(empty))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("file is empty", proc.stderr)

    def test_bad_portid_exits_two(self):
        markup = '<nmaprun><host><status state="up"/><ports><port portid="ftp"><state state="open"/></port></ports></host></nmaprun>'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad-port.xml"
            path.write_text(markup, encoding="utf-8")
            proc = run_cli("parse", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("portid must be an integer", proc.stderr)


class RulesCommandTests(unittest.TestCase):
    def test_rules_command_lists_all_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)
        self.assertIn("Telnet service exposed", proc.stdout)
        self.assertEqual(proc.stdout.count("Fix:"), 16)

    def test_rules_command_has_no_stderr(self):
        proc = run_cli("rules")
        self.assertEqual(proc.stderr, "")


if __name__ == "__main__":
    unittest.main()
