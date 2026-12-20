"""Tests for the text and JSON renderers."""

import json
import unittest
from pathlib import Path

from nmapreport import __version__
from nmapreport.formats import (
    FORMATS,
    build_report,
    format_json,
    format_rules_text,
    format_text,
    render,
)
from nmapreport.models import ScanResult
from nmapreport.parser import parse_scan
from nmapreport.rules import RULES, evaluate_scan
from support import host_xml, port_xml, scan_for

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
SSH = port_xml(22, service="ssh", product="OpenSSH", version="9.6p1")


def result_for(*host_parts, args="nmap -sV target", start="1766200000", elapsed="1.25", file="test.xml"):
    parsed = scan_for(*host_parts, args=args, start=start, elapsed=elapsed)
    findings = evaluate_scan(parsed.hosts, file)
    return ScanResult(file=file, scan_info=parsed.scan_info, hosts=parsed.hosts, findings=tuple(findings))


def example_result(name):
    path = EXAMPLES / name
    label = f"examples/{name}"
    parsed = parse_scan(path.read_text(encoding="utf-8"), label)
    findings = evaluate_scan(parsed.hosts, label)
    return ScanResult(file=label, scan_info=parsed.scan_info, hosts=parsed.hosts, findings=tuple(findings))


class TextHeaderTests(unittest.TestCase):
    def test_web_server_header(self):
        text = format_text(example_result("web-server.xml"))
        first = text.splitlines()[0]
        self.assertEqual(
            first,
            "nmapreport 1.0.0: examples/web-server.xml: 1 host (1 up, 0 down), "
            "3 open ports, 1 finding (critical 0, high 0, medium 0, low 1)",
        )

    def test_mixed_network_header(self):
        first = format_text(example_result("mixed-network.xml")).splitlines()[0]
        self.assertEqual(
            first,
            "nmapreport 1.0.0: examples/mixed-network.xml: 4 hosts (3 up, 1 down), "
            "23 open ports, 5 findings (critical 0, high 2, medium 1, low 2)",
        )

    def test_exposed_db_header(self):
        first = format_text(example_result("exposed-db.xml")).splitlines()[0]
        self.assertIn("1 host (1 up, 0 down), 16 open ports, 18 findings (critical 5, high 7, medium 4, low 2)", first)

    def test_version_in_header(self):
        text = format_text(result_for())
        self.assertIn(f"nmapreport {__version__}:", text)

    def test_empty_scan_header(self):
        result = ScanResult(file="empty.xml")
        lines = format_text(result).splitlines()
        self.assertEqual(lines[0], "nmapreport 1.0.0: empty.xml: 0 hosts (0 up, 0 down), 0 open ports, 0 findings (critical 0, high 0, medium 0, low 0)")

    def test_empty_scan_message(self):
        text = format_text(ScanResult(file="empty.xml"))
        self.assertIn("Hosts:\n  (no hosts in scan)", text)
        self.assertIn("No findings.", text)
        self.assertNotIn("Services:", text)

    def test_plural_one_finding(self):
        self.assertIn("1 finding", format_text(result_for(host_xml(ports=(port_xml(23, service="telnet"),)))))

    def test_plural_multiple_findings(self):
        markup = host_xml(ports=(port_xml(23, service="telnet"), port_xml(21, service="ftp")))
        self.assertIn("2 findings", format_text(result_for(markup)))


class TextHostTests(unittest.TestCase):
    def test_web_server_host_line(self):
        text = format_text(example_result("web-server.xml"))
        self.assertIn(
            "  10.0.0.5 (web01.example.com) up - 3 open: 22/tcp ssh (OpenSSH 9.6p1), "
            "80/tcp http (Apache httpd 2.4.61), 443/tcp http (Apache httpd 2.4.61)",
            text,
        )

    def test_down_host_line(self):
        text = format_text(example_result("mixed-network.xml"))
        self.assertIn("  10.0.0.99 down", text)

    def test_up_host_with_no_open_ports_line(self):
        text = format_text(example_result("mixed-network.xml"))
        self.assertIn("  10.0.0.50 (printer.local) up - no open ports", text)

    def test_host_without_hostname(self):
        text = format_text(result_for(host_xml("10.0.0.20", ports=(SSH,))))
        self.assertIn("  10.0.0.20 up - 1 open: 22/tcp ssh (OpenSSH 9.6p1)", text)

    def test_host_without_address(self):
        text = format_text(result_for(host_xml(address="", ports=(SSH,))))
        self.assertIn("  host-1 up - 1 open:", text)

    def test_port_without_service_shows_unknown(self):
        text = format_text(result_for(host_xml(ports=(port_xml(9999),))))
        self.assertIn("9999/tcp unknown", text)

    def test_port_banner_absent_no_parentheses(self):
        text = format_text(result_for(host_xml(ports=(port_xml(23, service="telnet"),))))
        self.assertIn("23/tcp telnet", text)
        self.assertNotIn("23/tcp telnet (", text)

    def test_udp_port_line(self):
        text = format_text(result_for(host_xml(ports=(port_xml(69, protocol="udp", service="tftp"),))))
        self.assertIn("69/udp tftp", text)

    def test_hosts_heading(self):
        lines = format_text(example_result("mixed-network.xml")).splitlines()
        self.assertEqual(lines[1], "")
        self.assertEqual(lines[2], "Hosts:")


class TextServicesTests(unittest.TestCase):
    def test_services_line_for_web_server(self):
        text = format_text(example_result("web-server.xml"))
        self.assertIn("Services: 22/tcp ssh x1; 80/tcp http x1; 443/tcp http x1", text)

    def test_services_grouping_across_hosts(self):
        markup = host_xml("10.0.0.1", ports=(SSH,)) + host_xml("10.0.0.2", ports=(SSH, port_xml(80, service="http")))
        text = format_text(result_for(markup))
        self.assertIn("Services: 22/tcp ssh x2; 80/tcp http x1", text)

    def test_services_line_only_when_open_ports_exist(self):
        text = format_text(result_for(host_xml(ports=(port_xml(22, state="closed"),))))
        self.assertNotIn("Services:", text)

    def test_services_unknown_name(self):
        text = format_text(result_for(host_xml(ports=(port_xml(9999),))))
        self.assertIn("Services: 9999/tcp unknown x1", text)


class TextFindingTests(unittest.TestCase):
    def test_finding_first_line(self):
        text = format_text(example_result("exposed-db.xml"))
        self.assertIn("[CRITICAL] NMP-001 Telnet service exposed - 10.0.0.9 23/tcp", text)

    def test_finding_block_detail_evidence_fix(self):
        text = format_text(result_for(host_xml(ports=(port_xml(21, service="ftp", product="vsftpd", version="2.3.4"),))))
        self.assertIn("  FTP is open on 21/tcp (cleartext file transfer).", text)
        self.assertIn("  Evidence: port=21; protocol=tcp; service=ftp; product=vsftpd; version=2.3.4", text)
        self.assertIn("  Fix: Replace FTP with SFTP or FTPS", text)

    def test_host_level_finding_line(self):
        text = format_text(example_result("mixed-network.xml"))
        self.assertIn("[MEDIUM] NMP-010 Many open ports on one host - 10.0.0.20", text)

    def test_low_finding_shown(self):
        text = format_text(example_result("web-server.xml"))
        self.assertIn("[LOW] NMP-008 Cleartext HTTP service exposed - 10.0.0.5 80/tcp", text)

    def test_no_findings_message_once(self):
        text = format_text(result_for(host_xml(ports=(SSH,))))
        self.assertEqual(text.count("No findings."), 1)
        self.assertTrue(text.endswith("No findings.\n"))

    def test_text_ends_with_single_newline(self):
        text = format_text(example_result("exposed-db.xml"))
        self.assertTrue(text.endswith("\n"))
        self.assertFalse(text.endswith("\n\n"))

    def test_evidence_non_string_values_are_json(self):
        markup = host_xml("10.0.0.20", ports=tuple(port_xml(8000 + i, service="http-alt") for i in range(20)))
        text = format_text(result_for(markup))
        self.assertIn("  Evidence: open_ports=20", text)

    def test_finding_sections_separated_by_blank_line(self):
        text = format_text(result_for(host_xml(ports=(port_xml(23, service="telnet"), port_xml(21, service="ftp")))))
        self.assertIn("23/tcp\n  Telnet is open on 23/tcp (cleartext remote administration).\n", text)


class JsonReportTests(unittest.TestCase):
    def test_top_level_keys_in_order(self):
        report = build_report(example_result("web-server.xml"))
        self.assertEqual(list(report.keys()), ["tool", "version", "file", "scan", "summary", "services", "hosts", "findings"])

    def test_report_metadata(self):
        report = build_report(example_result("web-server.xml"))
        self.assertEqual(report["tool"], "nmapreport")
        self.assertEqual(report["version"], __version__)
        self.assertEqual(report["file"], "examples/web-server.xml")

    def test_scan_section(self):
        report = build_report(example_result("web-server.xml"))
        self.assertEqual(
            report["scan"],
            {"scanner": "nmap", "args": "nmap -sV -oX examples/web-server.xml 10.0.0.5", "start": 1766200000, "elapsed": 9.42},
        )

    def test_summary_web_server(self):
        summary = build_report(example_result("web-server.xml"))["summary"]
        self.assertEqual(
            summary,
            {"hosts_scanned": 1, "hosts_up": 1, "hosts_down": 0, "open_ports": 3, "total": 1, "critical": 0, "high": 0, "medium": 0, "low": 1},
        )

    def test_summary_mixed_network(self):
        summary = build_report(example_result("mixed-network.xml"))["summary"]
        self.assertEqual(
            summary,
            {"hosts_scanned": 4, "hosts_up": 3, "hosts_down": 1, "open_ports": 23, "total": 5, "critical": 0, "high": 2, "medium": 1, "low": 2},
        )

    def test_summary_keys_in_order(self):
        summary = build_report(result_for())["summary"]
        self.assertEqual(
            list(summary.keys()),
            ["hosts_scanned", "hosts_up", "hosts_down", "open_ports", "total", "critical", "high", "medium", "low"],
        )

    def test_zero_findings_summary(self):
        report = build_report(result_for(host_xml(ports=(SSH,))))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["total"], 0)
        self.assertEqual(report["summary"]["high"], 0)

    def test_services_breakdown_shape_and_values(self):
        services = build_report(example_result("web-server.xml"))["services"]
        self.assertEqual(services[0], {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH", "version": "9.6p1", "hosts": 1})
        self.assertEqual([s["port"] for s in services], [22, 80, 443])

    def test_services_grouping_counts(self):
        markup = host_xml("10.0.0.1", ports=(SSH,)) + host_xml("10.0.0.2", ports=(SSH, port_xml(80, service="http")))
        services = build_report(result_for(markup))["services"]
        self.assertEqual(services[0]["port"], 22)
        self.assertEqual(services[0]["hosts"], 2)
        self.assertEqual(services[1]["port"], 80)
        self.assertEqual(services[1]["hosts"], 1)

    def test_host_entry_keys(self):
        host = build_report(example_result("web-server.xml"))["hosts"][0]
        self.assertEqual(list(host.keys()), ["address", "ipv6", "mac", "hostnames", "status", "open_ports", "open_port_count", "os_matches"])

    def test_host_entry_values(self):
        host = build_report(example_result("web-server.xml"))["hosts"][0]
        self.assertEqual(host["address"], "10.0.0.5")
        self.assertEqual(host["mac"], "00:16:3E:AA:BB:CC")
        self.assertEqual(host["hostnames"], ["web01.example.com"])
        self.assertEqual(host["status"], "up")
        self.assertEqual(host["open_port_count"], 3)
        self.assertEqual(host["os_matches"], ["Linux 4.15 - 5.8", "Linux 5.0 - 5.4"])

    def test_host_open_ports_exclude_closed(self):
        report = build_report(example_result("web-server.xml"))
        ports = [p["port"] for p in report["hosts"][0]["open_ports"]]
        self.assertEqual(ports, [22, 80, 443])
        self.assertNotIn(3306, ports)
        self.assertNotIn(8080, ports)

    def test_host_entry_port_fields(self):
        port = build_report(example_result("web-server.xml"))["hosts"][0]["open_ports"][0]
        self.assertEqual(
            port,
            {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "product": "OpenSSH", "version": "9.6p1", "extrainfo": "Ubuntu Linux; protocol 2.0", "tunnel": "", "cpes": ["cpe:/a:openbsd:openssh:9.6p1", "cpe:/o:linux:linux_kernel"]},
        )

    def test_down_host_in_report(self):
        hosts = build_report(example_result("mixed-network.xml"))["hosts"]
        self.assertEqual(hosts[3]["status"], "down")
        self.assertEqual(hosts[3]["address"], "10.0.0.99")
        self.assertEqual(hosts[3]["open_ports"], [])

    def test_finding_shape(self):
        finding = build_report(example_result("exposed-db.xml"))["findings"][0]
        self.assertEqual(
            list(finding.keys()),
            ["rule_id", "severity", "file", "host", "port", "title", "detail", "remediation", "evidence"],
        )
        self.assertEqual(finding["rule_id"], "NMP-001")
        self.assertEqual(finding["severity"], "critical")
        self.assertEqual(finding["file"], "examples/exposed-db.xml")
        self.assertEqual(finding["host"], "10.0.0.9")
        self.assertEqual(finding["port"], "23/tcp")

    def test_finding_evidence_dict(self):
        finding = build_report(example_result("exposed-db.xml"))["findings"][0]
        self.assertEqual(findings_evidence(finding), {"port": 23, "protocol": "tcp", "service": "telnet", "product": "Linux telnetd"})

    def test_json_round_trip(self):
        result = example_result("exposed-db.xml")
        text = format_json(result)
        self.assertEqual(json.loads(text), build_report(result))
        self.assertTrue(text.endswith("\n"))

    def test_empty_scan_report(self):
        report = build_report(ScanResult(file="empty.xml"))
        self.assertEqual(report["hosts"], [])
        self.assertEqual(report["services"], [])
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["hosts_scanned"], 0)


def findings_evidence(finding):
    return finding["evidence"]


class RulesTextTests(unittest.TestCase):
    def test_lists_every_rule_once(self):
        text = format_rules_text()
        for rule in RULES:
            self.assertEqual(text.count(rule.id), 1, rule.id)

    def test_rule_line_format(self):
        text = format_rules_text()
        self.assertIn("NMP-001  critical  Telnet service exposed", text)
        self.assertIn("NMP-008  low       Cleartext HTTP service exposed", text)

    def test_rules_have_description_and_fix(self):
        text = format_rules_text()
        self.assertEqual(text.count("Fix:"), len(RULES))
        for rule in RULES:
            self.assertIn(rule.remediation, text)

    def test_rules_text_ends_with_newline(self):
        self.assertTrue(format_rules_text().endswith("\n"))


class RenderDispatchTests(unittest.TestCase):
    def test_formats_tuple(self):
        self.assertEqual(FORMATS, ("text", "json"))

    def test_render_text(self):
        result = example_result("web-server.xml")
        self.assertEqual(render(result, "text"), format_text(result))

    def test_render_json(self):
        result = example_result("web-server.xml")
        self.assertEqual(render(result, "json"), format_json(result))

    def test_render_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(example_result("web-server.xml"), "sarif")


if __name__ == "__main__":
    unittest.main()
