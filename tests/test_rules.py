"""Tests for the nmapreport rule catalog and evaluation engine."""

import unittest
from pathlib import Path

from nmapreport.models import Port
from nmapreport.parser import parse_scan
from nmapreport.rules import (
    MANY_PORTS_THRESHOLD,
    RULES,
    RULES_BY_ID,
    evaluate_host,
    evaluate_scan,
    known_vulnerable_reason,
    outdated_reason,
)
from support import findings_for_port, host_xml, ids, port_xml, scan_for

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
ALL_IDS = [f"NMP-{number:03d}" for number in range(1, 17)]
CLEAN_SSH = port_xml(22, service="ssh", product="OpenSSH", version="9.6p1")


def has_rule(port_markup, rule_id):
    return rule_id in ids(findings_for_port(port_markup))


class RuleCatalogTests(unittest.TestCase):
    def test_rule_count(self):
        self.assertEqual(len(RULES), 16)

    def test_rule_ids_in_catalog_order(self):
        self.assertEqual([rule.id for rule in RULES], ALL_IDS)

    def test_rule_ids_unique(self):
        self.assertEqual(len({rule.id for rule in RULES}), len(RULES))

    def test_rules_by_id_matches_catalog(self):
        self.assertEqual(set(RULES_BY_ID), set(ALL_IDS))
        for rule in RULES:
            self.assertIs(RULES_BY_ID[rule.id], rule)

    def test_severities_are_valid(self):
        for rule in RULES:
            self.assertIn(rule.severity, ("critical", "high", "medium", "low"), rule.id)

    def test_expected_severity_mapping(self):
        expected = {
            "NMP-001": "critical",
            "NMP-002": "high",
            "NMP-003": "high",
            "NMP-004": "high",
            "NMP-005": "high",
            "NMP-006": "high",
            "NMP-007": "critical",
            "NMP-008": "low",
            "NMP-009": "high",
            "NMP-010": "medium",
            "NMP-011": "high",
            "NMP-012": "medium",
            "NMP-013": "low",
            "NMP-014": "low",
            "NMP-015": "medium",
            "NMP-016": "critical",
        }
        self.assertEqual({rule.id: rule.severity for rule in RULES}, expected)

    def test_every_rule_has_text_and_tags(self):
        for rule in RULES:
            self.assertTrue(rule.title)
            self.assertTrue(rule.description)
            self.assertTrue(rule.remediation)
            self.assertTrue(rule.tags)
            self.assertRegex(rule.id, r"^NMP-\d{3}$")

    def test_every_rule_has_numeric_security_severity(self):
        for rule in RULES:
            self.assertGreater(float(rule.security_severity), 0.0, rule.id)

    def test_many_ports_threshold(self):
        self.assertEqual(MANY_PORTS_THRESHOLD, 20)


class RemoteAccessRuleTests(unittest.TestCase):
    def test_telnet_open_is_flagged(self):
        findings = findings_for_port(port_xml(23, service="telnet", product="Linux telnetd"))
        self.assertEqual(ids(findings), ["NMP-001"])
        finding = findings[0]
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.host, "10.0.0.5")
        self.assertEqual(finding.port, "23/tcp")
        self.assertEqual(finding.title, "Telnet service exposed")
        self.assertEqual(finding.evidence["service"], "telnet")
        self.assertEqual(finding.evidence["product"], "Linux telnetd")

    def test_telnet_udp_not_flagged(self):
        self.assertFalse(has_rule(port_xml(23, protocol="udp", service="telnet"), "NMP-001"))

    def test_telnet_closed_not_flagged(self):
        self.assertFalse(has_rule(port_xml(23, state="closed"), "NMP-001"))

    def test_telnet_filtered_not_flagged(self):
        self.assertFalse(has_rule(port_xml(23, state="filtered"), "NMP-001"))

    def test_ftp_open_is_flagged(self):
        findings = findings_for_port(port_xml(21, service="ftp"))
        self.assertEqual(ids(findings), ["NMP-002"])
        self.assertEqual(findings[0].severity, "high")

    def test_ftp_udp_not_flagged(self):
        self.assertFalse(has_rule(port_xml(21, protocol="udp", service="ftp"), "NMP-002"))

    def test_ftp_other_port_not_flagged(self):
        self.assertFalse(has_rule(port_xml(2121, service="ftp"), "NMP-002"))

    def test_smb_445_is_flagged(self):
        findings = findings_for_port(port_xml(445, service="microsoft-ds"))
        self.assertEqual(ids(findings), ["NMP-003"])
        self.assertIn("SMB is open on 445/tcp", findings[0].detail)

    def test_netbios_139_is_flagged(self):
        findings = findings_for_port(port_xml(139, service="netbios-ssn"))
        self.assertEqual(ids(findings), ["NMP-003"])
        self.assertIn("NetBIOS session service", findings[0].detail)

    def test_smb_udp_not_flagged(self):
        self.assertFalse(has_rule(port_xml(445, protocol="udp"), "NMP-003"))
        self.assertFalse(has_rule(port_xml(139, protocol="udp"), "NMP-003"))

    def test_smb_other_port_not_flagged(self):
        self.assertFalse(has_rule(port_xml(446, service="microsoft-ds"), "NMP-003"))

    def test_rdp_is_flagged(self):
        findings = findings_for_port(port_xml(3389, service="ms-wbt-server"))
        self.assertEqual(ids(findings), ["NMP-004"])

    def test_rdp_udp_not_flagged(self):
        self.assertFalse(has_rule(port_xml(3389, protocol="udp"), "NMP-004"))

    def test_rdp_closed_not_flagged(self):
        self.assertFalse(has_rule(port_xml(3389, state="closed"), "NMP-004"))

    def test_vnc_5900_is_flagged(self):
        findings = findings_for_port(port_xml(5900, service="vnc"))
        self.assertEqual(ids(findings), ["NMP-005"])
        self.assertEqual(findings[0].severity, "high")

    def test_vnc_upper_boundary_5999_is_flagged(self):
        self.assertTrue(has_rule(port_xml(5999, service="vnc"), "NMP-005"))

    def test_vnc_below_range_5899_not_flagged(self):
        self.assertFalse(has_rule(port_xml(5899, service="vnc"), "NMP-005"))

    def test_vnc_above_range_6000_not_flagged(self):
        self.assertFalse(has_rule(port_xml(6000, service="vnc"), "NMP-005"))

    def test_vnc_udp_not_flagged(self):
        self.assertFalse(has_rule(port_xml(5900, protocol="udp", service="vnc"), "NMP-005"))

    def test_vnc_closed_not_flagged(self):
        self.assertFalse(has_rule(port_xml(5900, state="closed", service="vnc"), "NMP-005"))


class DataServiceRuleTests(unittest.TestCase):
    def test_database_ports_flagged(self):
        for port, expected in ((3306, "MySQL/MariaDB"), (5432, "PostgreSQL"), (1433, "Microsoft SQL Server"), (1521, "Oracle Database"), (5984, "CouchDB")):
            with self.subTest(port=port):
                findings = findings_for_port(port_xml(port, service="db"))
                self.assertIn("NMP-006", ids(findings))
                detail = [f for f in findings if f.rule_id == "NMP-006"][0].detail
                self.assertIn(expected, detail)
                self.assertIn(f"{port}/tcp", detail)

    def test_couchdb_5984_does_not_trigger_vnc(self):
        findings = findings_for_port(port_xml(5984, service="http", product="CouchDB", version="3.3.2"))
        self.assertEqual(ids(findings), ["NMP-006"])

    def test_non_database_port_not_flagged(self):
        self.assertFalse(has_rule(port_xml(3307, service="mysql"), "NMP-006"))

    def test_database_udp_not_flagged(self):
        self.assertFalse(has_rule(port_xml(3306, protocol="udp"), "NMP-006"))

    def test_database_closed_not_flagged(self):
        self.assertFalse(has_rule(port_xml(3306, state="closed"), "NMP-006"))

    def test_datastore_ports_flagged(self):
        for port, expected in ((6379, "Redis"), (27017, "MongoDB"), (9200, "Elasticsearch"), (11211, "Memcached")):
            with self.subTest(port=port):
                findings = findings_for_port(port_xml(port, service="store"))
                self.assertIn("NMP-007", ids(findings))
                detail = [f for f in findings if f.rule_id == "NMP-007"][0].detail
                self.assertIn(expected, detail)
                self.assertEqual(findings[0].severity, "critical")

    def test_non_datastore_port_not_flagged(self):
        self.assertFalse(has_rule(port_xml(6378, service="redis"), "NMP-007"))

    def test_datastore_udp_not_flagged(self):
        self.assertFalse(has_rule(port_xml(11211, protocol="udp"), "NMP-007"))

    def test_http_80_is_flagged_low(self):
        findings = findings_for_port(port_xml(80, service="http"))
        self.assertEqual(ids(findings), ["NMP-008"])
        self.assertEqual(findings[0].severity, "low")

    def test_http_alternate_port_not_flagged(self):
        self.assertFalse(has_rule(port_xml(8080, service="http"), "NMP-008"))

    def test_https_port_not_flagged(self):
        self.assertFalse(has_rule(port_xml(443, service="http", tunnel="ssl"), "NMP-008"))

    def test_http_udp_not_flagged(self):
        self.assertFalse(has_rule(port_xml(80, protocol="udp"), "NMP-008"))


class LegacyAndMailRuleTests(unittest.TestCase):
    def test_legacy_ports_flagged(self):
        for port, protocol, name in ((512, "tcp", "rexec"), (513, "tcp", "rlogin"), (514, "tcp", "rsh"), (69, "udp", "TFTP")):
            with self.subTest(port=port, protocol=protocol):
                findings = findings_for_port(port_xml(port, protocol=protocol, service=name))
                self.assertIn("NMP-009", ids(findings))
                detail = [f for f in findings if f.rule_id == "NMP-009"][0].detail
                self.assertIn(name, detail)

    def test_tftp_tcp_not_flagged(self):
        self.assertFalse(has_rule(port_xml(69, protocol="tcp", service="tftp"), "NMP-009"))

    def test_rsh_udp_not_flagged(self):
        self.assertFalse(has_rule(port_xml(514, protocol="udp", service="exec"), "NMP-009"))

    def test_other_legacy_port_not_flagged(self):
        self.assertFalse(has_rule(port_xml(515, service="printer"), "NMP-009"))

    def test_pop3_cleartext_flagged(self):
        findings = findings_for_port(port_xml(110, service="pop3"))
        self.assertEqual(ids(findings), ["NMP-015"])
        self.assertIn("POP3", findings[0].detail)

    def test_imap_cleartext_flagged(self):
        findings = findings_for_port(port_xml(143, service="imap"))
        self.assertEqual(ids(findings), ["NMP-015"])
        self.assertIn("IMAP", findings[0].detail)

    def test_imaps_and_pop3s_not_flagged(self):
        self.assertFalse(has_rule(port_xml(993, service="imaps"), "NMP-015"))
        self.assertFalse(has_rule(port_xml(995, service="pop3s"), "NMP-015"))

    def test_mail_udp_not_flagged(self):
        self.assertFalse(has_rule(port_xml(110, protocol="udp"), "NMP-015"))

    def test_container_api_ports_flagged(self):
        for port, name in ((2375, "Docker Engine API"), (2376, "Docker Engine API"), (2379, "etcd client API"), (2380, "etcd peer API"), (6443, "Kubernetes API server"), (10250, "kubelet API"), (10255, "kubelet read-only API"), (8500, "Consul HTTP API")):
            with self.subTest(port=port):
                findings = findings_for_port(port_xml(port, service="api"))
                self.assertIn("NMP-016", ids(findings))
                finding = [f for f in findings if f.rule_id == "NMP-016"][0]
                self.assertEqual(finding.severity, "critical")
                self.assertIn(name, finding.detail)

    def test_container_port_other_not_flagged(self):
        self.assertFalse(has_rule(port_xml(8080, service="http"), "NMP-016"))

    def test_container_port_udp_not_flagged(self):
        self.assertFalse(has_rule(port_xml(2375, protocol="udp"), "NMP-016"))


class VersionRuleTests(unittest.TestCase):
    def test_vsftpd_backdoor_flagged(self):
        findings = findings_for_port(port_xml(21, service="ftp", product="vsftpd", version="2.3.4"))
        self.assertIn("NMP-011", ids(findings))
        finding = [f for f in findings if f.rule_id == "NMP-011"][0]
        self.assertIn("CVE-2011-2523", finding.detail)
        self.assertIn("vsftpd 2.3.4", finding.detail)

    def test_vsftpd_newer_not_flagged(self):
        self.assertFalse(has_rule(port_xml(21, service="ftp", product="vsftpd", version="2.3.5"), "NMP-011"))

    def test_apache_2449_flagged(self):
        findings = findings_for_port(port_xml(80, service="http", product="Apache httpd", version="2.4.49"))
        self.assertIn("NMP-011", ids(findings))
        finding = [f for f in findings if f.rule_id == "NMP-011"][0]
        self.assertIn("CVE-2021-41773", finding.detail)

    def test_apache_2450_flagged(self):
        self.assertTrue(has_rule(port_xml(443, service="http", product="Apache httpd", version="2.4.50", tunnel="ssl"), "NMP-011"))

    def test_apache_2451_not_flagged(self):
        self.assertFalse(has_rule(port_xml(80, service="http", product="Apache httpd", version="2.4.51"), "NMP-011"))

    def test_product_match_is_case_insensitive(self):
        self.assertTrue(has_rule(port_xml(21, service="ftp", product="VSFTPD", version="2.3.4"), "NMP-011"))

    def test_known_vulnerable_helper(self):
        port = Port(portid=21, protocol="tcp", state="open", product="vsftpd", version="2.3.4")
        self.assertIn("backdoor", known_vulnerable_reason(port))
        safe = Port(portid=21, protocol="tcp", state="open", product="vsftpd", version="3.0.5")
        self.assertEqual(known_vulnerable_reason(safe), "")

    def test_openssh_end_of_life_flagged(self):
        for version in ("5.3", "6.6p1", "7.4", "7.9p1"):
            with self.subTest(version=version):
                findings = findings_for_port(port_xml(22, service="ssh", product="OpenSSH", version=version))
                self.assertIn("NMP-012", ids(findings))
                finding = [f for f in findings if f.rule_id == "NMP-012"][0]
                self.assertIn("OpenSSH", finding.detail)

    def test_openssh_current_not_flagged(self):
        self.assertFalse(has_rule(port_xml(22, service="ssh", product="OpenSSH", version="8.0"), "NMP-012"))
        self.assertFalse(has_rule(CLEAN_SSH, "NMP-012"))

    def test_apache_22_outdated(self):
        self.assertTrue(has_rule(port_xml(80, service="http", product="Apache httpd", version="2.2.15"), "NMP-012"))

    def test_apache_2461_not_outdated(self):
        self.assertFalse(has_rule(port_xml(80, service="http", product="Apache httpd", version="2.4.61"), "NMP-012"))

    def test_iis_old_flagged(self):
        self.assertTrue(has_rule(port_xml(80, service="http", product="Microsoft IIS httpd", version="6.0"), "NMP-012"))
        self.assertTrue(has_rule(port_xml(80, service="http", product="Microsoft IIS httpd", version="7.0"), "NMP-012"))

    def test_iis_current_not_flagged(self):
        self.assertFalse(has_rule(port_xml(80, service="http", product="Microsoft IIS httpd", version="10.0"), "NMP-012"))

    def test_samba_3_flagged(self):
        self.assertTrue(has_rule(port_xml(445, service="microsoft-ds", product="Samba smbd", version="3.6.25"), "NMP-012"))

    def test_samba_4_not_flagged(self):
        self.assertFalse(has_rule(port_xml(445, service="microsoft-ds", product="Samba smbd", version="4.17.5"), "NMP-012"))

    def test_php_5_flagged(self):
        self.assertTrue(has_rule(port_xml(9000, service="http", product="PHP", version="5.6.40"), "NMP-012"))

    def test_php_8_not_flagged(self):
        self.assertFalse(has_rule(port_xml(9000, service="http", product="PHP", version="8.2.1"), "NMP-012"))

    def test_unknown_product_not_outdated(self):
        self.assertFalse(has_rule(port_xml(80, service="http", product="nginx", version="1.18.0"), "NMP-012"))

    def test_outdated_helper(self):
        port = Port(portid=22, protocol="tcp", state="open", product="OpenSSH", version="7.4")
        self.assertIn("end of life", outdated_reason(port))
        none = Port(portid=22, protocol="tcp", state="open", product="OpenSSH", version="")
        self.assertEqual(outdated_reason(none), "")

    def test_service_without_version_skips_version_rules(self):
        findings = findings_for_port(port_xml(80, service="http", product="Apache httpd"))
        self.assertEqual(ids(findings), ["NMP-008"])


class UnknownAndHostRuleTests(unittest.TestCase):
    def test_open_port_without_service_is_flagged(self):
        findings = findings_for_port(port_xml(9999))
        self.assertEqual(ids(findings), ["NMP-013"])
        self.assertEqual(findings[0].severity, "low")
        self.assertIn("no identified service", findings[0].detail)

    def test_unknown_service_name_is_flagged(self):
        self.assertEqual(ids(findings_for_port(port_xml(9000, service="unknown"))), ["NMP-013"])

    def test_named_service_not_flagged_unknown(self):
        findings = findings_for_port(CLEAN_SSH)
        self.assertEqual(findings, [])

    def test_closed_port_without_service_not_flagged(self):
        self.assertFalse(has_rule(port_xml(9999, state="closed"), "NMP-013"))

    def test_host_up_with_closed_ports_only(self):
        markup = host_xml(ports=(port_xml(25, state="closed", service="smtp"),))
        self.assertEqual(ids(evaluate_scan(scan_for(markup).hosts, "test.xml")), ["NMP-014"])

    def test_host_up_without_ports_element(self):
        markup = host_xml(ports=())
        self.assertEqual(ids(evaluate_scan(scan_for(markup).hosts, "test.xml")), ["NMP-014"])

    def test_host_with_open_port_has_no_nmp_014(self):
        markup = host_xml(ports=(CLEAN_SSH,))
        findings = evaluate_scan(scan_for(markup).hosts, "test.xml")
        self.assertNotIn("NMP-014", ids(findings))

    def test_down_host_has_no_findings(self):
        markup = host_xml(status="down", ports=(port_xml(23, service="telnet"), port_xml(445, service="microsoft-ds")))
        parsed = scan_for(markup)
        self.assertEqual(evaluate_host(parsed.hosts[0], "test.xml"), [])
        self.assertEqual(evaluate_scan(parsed.hosts, "test.xml"), [])

    def test_down_host_with_no_ports_has_no_findings(self):
        parsed = scan_for(host_xml("10.0.0.99", status="down"))
        self.assertEqual(evaluate_scan(parsed.hosts, "test.xml"), [])


class ManyPortsRuleTests(unittest.TestCase):
    def build_ports(self, count, state="open", service="http-alt"):
        return tuple(port_xml(8000 + index, state=state, service=service) for index in range(count))

    def test_twenty_open_ports_flagged(self):
        markup = host_xml("10.0.0.20", ports=self.build_ports(20))
        findings = evaluate_scan(scan_for(markup).hosts, "test.xml")
        self.assertEqual(ids(findings), ["NMP-010"])
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].host, "10.0.0.20")
        self.assertEqual(findings[0].port, "")
        self.assertEqual(findings[0].evidence, {"open_ports": 20})
        self.assertIn("20 open ports", findings[0].detail)

    def test_nineteen_open_ports_not_flagged(self):
        markup = host_xml("10.0.0.20", ports=self.build_ports(19))
        findings = evaluate_scan(scan_for(markup).hosts, "test.xml")
        self.assertEqual(findings, [])

    def test_closed_ports_do_not_count(self):
        markup = host_xml("10.0.0.20", ports=self.build_ports(19) + self.build_ports(5, state="closed"))
        findings = evaluate_scan(scan_for(markup).hosts, "test.xml")
        self.assertNotIn("NMP-010", ids(findings))

    def test_twenty_one_open_ports_reported_count(self):
        markup = host_xml("10.0.0.20", ports=self.build_ports(21))
        findings = evaluate_scan(scan_for(markup).hosts, "test.xml")
        self.assertEqual(findings[0].evidence, {"open_ports": 21})


class CombinedAndOrderingTests(unittest.TestCase):
    def test_ftp_backdoor_gives_two_findings(self):
        findings = findings_for_port(port_xml(21, service="ftp", product="vsftpd", version="2.3.4"))
        self.assertEqual(ids(findings), ["NMP-002", "NMP-011"])

    def test_http_apache_vulnerable_gives_two_findings(self):
        findings = findings_for_port(port_xml(80, service="http", product="Apache httpd", version="2.4.49"))
        self.assertEqual(ids(findings), ["NMP-011", "NMP-008"])

    def test_smb_samba_old_gives_two_findings(self):
        findings = findings_for_port(port_xml(445, service="microsoft-ds", product="Samba smbd", version="3.6.25"))
        self.assertEqual(ids(findings), ["NMP-003", "NMP-012"])

    def test_https_current_apache_is_clean(self):
        markup = port_xml(443, service="http", product="Apache httpd", version="2.4.61", tunnel="ssl")
        self.assertEqual(findings_for_port(markup), [])

    def test_findings_sorted_by_severity_then_port(self):
        ports = (
            port_xml(80, service="http"),
            port_xml(21, service="ftp"),
            port_xml(23, service="telnet"),
        )
        findings = evaluate_scan(scan_for(host_xml(ports=ports)).hosts, "test.xml")
        self.assertEqual(ids(findings), ["NMP-001", "NMP-002", "NMP-008"])
        self.assertEqual(findings[0].port, "23/tcp")

    def test_same_severity_sorted_by_numeric_port(self):
        ports = (port_xml(5432, service="postgresql"), port_xml(1433, service="ms-sql-s"))
        findings = evaluate_scan(scan_for(host_xml(ports=ports)).hosts, "test.xml")
        self.assertEqual([f.port for f in findings], ["1433/tcp", "5432/tcp"])

    def test_multiple_hosts_are_all_evaluated(self):
        markup = host_xml("10.0.0.1", ports=(port_xml(23, service="telnet"),)) + host_xml("10.0.0.2", ports=(port_xml(445, service="microsoft-ds"),))
        findings = evaluate_scan(scan_for(markup).hosts, "test.xml")
        self.assertEqual(ids(findings), ["NMP-001", "NMP-003"])
        self.assertEqual([f.host for f in findings], ["10.0.0.1", "10.0.0.2"])

    def test_file_label_is_carried_on_findings(self):
        markup = host_xml("10.0.0.1", ports=(port_xml(23, service="telnet"),))
        findings = evaluate_scan(scan_for(markup).hosts, "examples/custom.xml")
        self.assertEqual(findings[0].file, "examples/custom.xml")

    def test_host_without_address_uses_index_label(self):
        markup = host_xml(address="", ports=(port_xml(23, service="telnet"),))
        findings = evaluate_scan(scan_for(markup).hosts, "test.xml")
        self.assertEqual(findings[0].host, "host-1")


class ExampleRuleTests(unittest.TestCase):
    def evaluate(self, name):
        path = EXAMPLES / name
        parsed = parse_scan(path.read_text(encoding="utf-8"), f"examples/{name}")
        return evaluate_scan(parsed.hosts, f"examples/{name}")

    def test_web_server_example(self):
        findings = self.evaluate("web-server.xml")
        self.assertEqual(ids(findings), ["NMP-008"])
        self.assertEqual(findings[0].host, "10.0.0.5")

    def test_exposed_db_example_counts(self):
        findings = self.evaluate("exposed-db.xml")
        self.assertEqual(len(findings), 18)
        self.assertEqual(sum(1 for f in findings if f.severity == "critical"), 5)
        self.assertEqual(sum(1 for f in findings if f.severity == "high"), 7)
        self.assertEqual(sum(1 for f in findings if f.severity == "medium"), 4)
        self.assertEqual(sum(1 for f in findings if f.severity == "low"), 2)

    def test_exposed_db_example_rules(self):
        findings = self.evaluate("exposed-db.xml")
        counts = {}
        for finding in findings:
            counts[finding.rule_id] = counts.get(finding.rule_id, 0) + 1
        self.assertEqual(
            counts,
            {
                "NMP-001": 1,
                "NMP-007": 4,
                "NMP-002": 1,
                "NMP-011": 1,
                "NMP-003": 1,
                "NMP-006": 3,
                "NMP-005": 1,
                "NMP-012": 2,
                "NMP-015": 2,
                "NMP-008": 1,
                "NMP-013": 1,
            },
        )

    def test_mixed_network_example_counts(self):
        findings = self.evaluate("mixed-network.xml")
        self.assertEqual(len(findings), 5)
        self.assertEqual(sum(1 for f in findings if f.severity == "critical"), 0)
        self.assertEqual(sum(1 for f in findings if f.severity == "high"), 2)
        self.assertEqual(sum(1 for f in findings if f.severity == "medium"), 1)
        self.assertEqual(sum(1 for f in findings if f.severity == "low"), 2)

    def test_mixed_network_example_rules(self):
        findings = self.evaluate("mixed-network.xml")
        self.assertEqual(ids(findings), ["NMP-011", "NMP-011", "NMP-010", "NMP-008", "NMP-014"])
        hosts = [f.host for f in findings]
        self.assertEqual(hosts, ["10.0.0.5", "10.0.0.5", "10.0.0.20", "10.0.0.5", "10.0.0.50"])

    def test_mixed_network_down_host_has_no_findings(self):
        findings = self.evaluate("mixed-network.xml")
        self.assertNotIn("10.0.0.99", [f.host for f in findings])

    def test_legacy_network_example_counts(self):
        findings = self.evaluate("legacy-network.xml")
        self.assertEqual(len(findings), 18)
        self.assertEqual(sum(1 for f in findings if f.severity == "critical"), 3)
        self.assertEqual(sum(1 for f in findings if f.severity == "high"), 8)
        self.assertEqual(sum(1 for f in findings if f.severity == "medium"), 4)
        self.assertEqual(sum(1 for f in findings if f.severity == "low"), 3)

    def test_legacy_network_example_rules(self):
        findings = self.evaluate("legacy-network.xml")
        counts = {}
        for finding in findings:
            counts[finding.rule_id] = counts.get(finding.rule_id, 0) + 1
        self.assertEqual(
            counts,
            {
                "NMP-001": 1,
                "NMP-016": 2,
                "NMP-009": 2,
                "NMP-002": 1,
                "NMP-011": 1,
                "NMP-003": 2,
                "NMP-004": 1,
                "NMP-006": 1,
                "NMP-012": 2,
                "NMP-015": 2,
                "NMP-008": 1,
                "NMP-013": 1,
                "NMP-014": 1,
            },
        )

    def test_all_rules_fire_across_examples(self):
        seen = set()
        for name in ("web-server.xml", "exposed-db.xml", "mixed-network.xml", "legacy-network.xml"):
            seen.update(ids(self.evaluate(name)))
        self.assertEqual(seen, set(ALL_IDS))


if __name__ == "__main__":
    unittest.main()
