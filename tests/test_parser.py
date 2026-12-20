"""Tests for the nmap XML parser."""

import unittest
from pathlib import Path

from nmapreport.models import NmapError
from nmapreport.parser import parse_scan
from support import host_xml, port_xml, scan_for, xml_doc

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


class ScanInfoTests(unittest.TestCase):
    def test_scanner_args_and_start(self):
        parsed = parse_scan(xml_doc(args="nmap -sV -p- 10.0.0.5", start="1766200000", elapsed="9.42"))
        self.assertEqual(parsed.scan_info.scanner, "nmap")
        self.assertEqual(parsed.scan_info.args, "nmap -sV -p- 10.0.0.5")
        self.assertEqual(parsed.scan_info.start, 1766200000)

    def test_elapsed_from_runstats(self):
        parsed = parse_scan(xml_doc(elapsed="9.42"))
        self.assertEqual(parsed.scan_info.elapsed, 9.42)

    def test_missing_start_is_none(self):
        text = xml_doc().replace(' start="1766200000"', "")
        self.assertIsNone(parse_scan(text).scan_info.start)

    def test_non_numeric_start_is_none(self):
        self.assertIsNone(parse_scan(xml_doc(start="yesterday")).scan_info.start)

    def test_non_numeric_elapsed_is_none(self):
        self.assertIsNone(parse_scan(xml_doc(elapsed="fast")).scan_info.elapsed)

    def test_missing_scanner_and_args_are_empty(self):
        text = '<nmaprun><runstats><finished elapsed="1.0"/></runstats></nmaprun>'
        info = parse_scan(text).scan_info
        self.assertEqual(info.scanner, "")
        self.assertEqual(info.args, "")
        self.assertEqual(info.elapsed, 1.0)

    def test_missing_runstats_keeps_elapsed_none(self):
        parsed = parse_scan('<nmaprun scanner="nmap"><host><status state="up"/></host></nmaprun>')
        self.assertIsNone(parsed.scan_info.elapsed)


class DocumentErrorTests(unittest.TestCase):
    def test_empty_string(self):
        with self.assertRaises(NmapError) as ctx:
            parse_scan("")
        self.assertIn("file is empty", str(ctx.exception))

    def test_whitespace_only(self):
        with self.assertRaises(NmapError) as ctx:
            parse_scan("   \n\t  ")
        self.assertIn("file is empty", str(ctx.exception))

    def test_bom_only(self):
        with self.assertRaises(NmapError):
            parse_scan("\ufeff")

    def test_bom_before_document_is_accepted(self):
        parsed = parse_scan("\ufeff" + xml_doc())
        self.assertEqual(parsed.scan_info.scanner, "nmap")

    def test_invalid_xml(self):
        with self.assertRaises(NmapError) as ctx:
            parse_scan("<nmaprun><host>")
        self.assertIn("invalid XML", str(ctx.exception))

    def test_plain_text_is_invalid_xml(self):
        with self.assertRaises(NmapError) as ctx:
            parse_scan("this is not xml")
        self.assertIn("invalid XML", str(ctx.exception))

    def test_wrong_root_element(self):
        with self.assertRaises(NmapError) as ctx:
            parse_scan("<report><host/></report>")
        self.assertIn("root element must be <nmaprun>", str(ctx.exception))
        self.assertIn("<report>", str(ctx.exception))

    def test_label_is_used_in_error(self):
        with self.assertRaises(NmapError) as ctx:
            parse_scan("", "examples/bad.xml")
        self.assertIn("examples/bad.xml", str(ctx.exception))

    def test_non_string_input(self):
        with self.assertRaises(NmapError):
            parse_scan(None)  # type: ignore[arg-type]

    def test_no_hosts_is_valid(self):
        parsed = parse_scan(xml_doc())
        self.assertEqual(parsed.hosts, ())


class HostParsingTests(unittest.TestCase):
    def test_up_host_and_address(self):
        host = scan_for(host_xml("10.0.0.5")).hosts[0]
        self.assertEqual(host.status, "up")
        self.assertEqual(host.primary_ip, "10.0.0.5")
        self.assertEqual(host.index, 0)

    def test_down_host(self):
        host = scan_for(host_xml("10.0.0.9", status="down")).hosts[0]
        self.assertEqual(host.status, "down")

    def test_missing_status_defaults_to_unknown(self):
        host = scan_for("<host><address addr='10.0.0.9' addrtype='ipv4'/></host>").hosts[0]
        self.assertEqual(host.status, "unknown")

    def test_mac_address_parsed(self):
        host = scan_for(host_xml(mac="00:16:3E:AA:BB:CC")).hosts[0]
        self.assertEqual(host.mac, "00:16:3E:AA:BB:CC")
        self.assertEqual(host.primary_ip, "10.0.0.5")

    def test_ipv6_address_parsed(self):
        host = scan_for(host_xml(address="", ipv6="2001:db8::5")).hosts[0]
        self.assertEqual(host.ipv6, "2001:db8::5")
        self.assertEqual(host.primary_ip, "2001:db8::5")

    def test_ipv4_preferred_over_ipv6(self):
        host = scan_for(host_xml(address="10.0.0.5", ipv6="2001:db8::5")).hosts[0]
        self.assertEqual(host.primary_ip, "10.0.0.5")
        self.assertEqual(host.ipv6, "2001:db8::5")

    def test_host_with_only_mac_uses_index_label(self):
        host = scan_for(host_xml(address="", mac="00:16:3E:AA:BB:CC")).hosts[0]
        self.assertEqual(host.primary_ip, "")
        self.assertEqual(host.label, "host-1")

    def test_host_without_any_address_uses_index_label(self):
        host = scan_for(host_xml(address="")).hosts[0]
        self.assertEqual(host.label, "host-1")

    def test_second_host_label_is_host_2(self):
        parsed = scan_for(host_xml(address=""), host_xml(address=""))
        self.assertEqual(parsed.hosts[1].label, "host-2")
        self.assertEqual(parsed.hosts[1].index, 1)

    def test_hostnames_parsed(self):
        host = scan_for(host_xml(hostnames=("web01.example.com", "web01"))).hosts[0]
        self.assertEqual(host.hostnames, ("web01.example.com", "web01"))

    def test_duplicate_hostnames_removed(self):
        host = scan_for(host_xml(hostnames=("web01", "web01", "web02"))).hosts[0]
        self.assertEqual(host.hostnames, ("web01", "web02"))

    def test_empty_hostname_skipped(self):
        host = scan_for(host_xml(hostnames=("", "web01"))).hosts[0]
        self.assertEqual(host.hostnames, ("web01",))

    def test_hostnames_by_index_label(self):
        parsed = scan_for(host_xml(address="", hostnames=("first.local",)), host_xml(address="", hostnames=("second.local",)))
        self.assertEqual(parsed.hosts[1].label, "host-2")

    def test_os_matches_parsed(self):
        host = scan_for(host_xml(os_matches=("Linux 5.0", "Linux 4.15"))).hosts[0]
        self.assertEqual(host.os_matches, ("Linux 5.0", "Linux 4.15"))

    def test_empty_os_match_skipped(self):
        markup = '<host><status state="up"/><os><osmatch name="" accuracy="90"/><osmatch name="Linux" accuracy="90"/></os></host>'
        host = scan_for(markup).hosts[0]
        self.assertEqual(host.os_matches, ("Linux",))

    def test_multiple_hosts_keep_order(self):
        parsed = scan_for(host_xml("10.0.0.1"), host_xml("10.0.0.2"), host_xml("10.0.0.3"))
        self.assertEqual([h.primary_ip for h in parsed.hosts], ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        self.assertEqual([h.index for h in parsed.hosts], [0, 1, 2])

    def test_host_without_ports(self):
        host = scan_for(host_xml(ports=())).hosts[0]
        self.assertEqual(host.ports, ())
        self.assertEqual(host.open_ports, ())


class PortParsingTests(unittest.TestCase):
    def test_open_port_with_service(self):
        host = scan_for(host_xml(ports=(port_xml(22, service="ssh", product="OpenSSH", version="9.6p1"),))).hosts[0]
        port = host.ports[0]
        self.assertEqual(port.portid, 22)
        self.assertEqual(port.protocol, "tcp")
        self.assertEqual(port.state, "open")
        self.assertEqual(port.service, "ssh")
        self.assertEqual(port.product, "OpenSSH")
        self.assertEqual(port.version, "9.6p1")

    def test_port_protocol_and_banner_properties(self):
        port = scan_for(host_xml(ports=(port_xml(443, service="http", product="Apache httpd", version="2.4.61"),))).hosts[0].ports[0]
        self.assertEqual(port.port_protocol, "443/tcp")
        self.assertEqual(port.banner, "Apache httpd 2.4.61")

    def test_banner_empty_without_product_or_version(self):
        port = scan_for(host_xml(ports=(port_xml(23, service="telnet"),))).hosts[0].ports[0]
        self.assertEqual(port.banner, "")

    def test_extrainfo_tunnel_and_cpes(self):
        xml = port_xml(443, service="http", product="Apache httpd", version="2.4.61", extrainfo="Ubuntu", tunnel="ssl", cpes=("cpe:/a:apache:http_server:2.4.61", "cpe:/o:linux:linux_kernel"))
        port = scan_for(host_xml(ports=(xml,))).hosts[0].ports[0]
        self.assertEqual(port.extrainfo, "Ubuntu")
        self.assertEqual(port.tunnel, "ssl")
        self.assertEqual(port.cpes, ("cpe:/a:apache:http_server:2.4.61", "cpe:/o:linux:linux_kernel"))

    def test_udp_protocol(self):
        port = scan_for(host_xml(ports=(port_xml(69, protocol="udp", service="tftp"),))).hosts[0].ports[0]
        self.assertEqual(port.protocol, "udp")
        self.assertEqual(port.port_protocol, "69/udp")

    def test_protocol_defaults_to_tcp(self):
        markup = '<host><status state="up"/><ports><port portid="80"><state state="open"/></port></ports></host>'
        port = scan_for(markup).hosts[0].ports[0]
        self.assertEqual(port.protocol, "tcp")

    def test_missing_state_element_gives_empty_state(self):
        xml = f"<host><status state='up'/><ports>{port_xml(80, state=None)}</ports></host>"
        port = scan_for(xml).hosts[0].ports[0]
        self.assertEqual(port.state, "")
        self.assertEqual(scan_for(xml).hosts[0].open_ports, ())

    def test_closed_and_filtered_ports_not_open(self):
        xml = port_xml(22, state="closed") + port_xml(25, state="filtered") + port_xml(80, state="open")
        host = scan_for(host_xml(ports=(xml,))).hosts[0]
        self.assertEqual([p.portid for p in host.ports], [22, 25, 80])
        self.assertEqual([p.portid for p in host.open_ports], [80])

    def test_open_filtered_state_is_not_open(self):
        host = scan_for(host_xml(ports=(port_xml(443, state="open|filtered"),))).hosts[0]
        self.assertEqual(host.open_ports, ())

    def test_extraports_ignored(self):
        markup = '<host><status state="up"/><ports><extraports state="closed" count="998"/>' + port_xml(22, service="ssh") + "</ports></host>"
        host = scan_for(markup).hosts[0]
        self.assertEqual(len(host.ports), 1)
        self.assertEqual(host.open_ports[0].portid, 22)

    def test_port_without_service_element(self):
        port = scan_for(host_xml(ports=(port_xml(9999),))).hosts[0].ports[0]
        self.assertEqual(port.service, "")
        self.assertEqual(port.product, "")
        self.assertEqual(port.version, "")
        self.assertEqual(port.cpes, ())

    def test_missing_portid_raises(self):
        markup = '<host><status state="up"/><ports><port protocol="tcp"><state state="open"/></port></ports></host>'
        with self.assertRaises(NmapError) as ctx:
            scan_for(markup)
        self.assertIn("missing portid", str(ctx.exception))

    def test_non_numeric_portid_raises(self):
        with self.assertRaises(NmapError) as ctx:
            scan_for(host_xml(ports=(port_xml("http"),)))
        self.assertIn("portid must be an integer", str(ctx.exception))

    def test_out_of_range_portid_raises(self):
        with self.assertRaises(NmapError) as ctx:
            scan_for(host_xml(ports=(port_xml(70000),)))
        self.assertIn("out of range", str(ctx.exception))

    def test_negative_portid_raises(self):
        with self.assertRaises(NmapError):
            scan_for(host_xml(ports=(port_xml(-1),)))

    def test_error_names_host_number(self):
        with self.assertRaises(NmapError) as ctx:
            scan_for(host_xml("10.0.0.1"), host_xml(ports=(port_xml("bad"),)))
        self.assertIn("host 2", str(ctx.exception))

    def test_port_zero_is_allowed(self):
        port = scan_for(host_xml(ports=(port_xml(0),))).hosts[0].ports[0]
        self.assertEqual(port.portid, 0)

    def test_port_65535_is_allowed(self):
        port = scan_for(host_xml(ports=(port_xml(65535),))).hosts[0].ports[0]
        self.assertEqual(port.portid, 65535)

    def test_cpes_ignore_empty_text(self):
        markup = '<host><status state="up"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"><cpe> </cpe><cpe>cpe:/a:test</cpe></service></port></ports></host>'
        port = scan_for(markup).hosts[0].ports[0]
        self.assertEqual(port.cpes, ("cpe:/a:test",))


class NamespaceAndExampleTests(unittest.TestCase):
    def test_namespaced_document(self):
        xml = (
            '<?xml version="1.0"?>'
            '<nmaprun xmlns="http://example.invalid/nmap" scanner="nmap" args="nmap -sV" start="10">'
            '<host><status state="up"/><address addr="10.0.0.7" addrtype="ipv4"/><hostnames><hostname name="ns.local"/></hostnames>'
            '<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host>'
            '<runstats><finished elapsed="2.5"/></runstats></nmaprun>'
        )
        parsed = parse_scan(xml)
        self.assertEqual(parsed.scan_info.scanner, "nmap")
        self.assertEqual(parsed.scan_info.elapsed, 2.5)
        self.assertEqual(parsed.hosts[0].primary_ip, "10.0.0.7")
        self.assertEqual(parsed.hosts[0].hostnames, ("ns.local",))
        self.assertEqual(parsed.hosts[0].open_ports[0].service, "ssh")

    def test_runstats_without_finished(self):
        xml = '<nmaprun scanner="nmap"><runstats><hosts up="0" down="0" total="0"/></runstats></nmaprun>'
        self.assertIsNone(parse_scan(xml).scan_info.elapsed)

    def test_example_web_server(self):
        parsed = parse_scan((EXAMPLES / "web-server.xml").read_text(encoding="utf-8"), "examples/web-server.xml")
        self.assertEqual(len(parsed.hosts), 1)
        host = parsed.hosts[0]
        self.assertEqual(host.primary_ip, "10.0.0.5")
        self.assertEqual(host.hostnames, ("web01.example.com",))
        self.assertEqual(host.mac, "00:16:3E:AA:BB:CC")
        self.assertEqual([p.portid for p in host.open_ports], [22, 80, 443])
        self.assertEqual(host.open_ports[0].product, "OpenSSH")
        self.assertEqual(host.open_ports[0].version, "9.6p1")
        self.assertEqual(parsed.scan_info.elapsed, 9.42)
        self.assertEqual(parsed.scan_info.start, 1766200000)

    def test_example_exposed_db(self):
        parsed = parse_scan((EXAMPLES / "exposed-db.xml").read_text(encoding="utf-8"))
        host = parsed.hosts[0]
        self.assertEqual(host.primary_ip, "10.0.0.9")
        self.assertEqual(len(host.open_ports), 16)
        self.assertEqual(host.open_ports[0].service, "ftp")
        self.assertIn("Redis", host.open_ports[11].product)
        self.assertEqual(host.open_ports[-1].service, "")

    def test_example_mixed_network(self):
        parsed = parse_scan((EXAMPLES / "mixed-network.xml").read_text(encoding="utf-8"))
        self.assertEqual(len(parsed.hosts), 4)
        self.assertEqual([h.status for h in parsed.hosts], ["up", "up", "up", "down"])
        self.assertEqual(len(parsed.hosts[1].open_ports), 20)
        self.assertEqual(parsed.hosts[2].open_ports, ())
        self.assertEqual(parsed.hosts[0].open_ports[2].tunnel, "ssl")

    def test_example_legacy_network(self):
        parsed = parse_scan((EXAMPLES / "legacy-network.xml").read_text(encoding="utf-8"))
        self.assertEqual(len(parsed.hosts), 3)
        self.assertEqual(len(parsed.hosts[0].open_ports), 9)
        self.assertEqual(parsed.hosts[0].open_ports[3].protocol, "udp")
        self.assertEqual(parsed.hosts[1].open_ports[3].portid, 3389)

    def test_all_examples_parse(self):
        for path in sorted(EXAMPLES.glob("*.xml")):
            parsed = parse_scan(path.read_text(encoding="utf-8"), path.name)
            self.assertGreaterEqual(len(parsed.hosts), 1, path.name)


class ModelTests(unittest.TestCase):
    def test_port_to_dict(self):
        port = scan_for(host_xml(ports=(port_xml(22, service="ssh", product="OpenSSH", version="9.6p1"),))).hosts[0].ports[0]
        data = port.to_dict()
        self.assertEqual(data["port"], 22)
        self.assertEqual(data["service"], "ssh")
        self.assertEqual(data["product"], "OpenSSH")
        self.assertEqual(data["version"], "9.6p1")
        self.assertEqual(data["cpes"], [])
        self.assertEqual(data["state"], "open")

    def test_host_to_dict(self):
        host = scan_for(host_xml("10.0.0.5", ports=(port_xml(80, service="http"),), hostnames=("web01",), mac="00:11:22:33:44:55", os_matches=("Linux",))).hosts[0]
        data = host.to_dict()
        self.assertEqual(data["address"], "10.0.0.5")
        self.assertEqual(data["mac"], "00:11:22:33:44:55")
        self.assertEqual(data["hostnames"], ["web01"])
        self.assertEqual(data["status"], "up")
        self.assertEqual(data["open_port_count"], 1)
        self.assertEqual(data["os_matches"], ["Linux"])
        self.assertEqual(len(data["open_ports"]), 1)

    def test_host_to_dict_only_open_ports(self):
        host = scan_for(host_xml(ports=(port_xml(22, state="closed"), port_xml(80)))).hosts[0]
        data = host.to_dict()
        self.assertEqual(data["open_port_count"], 1)
        self.assertEqual([p["port"] for p in data["open_ports"]], [80])


if __name__ == "__main__":
    unittest.main()
