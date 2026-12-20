"""Shared helpers for the nmapreport test suite."""

from nmapreport.parser import parse_scan
from nmapreport.rules import evaluate_scan

ROOT_FILE = "test.xml"


def port_xml(portid, protocol="tcp", state="open", service="", product="", version="", extrainfo="", tunnel="", cpes=()):
    """Build one <port> element. state=None omits the <state> element."""
    service_attrs = ""
    if service:
        service_attrs += f' name="{service}"'
    if product:
        service_attrs += f' product="{product}"'
    if version:
        service_attrs += f' version="{version}"'
    if extrainfo:
        service_attrs += f' extrainfo="{extrainfo}"'
    if tunnel:
        service_attrs += f' tunnel="{tunnel}"'
    cpe_xml = "".join(f"<cpe>{cpe}</cpe>" for cpe in cpes)
    if service_attrs or cpe_xml:
        service_xml = f"<service{service_attrs}>{cpe_xml}</service>"
    else:
        service_xml = ""
    state_xml = f'<state state="{state}"/>' if state is not None else ""
    return f'<port protocol="{protocol}" portid="{portid}">{state_xml}{service_xml}</port>'


def host_xml(address="10.0.0.5", status="up", ports=(), hostnames=(), mac="", ipv6="", os_matches=()):
    """Build one <host> element from port XML strings."""
    parts = [f'<status state="{status}"/>']
    if address:
        parts.append(f'<address addr="{address}" addrtype="ipv4"/>')
    if ipv6:
        parts.append(f'<address addr="{ipv6}" addrtype="ipv6"/>')
    if mac:
        parts.append(f'<address addr="{mac}" addrtype="mac"/>')
    if hostnames:
        names = "".join(f'<hostname name="{name}" type="PTR"/>' for name in hostnames)
        parts.append(f"<hostnames>{names}</hostnames>")
    if ports:
        parts.append("<ports>" + "".join(ports) + "</ports>")
    if os_matches:
        matches = "".join(f'<osmatch name="{name}" accuracy="95"/>' for name in os_matches)
        parts.append(f"<os>{matches}</os>")
    return "<host>" + "".join(parts) + "</host>"


def xml_doc(hosts_xml="", args="nmap -sV target", start="1766200000", elapsed="1.25", scanner="nmap"):
    """Wrap host XML in a minimal nmaprun document."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<nmaprun scanner="{scanner}" args="{args}" start="{start}" version="7.94" xmloutputversion="1.05">\n'
        f"{hosts_xml}\n"
        f'<runstats><finished elapsed="{elapsed}" exit="success"/></runstats>\n'
        "</nmaprun>\n"
    )


def scan_for(*hosts_xml_parts, args="nmap -sV target", start="1766200000", elapsed="1.25"):
    """Parse a synthetic scan containing the given host XML strings."""
    return parse_scan(xml_doc("".join(hosts_xml_parts), args=args, start=start, elapsed=elapsed), ROOT_FILE)


def findings_for_host(host_markup, file=ROOT_FILE):
    """Evaluate one host XML string and return findings."""
    return evaluate_scan(scan_for(host_markup).hosts, file)


def findings_for_port(port_markup, address="10.0.0.5", status="up"):
    """Evaluate one host with a single port element."""
    return findings_for_host(host_xml(address=address, status=status, ports=(port_markup,)))


def ids(findings):
    """Return rule IDs in the order the findings were produced."""
    return [finding.rule_id for finding in findings]
