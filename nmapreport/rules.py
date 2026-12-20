"""Detection rules for nmapreport."""

from __future__ import annotations

import re

from .models import Finding, Host, Port, Rule, SEVERITY_RANK

TELNET_PORTS = {(23, "tcp")}
FTP_PORTS = {(21, "tcp")}
SMB_PORTS = {(445, "tcp"): "SMB", (139, "tcp"): "NetBIOS session service"}
RDP_PORTS = {(3389, "tcp")}
DATABASE_PORTS = {
    (3306, "tcp"): "MySQL/MariaDB",
    (5432, "tcp"): "PostgreSQL",
    (1433, "tcp"): "Microsoft SQL Server",
    (1521, "tcp"): "Oracle Database",
    (5984, "tcp"): "CouchDB",
}
DATASTORE_PORTS = {
    (6379, "tcp"): "Redis",
    (27017, "tcp"): "MongoDB",
    (9200, "tcp"): "Elasticsearch",
    (11211, "tcp"): "Memcached",
}
LEGACY_PORTS = {
    (512, "tcp"): "rexec",
    (513, "tcp"): "rlogin",
    (514, "tcp"): "rsh",
    (69, "udp"): "TFTP",
}
HTTP_PORTS = {(80, "tcp")}
CLEARTEXT_MAIL_PORTS = {(110, "tcp"): "POP3", (143, "tcp"): "IMAP"}
CONTAINER_PORTS = {
    (2375, "tcp"): "Docker Engine API (unencrypted)",
    (2376, "tcp"): "Docker Engine API",
    (2379, "tcp"): "etcd client API",
    (2380, "tcp"): "etcd peer API",
    (6443, "tcp"): "Kubernetes API server",
    (10250, "tcp"): "kubelet API",
    (10255, "tcp"): "kubelet read-only API",
    (8500, "tcp"): "Consul HTTP API",
}
VNC_START = 5900
VNC_END = 5999
MANY_PORTS_THRESHOLD = 20

RULES: tuple[Rule, ...] = (
    Rule(
        id="NMP-001",
        title="Telnet service exposed",
        severity="critical",
        description=(
            "An open Telnet port (23/tcp) exposes remote administration in cleartext, "
            "including usernames and passwords."
        ),
        remediation=(
            "Disable Telnet and use SSH (22/tcp) with key-based authentication and MFA "
            "where possible."
        ),
        security_severity="9.1",
        tags=("security", "cleartext", "remote-access"),
    ),
    Rule(
        id="NMP-002",
        title="FTP service exposed",
        severity="high",
        description=(
            "An open FTP port (21/tcp) sends credentials and files in cleartext, or "
            "allows anonymous access."
        ),
        remediation=(
            "Replace FTP with SFTP or FTPS, or restrict 21/tcp to trusted management hosts."
        ),
        security_severity="7.5",
        tags=("security", "cleartext", "file-transfer"),
    ),
    Rule(
        id="NMP-003",
        title="SMB or NetBIOS exposed",
        severity="high",
        description=(
            "SMB (445/tcp) or the NetBIOS session service (139/tcp) is reachable, "
            "widening the path for credential attacks, lateral movement and ransomware."
        ),
        remediation=(
            "Block 139/tcp and 445/tcp at the network edge; allow them only from trusted "
            "management networks or over a VPN."
        ),
        security_severity="8.1",
        tags=("security", "lateral-movement", "smb"),
    ),
    Rule(
        id="NMP-004",
        title="Remote Desktop exposed",
        severity="high",
        description=(
            "RDP (3389/tcp) is reachable from the scanned network, a common target for "
            "password brute force and ransomware."
        ),
        remediation=(
            "Put RDP behind a VPN or zero-trust gateway, require MFA and restrict source "
            "addresses."
        ),
        security_severity="8.0",
        tags=("security", "remote-access", "rdp"),
    ),
    Rule(
        id="NMP-005",
        title="VNC service exposed",
        severity="high",
        description=(
            "A VNC service (5900-5999/tcp, except known database ports such as CouchDB "
            "on 5984/tcp) is reachable; VNC authentication is often weak or missing."
        ),
        remediation=(
            "Tunnel VNC over SSH or a VPN, set a strong password and restrict access to "
            "trusted hosts."
        ),
        security_severity="7.8",
        tags=("security", "remote-access", "vnc"),
    ),
    Rule(
        id="NMP-006",
        title="Database service exposed",
        severity="high",
        description=(
            "A database listener (MySQL/MariaDB, PostgreSQL, SQL Server, Oracle, CouchDB) "
            "is reachable from the scanned network."
        ),
        remediation=(
            "Bind the database to localhost or a private subnet, require authentication and "
            "restrict access with firewall rules."
        ),
        security_severity="8.2",
        tags=("security", "database", "exposure"),
    ),
    Rule(
        id="NMP-007",
        title="Unauthenticated data store exposed",
        severity="critical",
        description=(
            "A data store commonly deployed without authentication (Redis, MongoDB, "
            "Elasticsearch, Memcached) is reachable from the scanned network."
        ),
        remediation=(
            "Enable authentication and TLS, bind the service to a private interface and "
            "block public access."
        ),
        security_severity="9.4",
        tags=("security", "database", "unauthenticated"),
    ),
    Rule(
        id="NMP-008",
        title="Cleartext HTTP service exposed",
        severity="low",
        description="HTTP (80/tcp) serves traffic without TLS.",
        remediation="Redirect HTTP to HTTPS and enable HSTS.",
        security_severity="3.7",
        tags=("security", "cleartext", "http"),
    ),
    Rule(
        id="NMP-009",
        title="Legacy remote shell or TFTP exposed",
        severity="high",
        description=(
            "A legacy service (rexec, rlogin, rsh, TFTP) is reachable; these protocols "
            "lack modern authentication and encryption."
        ),
        remediation="Disable legacy services and use SSH or SFTP instead.",
        security_severity="8.4",
        tags=("security", "legacy", "cleartext"),
    ),
    Rule(
        id="NMP-010",
        title="Many open ports on one host",
        severity="medium",
        description=(
            "The host exposes 20 or more open ports, which enlarges the attack surface "
            "and complicates patch and firewall management."
        ),
        remediation="Close unused ports and review the host firewall policy.",
        security_severity="5.3",
        tags=("security", "attack-surface", "hardening"),
    ),
    Rule(
        id="NMP-011",
        title="Known-vulnerable service version",
        severity="high",
        description=(
            "The service banner matches a version with a known backdoor or critical "
            "flaw (vsftpd 2.3.4; Apache httpd 2.4.49 and 2.4.50)."
        ),
        remediation="Upgrade or replace the service immediately and verify the fix.",
        security_severity="9.0",
        tags=("security", "vulnerability", "outdated"),
    ),
    Rule(
        id="NMP-012",
        title="Outdated service version",
        severity="medium",
        description=(
            "The service banner matches an end-of-life major version (OpenSSH 5-7, "
            "Apache httpd 2.2, IIS 6.0 or 7.0, Samba 3.x, PHP 5.x)."
        ),
        remediation="Upgrade to a current, supported release and re-scan.",
        security_severity="5.5",
        tags=("security", "vulnerability", "outdated"),
    ),
    Rule(
        id="NMP-013",
        title="Unknown service on open port",
        severity="low",
        description=(
            "An open port did not return a service banner or was fingerprinted as unknown, "
            "so its risk is not assessed."
        ),
        remediation=(
            "Identify the listening process with ss or netstat, then close the port if it "
            "is not needed."
        ),
        security_severity="3.0",
        tags=("security", "asset-inventory", "unknown"),
    ),
    Rule(
        id="NMP-014",
        title="Host up with no open ports",
        severity="low",
        description="The host answered during the scan but exposes no open ports.",
        remediation=(
            "Confirm the host needs to be reachable; filter ICMP or place it behind a "
            "firewall if it does not."
        ),
        security_severity="2.0",
        tags=("security", "attack-surface", "inventory"),
    ),
    Rule(
        id="NMP-015",
        title="Cleartext mail protocol exposed",
        severity="medium",
        description=(
            "POP3 (110/tcp) or IMAP (143/tcp) is reachable in cleartext, exposing "
            "credentials and mail content."
        ),
        remediation=(
            "Use the TLS variants (993/tcp for IMAP, 995/tcp for POP3) and disable the "
            "cleartext listeners."
        ),
        security_severity="5.8",
        tags=("security", "cleartext", "email"),
    ),
    Rule(
        id="NMP-016",
        title="Container or cluster API exposed",
        severity="critical",
        description=(
            "A container, orchestration or service-mesh management API (Docker Engine, "
            "etcd, Kubernetes API server, kubelet, Consul) is reachable; many of these "
            "grant full control without strong authentication."
        ),
        remediation=(
            "Bind the API to a private network or localhost, require TLS and "
            "authentication, and restrict access to operators."
        ),
        security_severity="9.6",
        tags=("security", "container", "orchestration", "exposure"),
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


def known_vulnerable_reason(port: Port) -> str:
    """Return a reason when the banner matches a known-vulnerable version."""
    product = port.product.strip().lower()
    version = port.version.strip()
    if product == "vsftpd" and version.startswith("2.3.4"):
        return "vsftpd 2.3.4 ships a backdoor (CVE-2011-2523)."
    if "apache httpd" in product and version in ("2.4.49", "2.4.50"):
        return (
            f"Apache httpd {version} is affected by path traversal issues "
            "(CVE-2021-41773 and CVE-2021-42013)."
        )
    return ""


def outdated_reason(port: Port) -> str:
    """Return a reason when the banner matches an end-of-life major version."""
    product = port.product.strip().lower()
    version = port.version.strip()
    if not version:
        return ""
    match = re.match(r"(\d+)", version)
    major = int(match.group(1)) if match else None
    if product == "openssh" and major in (5, 6, 7):
        return f"OpenSSH {version} is end of life (8.x or newer is supported)."
    if "apache httpd" in product and version.startswith("2.2"):
        return f"Apache httpd {version} is end of life (2.4.x is supported)."
    if "microsoft iis httpd" in product and version in ("6.0", "7.0"):
        return f"Microsoft IIS {version} is end of life."
    if product.startswith("samba") and version.startswith("3."):
        return f"Samba {version} is end of life (4.x is supported)."
    if product == "php" and major == 5:
        return f"PHP {version} is end of life (8.x is supported)."
    return ""


def _finding(
    rule_id: str,
    file: str,
    host: Host,
    port: Port | None,
    detail: str,
    evidence: dict[str, object],
) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=file,
        host=host.label,
        port=port.port_protocol if port is not None else "",
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
        evidence=evidence,
    )


def _port_evidence(port: Port) -> dict[str, object]:
    evidence: dict[str, object] = {
        "port": port.portid,
        "protocol": port.protocol,
        "service": port.service,
    }
    if port.product:
        evidence["product"] = port.product
    if port.version:
        evidence["version"] = port.version
    return evidence


def evaluate_host(host: Host, file: str) -> list[Finding]:
    """Evaluate one host and return all rule hits."""
    if host.status != "up":
        return []

    findings: list[Finding] = []
    open_ports = host.open_ports

    for port in open_ports:
        key = (port.portid, port.protocol)
        evidence = _port_evidence(port)

        if key in TELNET_PORTS:
            findings.append(
                _finding(
                    "NMP-001",
                    file,
                    host,
                    port,
                    f"Telnet is open on {port.port_protocol} (cleartext remote administration).",
                    evidence,
                )
            )

        if key in FTP_PORTS:
            findings.append(
                _finding(
                    "NMP-002",
                    file,
                    host,
                    port,
                    f"FTP is open on {port.port_protocol} (cleartext file transfer).",
                    evidence,
                )
            )

        if key in SMB_PORTS:
            name = SMB_PORTS[key]
            findings.append(
                _finding(
                    "NMP-003",
                    file,
                    host,
                    port,
                    f"{name} is open on {port.port_protocol}.",
                    evidence,
                )
            )

        if key in RDP_PORTS:
            findings.append(
                _finding(
                    "NMP-004",
                    file,
                    host,
                    port,
                    f"Remote Desktop is open on {port.port_protocol}.",
                    evidence,
                )
            )

        if (
            port.protocol == "tcp"
            and VNC_START <= port.portid <= VNC_END
            and key not in DATABASE_PORTS
            and key not in DATASTORE_PORTS
        ):
            findings.append(
                _finding(
                    "NMP-005",
                    file,
                    host,
                    port,
                    f"VNC is open on {port.port_protocol}.",
                    evidence,
                )
            )

        if key in DATABASE_PORTS:
            name = DATABASE_PORTS[key]
            findings.append(
                _finding(
                    "NMP-006",
                    file,
                    host,
                    port,
                    f"{name} is open on {port.port_protocol}.",
                    evidence,
                )
            )

        if key in DATASTORE_PORTS:
            name = DATASTORE_PORTS[key]
            findings.append(
                _finding(
                    "NMP-007",
                    file,
                    host,
                    port,
                    f"{name} is open on {port.port_protocol} and is often deployed without authentication.",
                    evidence,
                )
            )

        if key in HTTP_PORTS:
            findings.append(
                _finding(
                    "NMP-008",
                    file,
                    host,
                    port,
                    f"HTTP is open on {port.port_protocol} without TLS.",
                    evidence,
                )
            )

        if key in LEGACY_PORTS:
            name = LEGACY_PORTS[key]
            findings.append(
                _finding(
                    "NMP-009",
                    file,
                    host,
                    port,
                    f"Legacy service {name} is open on {port.port_protocol}.",
                    evidence,
                )
            )

        banner = port.banner
        if banner:
            reason = known_vulnerable_reason(port)
            if reason:
                findings.append(
                    _finding(
                        "NMP-011",
                        file,
                        host,
                        port,
                        f"{port.port_protocol} reports {banner}. {reason}",
                        evidence,
                    )
                )
            old_reason = outdated_reason(port)
            if old_reason:
                findings.append(
                    _finding(
                        "NMP-012",
                        file,
                        host,
                        port,
                        f"{port.port_protocol} reports {banner}. {old_reason}",
                        evidence,
                    )
                )

        if not port.service.strip() or port.service.strip().lower() in ("unknown", "unknown service"):
            findings.append(
                _finding(
                    "NMP-013",
                    file,
                    host,
                    port,
                    f"Port {port.port_protocol} is open but has no identified service.",
                    evidence,
                )
            )

        if key in CLEARTEXT_MAIL_PORTS:
            name = CLEARTEXT_MAIL_PORTS[key]
            findings.append(
                _finding(
                    "NMP-015",
                    file,
                    host,
                    port,
                    f"{name} is open on {port.port_protocol} without TLS.",
                    evidence,
                )
            )

        if key in CONTAINER_PORTS:
            name = CONTAINER_PORTS[key]
            findings.append(
                _finding(
                    "NMP-016",
                    file,
                    host,
                    port,
                    f"{name} is open on {port.port_protocol}.",
                    evidence,
                )
            )

    if len(open_ports) >= MANY_PORTS_THRESHOLD:
        findings.append(
            _finding(
                "NMP-010",
                file,
                host,
                None,
                f"Host exposes {len(open_ports)} open ports (threshold {MANY_PORTS_THRESHOLD}).",
                {"open_ports": len(open_ports)},
            )
        )

    if not open_ports:
        findings.append(
            _finding(
                "NMP-014",
                file,
                host,
                None,
                "Host is up but no open ports were found.",
                {"open_ports": 0},
            )
        )

    return findings


def _port_sort_key(port_text: str) -> tuple[int, int, str]:
    if "/" in port_text:
        number, protocol = port_text.split("/", 1)
    else:
        number, protocol = port_text, ""
    if number.isdigit():
        return (0, int(number), protocol)
    return (1, 0, protocol)


def evaluate_scan(hosts: tuple[Host, ...], file: str) -> list[Finding]:
    """Evaluate every host and return findings sorted by severity, host and port."""
    findings: list[Finding] = []
    for host in hosts:
        findings.extend(evaluate_host(host, file))
    findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.host, _port_sort_key(f.port), f.rule_id)
    )
    return findings
