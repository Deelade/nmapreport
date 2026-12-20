"""Data models shared by the nmapreport modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class NmapError(Exception):
    """Raised when an nmap XML file cannot be read, parsed or understood."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    security_severity: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class Port:
    """One port element from an nmap host."""

    portid: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    cpes: tuple[str, ...] = ()

    @property
    def port_protocol(self) -> str:
        return f"{self.portid}/{self.protocol}"

    @property
    def banner(self) -> str:
        return " ".join(part for part in (self.product, self.version) if part)

    def to_dict(self) -> dict[str, Any]:
        return {
            "port": self.portid,
            "protocol": self.protocol,
            "state": self.state,
            "service": self.service,
            "product": self.product,
            "version": self.version,
            "extrainfo": self.extrainfo,
            "tunnel": self.tunnel,
            "cpes": list(self.cpes),
        }


@dataclass(frozen=True)
class HostAddress:
    """One address element of a host (ipv4, ipv6 or mac)."""

    address: str
    addr_type: str


@dataclass(frozen=True)
class Host:
    """One host element from an nmap scan."""

    index: int
    status: str
    addresses: tuple[HostAddress, ...] = ()
    hostnames: tuple[str, ...] = ()
    ports: tuple[Port, ...] = ()
    os_matches: tuple[str, ...] = ()

    @property
    def primary_ip(self) -> str:
        for address in self.addresses:
            if address.addr_type in ("ipv4", "ipv6"):
                return address.address
        return ""

    @property
    def ipv6(self) -> str:
        for address in self.addresses:
            if address.addr_type == "ipv6":
                return address.address
        return ""

    @property
    def mac(self) -> str:
        for address in self.addresses:
            if address.addr_type == "mac":
                return address.address
        return ""

    @property
    def open_ports(self) -> tuple[Port, ...]:
        return tuple(port for port in self.ports if port.state == "open")

    @property
    def label(self) -> str:
        return self.primary_ip or f"host-{self.index + 1}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.primary_ip,
            "ipv6": self.ipv6,
            "mac": self.mac,
            "hostnames": list(self.hostnames),
            "status": self.status,
            "open_ports": [port.to_dict() for port in self.open_ports],
            "open_port_count": len(self.open_ports),
            "os_matches": list(self.os_matches),
        }


@dataclass(frozen=True)
class ScanInfo:
    """Header information from the nmaprun element and runstats."""

    scanner: str = ""
    args: str = ""
    start: int | None = None
    elapsed: float | None = None


@dataclass(frozen=True)
class ParsedScan:
    """Scan metadata and hosts parsed from one nmap XML document."""

    scan_info: ScanInfo
    hosts: tuple[Host, ...] = ()


@dataclass(frozen=True)
class Finding:
    """One rule hit on one host or host port."""

    rule_id: str
    severity: str
    file: str
    host: str
    port: str
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "host": self.host,
            "port": self.port,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class ScanResult:
    """Result of parsing and evaluating one nmap XML file."""

    file: str
    scan_info: ScanInfo = field(default_factory=ScanInfo)
    hosts: tuple[Host, ...] = ()
    findings: tuple[Finding, ...] = ()

    @property
    def hosts_scanned(self) -> int:
        return len(self.hosts)

    @property
    def hosts_up(self) -> int:
        return sum(1 for host in self.hosts if host.status == "up")

    @property
    def hosts_down(self) -> int:
        return sum(1 for host in self.hosts if host.status != "up")

    @property
    def open_ports(self) -> int:
        return sum(len(host.open_ports) for host in self.hosts)

    def service_breakdown(self) -> list[dict[str, Any]]:
        """Group open ports by port, protocol, service and banner, with host counts."""
        groups: dict[tuple[int, str, str, str, str], dict[str, Any]] = {}
        for host in self.hosts:
            for port in host.open_ports:
                key = (port.portid, port.protocol, port.service, port.product, port.version)
                if key not in groups:
                    groups[key] = {
                        "port": port.portid,
                        "protocol": port.protocol,
                        "service": port.service,
                        "product": port.product,
                        "version": port.version,
                        "hosts": 0,
                    }
                groups[key]["hosts"] += 1
        return sorted(groups.values(), key=lambda item: (-item["hosts"], item["port"], item["protocol"]))

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            counts[severity] = sum(1 for finding in self.findings if finding.severity == severity)
        return counts
