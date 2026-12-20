"""Report renderers: text and JSON."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import Host, Rule, ScanResult, SEVERITIES
from .rules import RULES

FORMATS = ("text", "json")


def _count(count: int, singular: str, plural: str | None = None) -> str:
    word = singular if count == 1 else (plural or singular + "s")
    return f"{count} {word}"


def _evidence_text(evidence: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, value in evidence.items():
        if isinstance(value, str):
            parts.append(f"{key}={value}")
        else:
            parts.append(f"{key}={json.dumps(value)}")
    return "; ".join(parts)


def _host_line(host: Host) -> str:
    label = host.label
    if host.hostnames:
        label += f" ({', '.join(host.hostnames)})"
    if host.status != "up":
        return f"{label} {host.status}"
    open_ports = host.open_ports
    if not open_ports:
        return f"{label} up - no open ports"
    items: list[str] = []
    for port in open_ports:
        item = f"{port.port_protocol} {port.service or 'unknown'}"
        if port.banner:
            item += f" ({port.banner})"
        items.append(item)
    return f"{label} up - {len(open_ports)} open: " + ", ".join(items)


def format_text(result: ScanResult) -> str:
    """Human readable analyst report with hosts, services and findings."""
    summary = result.summary()
    lines = [
        f"nmapreport {__version__}: {result.file}: "
        f"{_count(result.hosts_scanned, 'host')} "
        f"({result.hosts_up} up, {result.hosts_down} down), "
        f"{_count(result.open_ports, 'open port')}, "
        f"{_count(summary['total'], 'finding')} "
        f"(critical {summary['critical']}, high {summary['high']}, "
        f"medium {summary['medium']}, low {summary['low']})",
        "",
        "Hosts:",
    ]
    if result.hosts:
        for host in result.hosts:
            lines.append("  " + _host_line(host))
    else:
        lines.append("  (no hosts in scan)")

    services = result.service_breakdown()
    if services:
        parts: list[str] = []
        for service in services:
            name = service["service"] or "unknown"
            parts.append(
                f"{service['port']}/{service['protocol']} {name} x{service['hosts']}"
            )
        lines.append("")
        lines.append("Services: " + "; ".join(parts))

    if not result.findings:
        lines.append("")
        lines.append("No findings.")
        return "\n".join(lines) + "\n"

    for finding in result.findings:
        lines.append("")
        location = " ".join(part for part in (finding.host, finding.port) if part)
        lines.append(
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.title} - {location}"
        )
        lines.append(f"  {finding.detail}")
        lines.append(f"  Evidence: {_evidence_text(finding.evidence)}")
        lines.append(f"  Fix: {finding.remediation}")
    return "\n".join(lines) + "\n"


def build_report(result: ScanResult) -> dict[str, Any]:
    """Build the JSON report structure."""
    summary = result.summary()
    return {
        "tool": "nmapreport",
        "version": __version__,
        "file": result.file,
        "scan": {
            "scanner": result.scan_info.scanner,
            "args": result.scan_info.args,
            "start": result.scan_info.start,
            "elapsed": result.scan_info.elapsed,
        },
        "summary": {
            "hosts_scanned": result.hosts_scanned,
            "hosts_up": result.hosts_up,
            "hosts_down": result.hosts_down,
            "open_ports": result.open_ports,
            "total": summary["total"],
            **{severity: summary[severity] for severity in SEVERITIES},
        },
        "services": result.service_breakdown(),
        "hosts": [host.to_dict() for host in result.hosts],
        "findings": [finding.to_dict() for finding in result.findings],
    }


def format_json(result: ScanResult) -> str:
    return json.dumps(build_report(result), indent=2) + "\n"


def render(result: ScanResult, fmt: str) -> str:
    """Render a scan result in the requested format."""
    if fmt == "text":
        return format_text(result)
    if fmt == "json":
        return format_json(result)
    raise ValueError(f"unknown format: {fmt}")


def format_rules_text(rules: tuple[Rule, ...] = RULES) -> str:
    """Plain text listing of every rule with its fix."""
    lines: list[str] = []
    for rule in rules:
        lines.append(f"{rule.id}  {rule.severity:<8}  {rule.title}")
        lines.append(f"    {rule.description}")
        lines.append(f"    Fix: {rule.remediation}")
    return "\n".join(lines) + "\n"
