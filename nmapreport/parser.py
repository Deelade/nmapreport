"""Nmap XML parsing for nmapreport."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from .models import Host, HostAddress, NmapError, ParsedScan, Port, ScanInfo


def _local(tag: str) -> str:
    """Strip an XML namespace from a tag name."""
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def _child(element: ET.Element | None, name: str) -> ET.Element | None:
    if element is None:
        return None
    for child in element:
        if _local(child.tag) == name:
            return child
    return None


def _children(element: ET.Element | None, name: str) -> list[ET.Element]:
    if element is None:
        return []
    return [child for child in element if _local(child.tag) == name]


def _parse_start(value: str | None) -> int | None:
    if value is None or not str(value).strip():
        return None
    try:
        return int(str(value).strip())
    except ValueError:
        return None


def _parse_elapsed(value: str | None) -> float | None:
    if value is None or not str(value).strip():
        return None
    try:
        return float(str(value).strip())
    except ValueError:
        return None


def _parse_scan_info(root: ET.Element) -> ScanInfo:
    runstats = _child(root, "runstats")
    finished = _child(runstats, "finished")
    elapsed = _parse_elapsed(finished.get("elapsed")) if finished is not None else None
    return ScanInfo(
        scanner=(root.get("scanner") or "").strip(),
        args=(root.get("args") or "").strip(),
        start=_parse_start(root.get("start")),
        elapsed=elapsed,
    )


def _parse_port(port_element: ET.Element, label: str, host_number: int) -> Port:
    where = f"{label}: host {host_number}"
    raw_portid = port_element.get("portid")
    if raw_portid is None or not str(raw_portid).strip():
        raise NmapError(f"{where}: port element is missing portid")
    try:
        portid = int(str(raw_portid).strip())
    except ValueError as exc:
        raise NmapError(f"{where}: portid must be an integer, got {raw_portid!r}") from exc
    if not 0 <= portid <= 65535:
        raise NmapError(f"{where}: portid {portid} is out of range")

    protocol = (port_element.get("protocol") or "tcp").strip().lower()
    state_element = _child(port_element, "state")
    state = (state_element.get("state") or "").strip().lower() if state_element is not None else ""
    service_element = _child(port_element, "service")
    service = product = version = extrainfo = tunnel = ""
    cpes: list[str] = []
    if service_element is not None:
        service = (service_element.get("name") or "").strip()
        product = (service_element.get("product") or "").strip()
        version = (service_element.get("version") or "").strip()
        extrainfo = (service_element.get("extrainfo") or "").strip()
        tunnel = (service_element.get("tunnel") or "").strip()
        for cpe_element in _children(service_element, "cpe"):
            text = (cpe_element.text or "").strip()
            if text:
                cpes.append(text)
    return Port(
        portid=portid,
        protocol=protocol,
        state=state,
        service=service,
        product=product,
        version=version,
        extrainfo=extrainfo,
        tunnel=tunnel,
        cpes=tuple(cpes),
    )


def _parse_host(host_element: ET.Element, index: int, label: str) -> Host:
    where = f"{label}: host {index + 1}"

    status_element = _child(host_element, "status")
    status = (status_element.get("state") or "unknown").strip().lower() if status_element is not None else "unknown"

    addresses: list[HostAddress] = []
    for address_element in _children(host_element, "address"):
        address = (address_element.get("addr") or "").strip()
        if not address:
            continue
        addr_type = (address_element.get("addrtype") or "ipv4").strip().lower()
        addresses.append(HostAddress(address=address, addr_type=addr_type))

    hostnames: list[str] = []
    seen_names: set[str] = set()
    for hostname_element in _children(_child(host_element, "hostnames"), "hostname"):
        name = (hostname_element.get("name") or "").strip()
        if name and name not in seen_names:
            seen_names.add(name)
            hostnames.append(name)

    ports: list[Port] = []
    for port_element in _children(_child(host_element, "ports"), "port"):
        ports.append(_parse_port(port_element, label, index + 1))

    os_matches: list[str] = []
    for osmatch_element in _children(_child(host_element, "os"), "osmatch"):
        name = (osmatch_element.get("name") or "").strip()
        if name:
            os_matches.append(name)

    return Host(
        index=index,
        status=status,
        addresses=tuple(addresses),
        hostnames=tuple(hostnames),
        ports=tuple(ports),
        os_matches=tuple(os_matches),
    )


def parse_scan(text: str, label: str = "scan.xml") -> ParsedScan:
    """Parse an nmap XML document into scan info and hosts."""
    if not isinstance(text, str):
        raise NmapError(f"{label}: XML input must be text")
    cleaned = text.lstrip("\ufeff \t\r\n")
    if not cleaned:
        raise NmapError(f"{label}: file is empty")
    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError as exc:
        raise NmapError(f"{label}: invalid XML: {exc}") from exc

    root_name = _local(root.tag)
    if root_name != "nmaprun":
        raise NmapError(f"{label}: root element must be <nmaprun>, got <{root_name}>")

    hosts = tuple(
        _parse_host(host_element, index, label)
        for index, host_element in enumerate(_children(root, "host"))
    )
    return ParsedScan(scan_info=_parse_scan_info(root), hosts=hosts)
