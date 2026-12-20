"""File loading and scan evaluation for nmapreport."""

from __future__ import annotations

from pathlib import Path

from .models import NmapError, ScanResult
from .parser import parse_scan
from .rules import evaluate_scan


def scan_file(path: str | Path) -> ScanResult:
    """Read, parse and evaluate one nmap XML file."""
    root = Path(path)
    if not root.exists():
        raise NmapError(f"{root}: no such file or directory")
    if root.is_dir():
        raise NmapError(f"{root}: is a directory, expected an nmap XML file")

    label = root.as_posix()
    try:
        text = root.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise NmapError(f"{label}: file is not valid UTF-8 text") from exc
    except OSError as exc:
        raise NmapError(f"{label}: cannot read file: {exc.strerror or exc}") from exc

    parsed = parse_scan(text, label)
    findings = evaluate_scan(parsed.hosts, label)
    return ScanResult(
        file=label,
        scan_info=parsed.scan_info,
        hosts=parsed.hosts,
        findings=tuple(findings),
    )
