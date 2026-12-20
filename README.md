# NmapReport

[![CI](https://github.com/Deelade/nmapreport/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/nmapreport/actions/workflows/ci.yml)

Parse nmap XML scans and turn them into analyst-ready reports. NmapReport reads the XML that `nmap -oX scan.xml` writes, summarizes hosts, open ports and service banners, flags risky exposures with 16 rules mapped to stable IDs and severities, and reports them as text or JSON. Written in Python 3.10+ with zero external dependencies.

## Why

An nmap scan is noise until someone reads it: hundreds of ports, long service banners, closed and filtered rows. NmapReport does the first pass for you. It pulls out the open ports, groups repeated services across hosts, and points at the findings that matter in a report: Telnet, exposed databases, cleartext mail, old OpenSSH, backdoored vsftpd, container APIs and more.

## How it works

1. **Parse** the nmap XML document: scan metadata (`scanner`, `args`, `start`, `elapsed` from `runstats/finished`), every `host` (status, IPv4/IPv6/MAC addresses, hostnames, OS matches) and every `port` (port ID, protocol, state, service name, product, version, extra info, tunnel, CPEs). `extraports` summaries are ignored.
2. **Evaluate** each host that is `up` against the rule catalog. Only ports in state `open` trigger port rules. Version rules use the product and version banner reported by nmap.
3. **Report** hosts, service breakdown and findings in text or JSON, sorted by severity (critical, high, medium, low), then host, numeric port and rule ID.

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m nmapreport parse PATH [--format text|json] [--min-severity critical|high|medium|low] [-o FILE]
python -m nmapreport rules
python -m nmapreport --version
```

`PATH` is one nmap XML file, for example `nmap -sV -oX scan.xml 10.0.0.0/24`.

### Example: parse a web server scan

```
$ python -m nmapreport parse examples/web-server.xml
nmapreport 1.0.0: examples/web-server.xml: 1 host (1 up, 0 down), 3 open ports, 1 finding (critical 0, high 0, medium 0, low 1)

Hosts:
  10.0.0.5 (web01.example.com) up - 3 open: 22/tcp ssh (OpenSSH 9.6p1), 80/tcp http (Apache httpd 2.4.61), 443/tcp http (Apache httpd 2.4.61)

Services: 22/tcp ssh x1; 80/tcp http x1; 443/tcp http x1

[LOW] NMP-008 Cleartext HTTP service exposed - 10.0.0.5 80/tcp
  HTTP is open on 80/tcp without TLS.
  Evidence: port=80; protocol=tcp; service=http; product=Apache httpd; version=2.4.61
  Fix: Redirect HTTP to HTTPS and enable HSTS.
```

That run exits with code `0` because the only finding is below the default `--min-severity high` threshold.

### Example: parse an exposed database host

```
$ python -m nmapreport parse examples/exposed-db.xml
nmapreport 1.0.0: examples/exposed-db.xml: 1 host (1 up, 0 down), 16 open ports, 18 findings (critical 5, high 7, medium 4, low 2)

Hosts:
  10.0.0.9 (db01.example.com) up - 16 open: 21/tcp ftp (vsftpd 2.3.4), 22/tcp ssh (OpenSSH 7.4), 23/tcp telnet (Linux telnetd), 80/tcp http (Apache httpd 2.4.61), 110/tcp pop3 (Courier pop3d), 143/tcp imap (Courier Imapd), 445/tcp microsoft-ds (Samba smbd 3.6.25), 1433/tcp ms-sql-s (Microsoft SQL Server 2019), 3306/tcp mysql (MySQL 8.0.32), 5432/tcp postgresql (PostgreSQL 14.5), 5900/tcp vnc (RealVNC), 6379/tcp redis (Redis key-value store 7.0.11), 9200/tcp http (Elasticsearch REST API 7.17.9), 11211/tcp memcache (Memcached), 27017/tcp mongodb (MongoDB 6.0.5), 9999/tcp unknown

Services: 21/tcp ftp x1; 22/tcp ssh x1; 23/tcp telnet x1; 80/tcp http x1; 110/tcp pop3 x1; 143/tcp imap x1; 445/tcp microsoft-ds x1; 1433/tcp ms-sql-s x1; 3306/tcp mysql x1; 5432/tcp postgresql x1; 5900/tcp vnc x1; 6379/tcp redis x1; 9200/tcp http x1; 9999/tcp unknown x1; 11211/tcp memcache x1; 27017/tcp mongodb x1

[CRITICAL] NMP-001 Telnet service exposed - 10.0.0.9 23/tcp
  Telnet is open on 23/tcp (cleartext remote administration).
  Evidence: port=23; protocol=tcp; service=telnet; product=Linux telnetd
  Fix: Disable Telnet and use SSH (22/tcp) with key-based authentication and MFA where possible.
...
```

That run exits with code `1`. The 18 findings cover NMP-001 (1), NMP-007 (4), NMP-002 (1), NMP-011 (1), NMP-003 (1), NMP-006 (3), NMP-005 (1), NMP-012 (2), NMP-015 (2), NMP-008 (1) and NMP-013 (1).

### Bundled examples

| File | What it contains | Hosts (up/down) | Open ports | Findings | Exit at default |
| --- | --- | --- | --- | --- | --- |
| `examples/web-server.xml` | Web server with current OpenSSH and Apache, closed MySQL and filtered proxy port | 1 (1/0) | 3 | 1 (0 critical, 0 high, 0 medium, 1 low) | 0 |
| `examples/exposed-db.xml` | Database host with Telnet, FTP 2.3.4 backdoor, SMB, Redis, MongoDB, Elasticsearch, Memcached, VNC and more | 1 (1/0) | 16 | 18 (5 critical, 7 high, 4 medium, 2 low) | 1 |
| `examples/mixed-network.xml` | Web server with Apache 2.4.49, host with 20 open ports, up host with no open ports, down host | 4 (3/1) | 23 | 5 (0 critical, 2 high, 1 medium, 2 low) | 1 |
| `examples/legacy-network.xml` | Telnet, TFTP, rsh/rexec, Docker API, Kubernetes API, RDP, SMB, vsftpd 2.3.4, OpenSSH 5.3, Apache 2.2, CouchDB, cleartext mail, up host with no open ports | 3 (3/0) | 15 | 18 (3 critical, 8 high, 4 medium, 3 low) | 1 |

All 16 rules fire across the four examples.

### JSON output

```
$ python -m nmapreport parse examples/mixed-network.xml --format json
{
  "tool": "nmapreport",
  "version": "1.0.0",
  "file": "examples/mixed-network.xml",
  "scan": {
    "scanner": "nmap",
    "args": "nmap -sV -O -oX examples/mixed-network.xml 10.0.0.0/24",
    "start": 1766200200,
    "elapsed": 41.77
  },
  "summary": {
    "hosts_scanned": 4,
    "hosts_up": 3,
    "hosts_down": 1,
    "open_ports": 23,
    "total": 5,
    "critical": 0,
    "high": 2,
    "medium": 1,
    "low": 2
  },
  "services": [
    {
      "port": 22,
      "protocol": "tcp",
      "service": "ssh",
      "product": "OpenSSH",
      "version": "9.6p1",
      "hosts": 1
    },
...
```

The full report has `services` (open ports grouped with host counts), `hosts` (address, IPv6, MAC, hostnames, status, open ports, open port count, OS matches) and `findings` (rule ID, severity, file, host, port, title, detail, remediation, evidence). Use `-o report.json` to write it to a file.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Parse completed, no finding at or above `--min-severity` (default `high`) |
| `1` | Parse completed and at least one finding is at or above `--min-severity` |
| `2` | Usage, I/O or parse error (missing file, directory, invalid XML, wrong root element, bad port ID, missing port ID) |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| NMP-001 | critical | Telnet open on 23/tcp |
| NMP-002 | high | FTP open on 21/tcp |
| NMP-003 | high | SMB open on 445/tcp or NetBIOS session service on 139/tcp |
| NMP-004 | high | Remote Desktop open on 3389/tcp |
| NMP-005 | high | VNC open on 5900-5999/tcp (except known database ports such as CouchDB on 5984/tcp) |
| NMP-006 | high | Database open: MySQL/MariaDB 3306/tcp, PostgreSQL 5432/tcp, SQL Server 1433/tcp, Oracle 1521/tcp, CouchDB 5984/tcp |
| NMP-007 | critical | Data store open: Redis 6379/tcp, MongoDB 27017/tcp, Elasticsearch 9200/tcp, Memcached 11211/tcp |
| NMP-008 | low | Cleartext HTTP open on 80/tcp |
| NMP-009 | high | Legacy services: rexec 512/tcp, rlogin 513/tcp, rsh 514/tcp, TFTP 69/udp |
| NMP-010 | medium | Host with 20 or more open ports |
| NMP-011 | high | Known-vulnerable banner: vsftpd 2.3.4 (CVE-2011-2523); Apache httpd 2.4.49 or 2.4.50 (CVE-2021-41773, CVE-2021-42013) |
| NMP-012 | medium | Outdated major version banner: OpenSSH 5-7, Apache httpd 2.2, Microsoft IIS 6.0 or 7.0, Samba 3.x, PHP 5.x |
| NMP-013 | low | Open port with no service name or service `unknown` |
| NMP-014 | low | Host is up but has no open ports |
| NMP-015 | medium | Cleartext mail: POP3 110/tcp, IMAP 143/tcp |
| NMP-016 | critical | Container or cluster API open: Docker 2375/tcp and 2376/tcp, etcd 2379/tcp and 2380/tcp, Kubernetes API 6443/tcp, kubelet 10250/tcp and 10255/tcp, Consul 8500/tcp |

Every finding carries the rule ID, severity, file, host, port (when the rule is port-based), plain detail, evidence (port, protocol, service, product, version) and a concrete fix. Each rule fires at most once per port; NMP-010 and NMP-014 fire at most once per host. `python -m nmapreport rules` prints the full catalog with descriptions and fixes.

## Project layout

```
nmapreport/
  __init__.py    version
  __main__.py    python -m nmapreport entry point
  models.py      Rule, Port, Host, HostAddress, ScanInfo, ParsedScan, Finding, ScanResult, NmapError
  parser.py      nmap XML parsing and validation
  rules.py       rule catalog, version helpers, host and scan evaluation
  engine.py      file loading and scan_file
  formats.py     text and JSON renderers
  cli.py         argparse CLI and exit codes
tests/           unittest suite (247 tests)
examples/        four sample nmap XML scans
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 247 tests and covers parsing (scan info, hosts, addresses, IPv6, MAC, hostnames, OS matches, ports, services, CPEs, namespaces, malformed documents and port IDs), every rule with positive, negative and boundary cases, the version helpers, finding order, both output formats, JSON report structure and CLI exit codes and error paths. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Input must be nmap XML from `nmap -oX`. NmapReport does not run nmap and does not parse grepable or normal output.
- Version findings are banner heuristics from a short, documented list. A service that hides its version will not match NMP-011 or NMP-012, and a banner is not proof that a host is exploitable.
- NSE script output, OS match details, traceroute and scan timing statistics are ignored.
- Host rules (NMP-010, NMP-014) work on `open` ports only; `open|filtered` ports are not counted.
- UDP rules only cover the listed ports (TFTP 69/udp); there is no UDP service inference.
- The scan is treated as one snapshot. NmapReport does not compare scans over time or resolve hostnames and CPEs.

## License

MIT. See [LICENSE](LICENSE).
