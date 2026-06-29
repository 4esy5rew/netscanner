# Netscanner CLI

Compact Python network scanner for subnet discovery, optional port scanning, and JSON export.

## Overview

Netscanner is optimized for local networks and runs in two phases:

1. Host discovery using TCP probe ports
2. Optional port scan for discovered hosts

The port scan uses a non-blocking TCP connect loop with a bounded number of in-flight sockets. This keeps the implementation portable while still being significantly faster than sequential scanning.

## Features

- Fast subnet discovery with parallel worker threads
- Optional detailed scan up to ports 1-65535
- Clean terminal report with IP and open ports
- Compact JSON export format
- Interval-based scans for continuous monitoring

## Requirements

- Python 3.11+
- No external dependencies (standard library only)

## Quick Start

```bash
python netscanner_cli.py 192.168.1.0/24
```

## Common Examples

Discovery only:

```bash
python netscanner_cli.py 192.168.1.0/24 --discover
```

Discovery with verbose phase output:

```bash
python netscanner_cli.py 192.168.1.0/24 --discover --verbose
```

Targeted port scan:

```bash
python netscanner_cli.py 192.168.1.0/24 --ports 22 80 443 8080
```

Interval scan every 5 minutes, 6 runs:

```bash
python netscanner_cli.py 192.168.1.0/24 --interval 300 --iterations 6
```

Scan with JSON export:

```bash
python netscanner_cli.py 192.168.1.0/24 --export report.json
```

## CLI Options

| Option | Description | Default |
|---|---|---|
| `subnet` | Target network in CIDR notation, e.g. `192.168.1.0/24` | - |
| `-d`, `--discover` | Discovery only (skip detailed port scan) | `false` |
| `-v`, `--verbose` | Show general progress information per scan phase | `false` |
| `-w`, `--workers` | Number of parallel host scans | `256` |
| `--timeout` | Socket timeout in seconds | `0.1` |
| `--probe-ports` | Probe ports used for discovery | `22 53 80 139 443 445` |
| `--ports` | Ports for detailed scan; if omitted, scans 1-65535 | `None` |
| `--interval` | Repeat scan every N seconds (`0` = run once) | `0` |
| `--iterations` | Number of interval runs; omitted means run until interrupted | `None` |
| `--export` | Path for JSON output | `None` |

## Terminal Output

Example format:

```text
SUBNET scan for 192.168.1.0/24: 12/16 hosts reachable

IP                 Open Ports
----------------------------------------
192.168.1.1        22,80,443
192.168.1.10       -
```

## JSON Export

The export intentionally stores only essential results:

```json
{
	"target": "192.168.1.0/24",
	"created_at": "2026-06-26T12:34:56.123456",
	"hosts": [
		{
			"ip": "192.168.1.1",
			"open_ports": [22, 80, 443]
		}
	]
}
```

For interval scans with `--export`, filenames are timestamped, for example `report-2026-06-26_12-34-56.json`.

## Notes

- Run scans only on networks you are authorized to test.
- Very large subnets and full port ranges can still take time, even with optimization.
