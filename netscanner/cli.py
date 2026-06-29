from __future__ import annotations

import argparse
import time
from datetime import datetime
from pathlib import Path
from typing import Sequence

from .exporters import JsonExporter
from .scanner import SubnetScanner, normalize_ports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscanner",
        description="Host discovery and port scan for a subnet.",
    )

    parser.add_argument("-v", "--verbose", action="store_true", help="Show scan progress while hosts are being checked.")
    parser.add_argument("-w", "--workers", type=int, default=256, help="Number of parallel host scans. Default is 256 for fast LAN scanning.")
    parser.add_argument("-d", "--discover", action="store_true", help="Only perform host discovery; do not run detailed port scan.")

    parser.add_argument("subnet", help="Subnet in CIDR notation, for example 192.168.1.0/24.")
    parser.add_argument("--timeout", type=float, default=0.1, help="Socket timeout in seconds (default: 0.1 for fast LAN scans).")
    parser.add_argument("--probe-ports", nargs="*", default=["22", "53", "80", "139", "443", "445"], help="Ports used for host discovery.")
    parser.add_argument("--ports", nargs="*", default=None, help="Ports to scan on discovered hosts after discovery. If omitted, all ports 1-65535 are scanned.")
    parser.add_argument("--interval", type=float, default=0.0, help="Repeat the subnet scan every N seconds. Use 0 for a single scan.")
    parser.add_argument("--iterations", type=int, default=None, help="Number of interval scans to run. Omit for endless repetition until interrupted.")
    parser.add_argument("--export", type=Path, help="Optional path for JSON export.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    scanner = SubnetScanner(timeout=args.timeout)
    workers = max(1, args.workers)
    verbose = args.verbose

    # Parse values once so the rest of the flow works with typed data.
    probe_ports = normalize_ports(args.probe_ports)
    discover_only = args.discover
    if discover_only:
        detail_ports = None
    else:
        detail_ports = normalize_ports(args.ports) if args.ports else range(1, 65536)

    if verbose:
        _print_scan_header(args.subnet, detail_ports, workers, datetime.now())

    if args.interval and args.interval > 0:
        _run_interval_scans(
            scanner=scanner,
            subnet=args.subnet,
            probe_ports=probe_ports,
            detail_ports=detail_ports,
            interval=args.interval,
            iterations=args.iterations,
            export_path=args.export,
            workers=workers,
            verbose=verbose,
            discover_only=discover_only,
        )
        return 0

    try:
        report = scanner.scan_subnet(
            args.subnet,
            probe_ports,
            detail_ports=detail_ports,
            max_workers=workers,
            progress_callback=_progress_printer("subnet", verbose),
            discovery_enabled=True,
        )
    except KeyboardInterrupt:
        print("Scan interrupted by user", flush=True)
        return 130

    _print_report(report, discover_only=discover_only)

    if args.export:
        exporter = JsonExporter()
        output_path = exporter.export(report, args.export, discovery_only=discover_only)
        print(f"Exported report to {output_path}")

    return 0


def _run_interval_scans(
    scanner: SubnetScanner,
    subnet: str,
    probe_ports: Sequence[int],
    detail_ports: Sequence[int] | None,
    interval: float,
    iterations: int,
    export_path: Path | None,
    workers: int,
    verbose: bool,
    discover_only: bool,
) -> None:
    exporter = JsonExporter()
    run_number = 0

    while True:
        run_number += 1
        print(f"\nInterval scan {run_number}")
        if verbose:
            _print_scan_header(subnet, detail_ports, workers, datetime.now())
        try:
            report = scanner.scan_subnet(
                subnet,
                probe_ports,
                detail_ports=detail_ports,
                max_workers=workers,
                progress_callback=_progress_printer("subnet", verbose),
                discovery_enabled=True,
            )
        except KeyboardInterrupt:
            print("Interval scan interrupted by user", flush=True)
            return
        _print_report(report, discover_only=discover_only)

        if export_path:
            # Keep interval exports from overwriting each other.
            output_path = _export_snapshot(
                exporter,
                report,
                export_path,
                discover_only,
            )
            print(f"Exported report to {output_path}")

        if iterations is not None and iterations > 0 and run_number >= iterations:
            break

        time.sleep(interval)


def _export_snapshot(
    exporter,
    report,
    export_path: Path,
    discovery_only: bool,
) -> Path:
    suffix = export_path.suffix or ".json"
    stem = export_path.stem if export_path.suffix else export_path.name
    # Keep repeated exports readable and unique.
    timestamp = report.created_at.strftime("%Y-%m-%d_%H-%M-%S")
    path = export_path.with_name(f"{stem}-{timestamp}{suffix}")
    return exporter.export(report, path, discovery_only=discovery_only)


def _progress_printer(label: str, verbose: bool):
    if not verbose:
        return None

    def callback(message: str) -> None:
        print(f"[{label}] {message}", flush=True)

    return callback


def _print_scan_header(
    subnet: str,
    detail_ports: Sequence[int] | None,
    workers: int,
    started_at: datetime,
) -> None:
    print(f"[subnet] scan started at {started_at:%Y-%m-%d %H:%M:%S}", flush=True)
    if detail_ports is None:
        print(f"[subnet] discovery-only on {subnet} with {workers} worker(s)", flush=True)
    else:
        print(
            f"[subnet] discovery on {subnet}; scanning {len(detail_ports)} port(s) on live hosts with {workers} worker(s)",
            flush=True,
        )


def _print_report(report, discover_only: bool) -> None:
    print(report.summary())
    print()
    if discover_only:
        # Discovery-only output shows reachable hosts only.
        reachable_hosts = [host for host in report.hosts if host.reachable]
        print(f"{'IP':<18}")
        print("-" * 18)
        for host in reachable_hosts:
            print(f"{host.ip:<18}")
        if not reachable_hosts:
            print("(no reachable hosts found)")
        return

    print(f"{'IP':<18} {'Open Ports':<20}")
    print("-" * 40)
    for host in report.hosts:
        open_ports = ",".join(str(port) for port in host.open_ports) or "-"
        print(f"{host.ip:<18} {open_ports:<20}")
