from __future__ import annotations

import json
from pathlib import Path

from .models import ScanReport


class JsonExporter:
    def export(self, report: ScanReport, path: str | Path, discovery_only: bool = False) -> Path:
        output_path = Path(path)
        if discovery_only:
            discovery_hosts = [host for host in report.hosts if host.reachable]
            # Discovery exports list reachable hosts only.
            reachable_hosts = sum(1 for host in report.hosts if host.reachable)
            payload = {
                "target": report.target,
                "created_at": report.created_at.isoformat(),
                "mode": "discovery",
                "summary": {
                    "total_hosts": len(report.hosts),
                    "reachable_hosts": reachable_hosts,
                    "unreachable_hosts": len(report.hosts) - reachable_hosts,
                },
                "hosts": [{"ip": host.ip} for host in discovery_hosts],
            }
        else:
            # Port-scan exports stay compact.
            payload = {
                "target": report.target,
                "created_at": report.created_at.isoformat(),
                "mode": "port-scan",
                "hosts": [
                    {
                        "ip": host.ip,
                        "open_ports": host.open_ports,
                    }
                    for host in report.hosts
                ],
            }
        output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return output_path
