from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import List


@dataclass(slots=True)
class HostResult:
    ip: str
    reachable: bool
    open_ports: List[int] = field(default_factory=list)


@dataclass(slots=True)
class ScanReport:
    scan_type: str
    target: str
    created_at: datetime
    hosts: List[HostResult]

    def summary(self) -> str:
        reachable = sum(1 for host in self.hosts if host.reachable)
        return f"{self.scan_type.upper()} scan for {self.target}: {reachable}/{len(self.hosts)} hosts reachable"
