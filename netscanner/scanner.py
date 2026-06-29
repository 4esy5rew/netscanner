from __future__ import annotations

import ipaddress
import errno
import selectors
import socket
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, Sequence

from .models import HostResult, ScanReport


class PortScanner:
    def __init__(self, timeout: float = 0.1, max_in_flight: int = 128) -> None:
        self.timeout = timeout
        self.max_in_flight = max(1, max_in_flight)

    def scan(
        self,
        host: str,
        ports: Sequence[int],
        max_in_flight: int | None = None,
    ) -> HostResult:
        result = HostResult(ip=host, reachable=False)
        in_flight_limit = self.max_in_flight if max_in_flight is None else max(1, max_in_flight)

        if len(ports) == 0:
            return result

        selector = selectors.DefaultSelector()
        in_flight: dict[int, tuple[socket.socket, int, float]] = {}
        port_iter = iter(ports)
        launched = 0

        def launch_next() -> bool:
            nonlocal launched
            try:
                port = next(port_iter)
            except StopIteration:
                return False

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setblocking(False)
            try:
                err = sock.connect_ex((host, port))
            except OSError:
                sock.close()
                launched += 1
                return True

            launched += 1
            if err in (0, errno.EISCONN):
                sock.close()
                result.open_ports.append(port)
                result.reachable = True
                return True

            if err not in (errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK, errno.EINTR):
                sock.close()
                return True

            selector.register(sock, selectors.EVENT_WRITE, data=port)
            in_flight[sock.fileno()] = (sock, port, time.monotonic())
            return True

        while len(in_flight) < in_flight_limit and launch_next():
            pass

        while in_flight:
            now = time.monotonic()
            timeout = self.timeout
            if in_flight:
                next_deadline = min(start + self.timeout for _, _, start in in_flight.values())
                timeout = max(0.0, min(timeout, next_deadline - now))

            events = selector.select(timeout)
            now = time.monotonic()

            for key, _ in events:
                sock = key.fileobj
                port = key.data
                fileno = sock.fileno()
                in_flight.pop(fileno, None)
                try:
                    selector.unregister(sock)
                except (KeyError, OSError):
                    pass
                err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                sock.close()
                if err == 0:
                    result.open_ports.append(port)
                    result.reachable = True

            expired = [fileno for fileno, (_, _, start) in in_flight.items() if now - start >= self.timeout]
            for fileno in expired:
                sock, port, _ = in_flight.pop(fileno)
                try:
                    selector.unregister(sock)
                except (KeyError, OSError):
                    pass
                sock.close()

            while len(in_flight) < in_flight_limit and launch_next():
                pass

        result.open_ports.sort()
        return result


class SubnetScanner:
    def __init__(self, timeout: float = 0.1) -> None:
        self.timeout = timeout
        self.port_scanner = PortScanner(timeout=timeout)

    def scan_subnet(
        self,
        subnet: str,
        probe_ports: Sequence[int],
        detail_ports: Sequence[int] | None = None,
        max_workers: int = 256,
        progress_callback: Callable[[str], None] | None = None,
        discovery_enabled: bool = True,
    ) -> ScanReport:
        network = ipaddress.ip_network(subnet, strict=False)
        hosts = [str(host) for host in network.hosts()]

        if discovery_enabled:
            if progress_callback is not None:
                progress_callback(f"discovery started ({len(hosts)} hosts)")
            discovery_results = self._discover_hosts(hosts, probe_ports, max_workers, progress_callback)
            reachable_hosts = [result.ip for result in discovery_results if result.reachable]
            if progress_callback is not None:
                progress_callback(f"discovery complete ({len(reachable_hosts)}/{len(hosts)} hosts reachable)")
        else:
            reachable_hosts = hosts
            discovery_results = [HostResult(ip=host, reachable=True) for host in hosts]

        if detail_ports is None:
            results = discovery_results
        else:
            results = self._scan_hosts(reachable_hosts, detail_ports, max_workers, progress_callback, "ports")
            for result in results:
                result.reachable = True

        return ScanReport(
            scan_type="subnet",
            target=str(network),
            created_at=datetime.now(),
            hosts=results,
        )

    def _scan_hosts(
        self,
        hosts: Sequence[str],
        ports: Sequence[int],
        max_workers: int,
        progress_callback: Callable[[str], None] | None,
        phase: str,
    ) -> list[HostResult]:
        total = len(hosts)
        if total == 0:
            return []

        effective_workers = max_workers
        if phase == "ports":
            # Keep port scans under a tighter socket budget.
            effective_workers = max(1, min(max_workers, 16))
            port_flight_limit = max(16, min(self.port_scanner.max_in_flight, 1024 // effective_workers))
        else:
            port_flight_limit = self.port_scanner.max_in_flight

        if effective_workers <= 1:
            results: list[HostResult] = []
            for index, host in enumerate(hosts, start=1):
                if progress_callback is not None:
                    progress_callback(f"{phase} {host} ({index}/{total})")
                result = self.port_scanner.scan(
                    host,
                    ports,
                    max_in_flight=port_flight_limit,
                )
                if progress_callback is not None:
                    progress_callback(f"{phase} {host} complete ({index}/{total})")
                results.append(result)
            return results

        results: list[HostResult | None] = [None] * total
        with ThreadPoolExecutor(max_workers=effective_workers) as executor:
            future_to_index = {
                executor.submit(
                    self.port_scanner.scan,
                    host,
                    ports,
                    port_flight_limit,
                ): (index, host)
                for index, host in enumerate(hosts)
            }
            completed = 0
            for future in as_completed(future_to_index):
                index, host = future_to_index[future]
                results[index] = future.result()
                completed += 1
                if progress_callback is not None:
                    progress_callback(f"{phase} {host} complete ({completed}/{total})")

        return [result for result in results if result is not None]

    def _discover_hosts(
        self,
        hosts: Sequence[str],
        probe_ports: Sequence[int],
        max_workers: int,
        progress_callback: Callable[[str], None] | None,
    ) -> list[HostResult]:
        total = len(hosts)
        if total == 0:
            return []

        if max_workers <= 1:
            results: list[HostResult] = []
            for index, host in enumerate(hosts, start=1):
                results.append(HostResult(ip=host, reachable=self._is_host_alive(host, probe_ports)))
            return results

        results: list[HostResult | None] = [None] * total
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_index = {
                executor.submit(self._is_host_alive, host, probe_ports): (index, host)
                for index, host in enumerate(hosts)
            }
            for future in as_completed(future_to_index):
                index, host = future_to_index[future]
                results[index] = HostResult(ip=host, reachable=future.result())

        return [result for result in results if result is not None]

    def _is_host_alive(self, host: str, probe_ports: Sequence[int]) -> bool:
        for port in probe_ports:
            try:
                with socket.create_connection((host, port), timeout=self.timeout):
                    return True
            except OSError as e:
                # A refused probe still counts as a live host.
                if getattr(e, "errno", None) == errno.ECONNREFUSED:
                    return True
                continue
        return False


def normalize_ports(ports: Iterable[str]) -> list[int]:
    normalized: list[int] = []
    for raw_port in ports:
        port = int(raw_port)
        if port < 1 or port > 65535:
            raise ValueError(f"Invalid port: {port}")
        normalized.append(port)
    return normalized
