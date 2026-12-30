"""CYRNEX API: lets the dashboard run scans, look up CVEs and read live alerts.

It only accepts connections from this computer, because anyone who can reach
it could use it to scan other machines.
"""

import argparse
import asyncio
import socket
import threading
import time
from collections import deque
from dataclasses import asdict
from datetime import datetime

import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from scapy.all import AsyncSniffer, conf
from starlette.middleware.trustedhost import TrustedHostMiddleware

from cyrnex.scanner import parse_ports, run
from cyrnex.vulns import LookupFailed, find_vulnerabilities, identify
from cyrnex.watch import (Alert, ArpDetector, ScanDetector, Watcher, find_interface,
                          packet_filter)

PORT = 8765
NVD_PAUSE = 6  # Seconds between lookups, to respect NVD's request limit

app = FastAPI(title="CYRNEX")
# Refuse other host names, so a malicious website can't reach this API.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])


class ScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=253, examples=["127.0.0.1"])
    ports: str = Field(default="1-1024", max_length=500)


class VulnRequest(BaseModel):
    version: str = Field(min_length=1, max_length=200, examples=["nginx/1.24.0"])


class WatchRequest(BaseModel):
    interface: int | None = Field(description="Interface number, or null to stop")


class Monitor:
    """Runs the traffic analyzer in the background and remembers its alerts."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.sniffer: AsyncSniffer | None = None
        self.watcher: Watcher | None = None
        self.interface: int | None = None
        self.alerts: deque[dict] = deque(maxlen=200)

    def remember(self, alert: Alert) -> None:
        now = datetime.now().isoformat(timespec="seconds")
        self.alerts.appendleft({"time": now, **asdict(alert)})

    def stop(self) -> None:
        with self.lock:
            self._stop()

    def _stop(self) -> None:
        if self.sniffer and self.sniffer.running:
            self.sniffer.stop()
        self.sniffer = None
        self.interface = None

    def start(self, index: int) -> None:
        interface = find_interface(index)
        with self.lock:
            self._stop()
            ready = threading.Event()
            self.watcher = Watcher(ScanDetector(15, 10), ArpDetector(), self.remember)
            self.sniffer = AsyncSniffer(
                iface=interface, filter=packet_filter(interface),
                prn=self.watcher.handle, store=False, started_callback=ready.set)
            self.sniffer.start()
            if not ready.wait(timeout=5):
                self.sniffer = None
                raise RuntimeError("could not start capturing packets")
            self.interface = index

    def status(self) -> dict:
        running = bool(self.sniffer and self.sniffer.running)
        return {
            "watching": running,
            "interface": self.interface if running else None,
            "packets": self.watcher.packets if self.watcher else 0,
            "alerts": list(self.alerts),
        }


class VulnCache:
    """Remembers CVE results and spaces out requests to NVD."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.results: dict[tuple[str, str, str], list[dict]] = {}
        self.last_request = 0.0

    def find(self, software) -> list[dict]:
        key = (software.names[0], software.version, software.update)
        with self.lock:
            if key not in self.results:
                wait = self.last_request + NVD_PAUSE - time.monotonic()
                if self.last_request and wait > 0:
                    time.sleep(wait)
                try:
                    found = find_vulnerabilities(software)
                finally:
                    self.last_request = time.monotonic()
                self.results[key] = [asdict(item) for item in found]
            return self.results[key]


monitor = Monitor()
cache = VulnCache()


@app.get("/api/interfaces")
def list_interfaces() -> list[dict]:
    """Network connections that can be watched."""
    return [{"index": int(item.index), "name": item.description or item.name, "ip": item.ip}
            for item in conf.ifaces.values() if item.ip]


@app.post("/api/scan")
async def scan_target(request: ScanRequest) -> dict:
    """Scan a target and identify the service on each open port."""
    try:
        ports = parse_ports(request.ports)
    except argparse.ArgumentTypeError as error:
        raise HTTPException(400, str(error))
    try:
        ip = await asyncio.to_thread(socket.gethostbyname, request.target)
    except (OSError, UnicodeError):
        raise HTTPException(400, f"could not find host '{request.target}'")

    started = time.perf_counter()
    results = await run(request.target, ip, ports, timeout=1.0, workers=200)
    return {
        "target": request.target,
        "ip": ip,
        "ports_scanned": len(ports),
        "seconds": round(time.perf_counter() - started, 2),
        "services": [{"port": port, **asdict(service)} for port, service in results],
    }


@app.post("/api/vulns")
def look_up_vulns(request: VulnRequest) -> list[dict]:
    """Find known CVEs for every product named in a version string."""
    report = []
    for software in identify(request.version):
        try:
            found = cache.find(software)
        except LookupFailed as error:
            raise HTTPException(502, str(error))
        report.append({"product": software.names[0].split(":")[1],
                       "version": software.version + software.update, "cves": found})
    return report


@app.get("/api/watch")
def watch_status() -> dict:
    """Whether the analyzer is running, and its alerts, newest first."""
    return monitor.status()


@app.put("/api/watch")
def set_watch(request: WatchRequest) -> dict:
    """Start watching an interface, or stop if the interface is null."""
    try:
        if request.interface is None:
            monitor.stop()
        else:
            monitor.start(request.interface)
    except ValueError as error:
        raise HTTPException(400, str(error))
    except RuntimeError as error:
        raise HTTPException(500, str(error))
    return monitor.status()


if __name__ == "__main__":
    print(f"\nCYRNEX | API running, open http://127.0.0.1:{PORT}/docs\n")
    uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")