"""CYRNEX traffic analyzer: watches live packets and alerts on attacks.

Detects port scans and ARP spoofing. Only monitor networks you own or have
permission to monitor.
"""

import argparse
from collections import defaultdict
from datetime import datetime

from scapy.all import ARP, IP, TCP, conf, sniff
from scapy.error import Scapy_Exception

SYN_ONLY = "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"  # New connection attempts


class ScanDetector:
    """Alerts when one source tries many different ports on one target."""

    def __init__(self, max_ports: int, window: float, quiet: float = 30):
        self.max_ports = max_ports  # Different ports allowed inside the window
        self.window = window        # Seconds we look back
        self.quiet = quiet          # Seconds before repeating the same alert
        self.attempts: dict[tuple[str, str], dict[int, float]] = defaultdict(dict)
        self.last_alert: dict[tuple[str, str], float] = {}

    def check(self, now: float, source: str, target: str, port: int) -> str | None:
        pair = (source, target)
        recent = {old_port: seen for old_port, seen in self.attempts[pair].items()
                  if now - seen <= self.window}
        recent[port] = now
        self.attempts[pair] = recent

        if len(recent) <= self.max_ports:
            return None
        if now - self.last_alert.get(pair, float("-inf")) < self.quiet:
            return None
        self.last_alert[pair] = now
        return (f"PORT SCAN  {source} tried {len(recent)} ports on {target} "
                f"within {self.window:g}s")


class ArpDetector:
    """Alerts when an IP address suddenly moves to a different device."""

    def __init__(self) -> None:
        self.owners: dict[str, str] = {}

    def check(self, ip: str, mac: str) -> str | None:
        if ip == "0.0.0.0":  # A device checking if an address is free
            return None
        previous = self.owners.get(ip)
        self.owners[ip] = mac
        if previous and previous != mac:
            return f"ARP CHANGE  {ip} moved from {previous} to {mac} (possible spoofing)"
        return None


class Watcher:
    """Passes each captured packet to the right detector."""

    def __init__(self, scans: ScanDetector, arp: ArpDetector):
        self.scans = scans
        self.arp = arp
        self.packets = 0
        self.alerts = 0

    def handle(self, packet) -> None:
        self.packets += 1
        alert = None
        if packet.haslayer(ARP):
            alert = self.arp.check(packet[ARP].psrc, packet[ARP].hwsrc)
        elif packet.haslayer(IP) and packet.haslayer(TCP):
            alert = self.scans.check(float(packet.time), packet[IP].src,
                                     packet[IP].dst, packet[TCP].dport)
        if alert:
            self.alerts += 1
            print(f"[{datetime.now():%H:%M:%S}] ALERT  {alert}", flush=True)


def find_interface(index: int | None):
    """Use the interface with this number, or the main one if none was given."""
    if index is None:
        return conf.iface
    for interface in conf.ifaces.values():
        if int(interface.index) == index:
            return interface
    raise ValueError(f"no network interface with number {index}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="cyrnex", description="CYRNEX traffic analyzer")
    parser.add_argument("-i", "--interface", type=int,
                        help="interface number (default: your main connection)")
    parser.add_argument("--ports", type=int, default=15,
                        help="alert above this many different ports (default: 15)")
    parser.add_argument("--window", type=float, default=10,
                        help="seconds to look back (default: 10)")
    args = parser.parse_args()
    if args.ports < 1 or args.window <= 0:
        parser.error("ports must be at least 1 and window must be above 0")

    try:
        interface = find_interface(args.interface)
    except ValueError as error:
        parser.error(str(error))

    # Loopback traffic never leaves the computer, so it has no ARP.
    loopback = interface.ip == "127.0.0.1"
    packet_filter = SYN_ONLY if loopback else f"arp or ({SYN_ONLY})"

    watcher = Watcher(ScanDetector(args.ports, args.window), ArpDetector())
    print(f"\nCYRNEX | watching {interface.description or interface.name}")
    print("Press Ctrl+C to stop.\n", flush=True)
    try:
        sniff(iface=interface, filter=packet_filter, prn=watcher.handle, store=False)
    except (OSError, Scapy_Exception) as error:
        parser.error(f"could not capture packets: {error}")
    print(f"\n{watcher.packets} packets checked, {watcher.alerts} alerts")


if __name__ == "__main__":
    main()