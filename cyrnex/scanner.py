"""CYRNEX port scanner: finds open TCP ports and identifies their services,
with an optional check for known vulnerabilities.

Only scan systems you own or have permission to test.
"""

import argparse
import asyncio
import socket
import time

from cyrnex.services import Service, detect
from cyrnex.vulns import LookupFailed, Software, find_vulnerabilities, identify

NVD_PAUSE = 6  # Seconds between lookups, to respect NVD's request limit
CVES_SHOWN = 5


def parse_ports(text: str) -> list[int]:
    """Turn '22,80,8000-8010' into a sorted list of port numbers."""
    ports: set[int] = set()
    for part in text.split(","):
        try:
            if "-" in part:
                start, end = (int(value) for value in part.split("-", 1))
            else:
                start = end = int(part)
        except ValueError:
            raise argparse.ArgumentTypeError(f"'{part}' is not a valid port or range")
        if not 1 <= start <= end <= 65535:
            raise argparse.ArgumentTypeError(f"'{part}' must be within 1-65535, low to high")
        ports.update(range(start, end + 1))
    return sorted(ports)


async def is_open(ip: str, port: int, timeout: float) -> bool:
    """Try a full TCP connection. If it succeeds, the port is open."""
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return False
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return True


async def scan(ip: str, ports: list[int], timeout: float, workers: int) -> list[int]:
    """Check many ports at once, with at most `workers` connections open."""
    limit = asyncio.Semaphore(workers)

    async def check(port: int) -> int | None:
        async with limit:
            return port if await is_open(ip, port, timeout) else None

    results = await asyncio.gather(*(check(port) for port in ports))
    return [port for port in results if port is not None]


async def run(host: str, ip: str, ports: list[int], timeout: float,
              workers: int) -> list[tuple[int, Service]]:
    """Find the open ports, then identify the service on each one."""
    open_ports = await scan(ip, ports, timeout, workers)
    limit = asyncio.Semaphore(workers)

    async def describe(port: int) -> tuple[int, Service]:
        async with limit:
            return port, await detect(host, ip, port, timeout)

    return await asyncio.gather(*(describe(port) for port in open_ports))


def print_services(results: list[tuple[int, Service]]) -> None:
    """Print the table of open ports."""
    if not results:
        print("No open ports found.")
        return
    print(f"{'PORT':<8}{'SERVICE':<18}VERSION")
    for port, service in results:
        name = service.name if service.confirmed else f"{service.name}?"
        print(f"{port:<8}{name:<18}{service.version or '-'}")
    print("\n? = guessed from the port number, not confirmed")


def print_vulnerabilities(results: list[tuple[int, Service]]) -> None:
    """Look up known CVEs for every product version we recognised."""
    products: dict[tuple[str, str, str], tuple[Software, list[int]]] = {}
    for port, service in results:
        for software in identify(service.version):
            key = (software.names[0], software.version, software.update)
            products.setdefault(key, (software, []))[1].append(port)

    print("\nVULNERABILITIES")
    if not products:
        print("  No recognised software versions to check.")
        return
    for index, (software, ports) in enumerate(products.values()):
        if index:
            time.sleep(NVD_PAUSE)
        product = software.names[0].split(":")[1]
        where = ", ".join(str(port) for port in ports)
        print(f"\n  {product} {software.version}{software.update} (port {where})")
        try:
            found = find_vulnerabilities(software)
        except LookupFailed as error:
            print(f"    {error}")
            continue
        for item in found[:CVES_SHOWN]:
            print(f"    {item.score:<5}{item.severity:<10}{item.id}")
        if len(found) > CVES_SHOWN:
            print(f"    ...and {len(found) - CVES_SHOWN} more")
        print(f"    {len(found)} possible CVEs")
    print("\n  Matched by version only, so check each one.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="cyrnex", description="CYRNEX port scanner")
    parser.add_argument("target", help="IP address or hostname to scan")
    parser.add_argument("-p", "--ports", type=parse_ports, default="1-1024",
                        help="ports to scan, e.g. 22,80,8000-8010 (default: 1-1024)")
    parser.add_argument("-t", "--timeout", type=float, default=1.0,
                        help="seconds to wait per port (default: 1.0)")
    parser.add_argument("-w", "--workers", type=int, default=200,
                        help="maximum connections at once (default: 200)")
    parser.add_argument("--vulns", action="store_true",
                        help="also look up known CVEs for the versions found")
    args = parser.parse_args()
    if args.timeout <= 0 or args.workers < 1:
        parser.error("timeout must be above 0 and workers must be at least 1")

    try:
        ip = socket.gethostbyname(args.target)
    except OSError:
        parser.error(f"could not find host '{args.target}'")

    print(f"\nCYRNEX | scanning {args.target} ({ip}), {len(args.ports)} ports\n")
    started = time.perf_counter()
    results = asyncio.run(run(args.target, ip, args.ports, args.timeout, args.workers))
    elapsed = time.perf_counter() - started

    print_services(results)
    print(f"\n{len(results)} open, finished in {elapsed:.2f}s")
    if args.vulns:
        print_vulnerabilities(results)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nScan stopped.")