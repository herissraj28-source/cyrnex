"""CYRNEX port scanner: finds open TCP ports and identifies their services.

Only scan systems you own or have permission to test.
"""

import argparse
import asyncio
import socket
import time

from cyrnex.services import Service, detect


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

    async def identify(port: int) -> tuple[int, Service]:
        async with limit:
            return port, await detect(host, ip, port, timeout)

    return await asyncio.gather(*(identify(port) for port in open_ports))


def main() -> None:
    parser = argparse.ArgumentParser(prog="cyrnex", description="CYRNEX port scanner")
    parser.add_argument("target", help="IP address or hostname to scan")
    parser.add_argument("-p", "--ports", type=parse_ports, default="1-1024",
                        help="ports to scan, e.g. 22,80,8000-8010 (default: 1-1024)")
    parser.add_argument("-t", "--timeout", type=float, default=1.0,
                        help="seconds to wait per port (default: 1.0)")
    parser.add_argument("-w", "--workers", type=int, default=200,
                        help="maximum connections at once (default: 200)")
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

    if results:
        print(f"{'PORT':<8}{'SERVICE':<18}VERSION")
        for port, service in results:
            name = service.name if service.confirmed else f"{service.name}?"
            print(f"{port:<8}{name:<18}{service.version or '-'}")
        print("\n? = guessed from the port number, not confirmed")
    else:
        print("No open ports found.")
    print(f"\n{len(results)} open, finished in {elapsed:.2f}s")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nScan stopped.")