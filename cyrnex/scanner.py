"""CYRNEX port scanner: finds open TCP ports using asyncio.

Only scan systems you own or have permission to test.
"""

import argparse
import asyncio
import socket
import time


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


def service_name(port: int) -> str:
    """Look up the usual service for a port. This is a guess, not detection."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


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
    open_ports = asyncio.run(scan(ip, args.ports, args.timeout, args.workers))
    elapsed = time.perf_counter() - started

    if open_ports:
        print(f"{'PORT':<10}{'STATE':<10}SERVICE")
        for port in open_ports:
            print(f"{port:<10}{'open':<10}{service_name(port)}")
    else:
        print("No open ports found.")
    print(f"\n{len(open_ports)} open, finished in {elapsed:.2f}s")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nScan stopped.")