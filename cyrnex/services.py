"""CYRNEX service detection: works out what is running on an open port."""

import asyncio
import re
import socket
import ssl
from dataclasses import dataclass

TLS_PORTS = {443, 8443}
MAX_REPLY = 4096


@dataclass
class Service:
    name: str
    version: str = ""
    confirmed: bool = False  # True only when the service itself told us


def usual_name(port: int) -> str:
    """The service normally found on a port. This is only a guess."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def clean(text: str) -> str:
    """Remove control characters, so a hostile server can't mess with our terminal."""
    return "".join(char for char in text if char.isprintable()).strip()[:80]


def parse_reply(data: bytes, secure: bool = False) -> Service | None:
    """Recognise a service from the first bytes it sent."""
    text = data.decode("utf-8", errors="replace")
    first_line = clean(text.split("\n", 1)[0])

    if text.startswith("SSH-"):
        parts = first_line.split("-", 2)
        return Service("ssh", parts[2] if len(parts) == 3 else "", True)
    if text.startswith("HTTP/"):
        headers = text.split("\r\n\r\n", 1)[0]
        server = re.search(r"^server:(.*)$", headers, re.IGNORECASE | re.MULTILINE)
        version = clean(server.group(1)) if server else ""
        return Service("https" if secure else "http", version, True)
    if text.startswith("220"):
        for name in ("smtp", "ftp"):
            if name in first_line.lower():
                return Service(name, first_line[4:], True)
    return None


async def read_some(reader: asyncio.StreamReader, timeout: float) -> bytes:
    """Read whatever the service sends, or nothing if it stays silent."""
    try:
        return await asyncio.wait_for(reader.read(MAX_REPLY), timeout)
    except (OSError, asyncio.TimeoutError):
        return b""


async def detect(host: str, ip: str, port: int, timeout: float) -> Service:
    """Listen for a greeting first. If the service is silent, try asking over HTTP."""
    guess = Service(usual_name(port))
    secure = port in TLS_PORTS
    options = {}
    if secure:
        # We only identify the service here, so self-signed certificates are fine.
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        options = {"ssl": context, "server_hostname": host}

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, **options), timeout)
    except (OSError, asyncio.TimeoutError):
        return guess

    try:
        reply = b"" if secure else await read_some(reader, timeout)
        if not reply:
            request = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            writer.write(request.encode())
            await asyncio.wait_for(writer.drain(), timeout)
            reply = await read_some(reader, timeout)
        return parse_reply(reply, secure) or guess
    except (OSError, asyncio.TimeoutError):
        return guess
    finally:
        writer.close()