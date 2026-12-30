"""Tests for CYRNEX. They only use this computer, so no internet is needed."""

import argparse
import asyncio

import pytest

from cyrnex.scanner import parse_ports, scan
from cyrnex.services import detect, parse_reply
from cyrnex.vulns import identify, is_affected, version_key
from cyrnex.watch import ArpDetector, ScanDetector


# Port scanner

def test_parse_ports_handles_lists_ranges_and_duplicates():
    assert parse_ports("80,22,8000-8002,80") == [22, 80, 8000, 8001, 8002]


@pytest.mark.parametrize("text", ["0", "65536", "90-80", "abc", "", "1-2-3"])
def test_parse_ports_rejects_bad_input(text):
    with pytest.raises(argparse.ArgumentTypeError):
        parse_ports(text)


def run_against_server(greeting, check):
    """Start a small local server, then run `check` with its port number."""
    async def handle(reader, writer):
        writer.write(greeting)
        await writer.drain()
        writer.close()

    async def main():
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        async with server:
            return await check(server.sockets[0].getsockname()[1])

    return asyncio.run(main())


def test_scan_finds_an_open_port():
    async def check(port):
        return port, await scan("127.0.0.1", [port], timeout=2, workers=5)

    port, found = run_against_server(b"", check)
    assert found == [port]


# Service detection

def test_detect_reads_a_real_ssh_greeting():
    async def check(port):
        return await detect("127.0.0.1", "127.0.0.1", port, timeout=2)

    service = run_against_server(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n", check)
    assert (service.name, service.version) == ("ssh", "OpenSSH_9.6p1 Ubuntu-3")
    assert service.confirmed


def test_parse_reply_reads_http_server_header():
    service = parse_reply(b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\nhello")
    assert (service.name, service.version) == ("http", "nginx/1.24.0")


def test_parse_reply_removes_terminal_control_codes():
    service = parse_reply(b"SSH-2.0-Evil\x1b[2J\r\n")
    assert "\x1b" not in service.version


def test_parse_reply_ignores_unknown_services():
    assert parse_reply(b"something else") is None


# Vulnerability matching

def make_cve(version="*", update="*", vulnerable=True, **limits):
    rule = {"vulnerable": vulnerable, **limits,
            "criteria": f"cpe:2.3:a:openbsd:openssh:{version}:{update}:*:*:*:*:*:*"}
    return {"configurations": [{"nodes": [{"cpeMatch": [rule]}]}]}


def test_versions_compare_as_numbers():
    assert version_key("1.9") < version_key("1.24")
    assert version_key("1.24") == version_key("1.24.0")


@pytest.mark.parametrize("cve, expected", [
    (make_cve(versionEndExcluding="9.8"), True),
    (make_cve(versionEndExcluding="9.6"), False),
    (make_cve(versionEndIncluding="9.6"), True),
    (make_cve(versionStartIncluding="9.7"), False),
    (make_cve("9.6", "p1"), True),
    (make_cve("9.6", "p2"), False),
    (make_cve(vulnerable=False), False),
])
def test_cve_matching(cve, expected):
    software = identify("OpenSSH_9.6p1 Ubuntu-3")[0]
    assert is_affected(cve, software) is expected


# Attack detection

def test_scan_detector_alerts_once_on_a_fast_scan():
    detector = ScanDetector(max_ports=15, window=10)
    alerts = [detector.check(port / 100, "attacker", "victim", port) for port in range(100)]
    assert len([alert for alert in alerts if alert]) == 1


def test_scan_detector_ignores_many_connections_to_one_port():
    detector = ScanDetector(max_ports=15, window=10)
    assert not any(detector.check(i / 100, "user", "website", 443) for i in range(100))


def test_scan_detector_misses_slow_scans():
    """A known limit: one port every 2 seconds stays below the threshold."""
    detector = ScanDetector(max_ports=15, window=10)
    assert not any(detector.check(port * 2, "attacker", "victim", port) for port in range(100))


def test_arp_detector_alerts_when_an_address_changes_device():
    detector = ArpDetector()
    assert detector.check("192.168.1.1", "aa:aa:aa:aa:aa:aa") is None
    assert detector.check("192.168.1.1", "aa:aa:aa:aa:aa:aa") is None
    assert detector.check("192.168.1.1", "bb:bb:bb:bb:bb:bb").kind == "ARP CHANGE"