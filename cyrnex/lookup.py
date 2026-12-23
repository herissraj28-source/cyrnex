"""CYRNEX lookup: DNS records and registration details for a domain or IP."""

import argparse
import ipaddress
import json
import urllib.parse
import urllib.request

import dns.exception
import dns.resolver
import dns.reversename

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT")
RDAP_URL = "https://rdap.org"  # Sends us to the right registry for each name
TIMEOUT = 10


def clean(text: str) -> str:
    """Remove control characters from text that a stranger controls."""
    return "".join(char for char in text if char.isprintable()).strip()[:100]


def is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def dns_records(domain: str, record_type: str) -> list[str]:
    """Ask DNS for one type of record. An empty list means there are none."""
    try:
        answers = dns.resolver.resolve(domain, record_type, lifetime=TIMEOUT)
    except dns.resolver.NoAnswer:
        return []
    return sorted(clean(answer.to_text()) for answer in answers)


def reverse_name(ip: str) -> str:
    """Find the hostname that an IP address points back to, if any."""
    try:
        answers = dns.resolver.resolve(dns.reversename.from_address(ip), "PTR",
                                       lifetime=TIMEOUT)
        return clean(answers[0].to_text())
    except dns.exception.DNSException:
        return ""


def rdap(kind: str, value: str) -> dict | None:
    """Fetch registration data over RDAP, the modern replacement for WHOIS."""
    url = f"{RDAP_URL}/{kind}/{urllib.parse.quote(value)}"
    request = urllib.request.Request(url, headers={
        "Accept": "application/rdap+json", "User-Agent": "cyrnex/0.1"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            data = json.load(response)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def entity_name(data: dict, role: str) -> str:
    """Pull the name of the registrar, registrant, etc. out of an RDAP reply."""
    for entity in data.get("entities", []):
        if role in entity.get("roles", []):
            for field in entity.get("vcardArray", [None, []])[1]:
                if field[0] == "fn" and isinstance(field[3], str):
                    return clean(field[3])
    return ""


def event_date(data: dict, action: str) -> str:
    """Get a date such as when the domain was registered."""
    for event in data.get("events", []):
        if event.get("eventAction") == action:
            return clean(event.get("eventDate", ""))[:10]
    return ""


def show(label: str, value: str) -> None:
    print(f"  {label:<12}{value or '-'}")


def show_ip(ip: str) -> None:
    """Print who runs the network that an IP address belongs to."""
    print(f"\nNETWORK  {ip}")
    show("Hostname", reverse_name(ip))
    data = rdap("ip", ip)
    if data is None:
        print("  No registration data available.")
        return
    show("Network", clean(str(data.get("name") or "")))
    show("Owner", entity_name(data, "registrant"))
    show("Country", clean(str(data.get("country") or "")))


def show_domain(domain: str) -> None:
    """Print DNS records, registration details and the hosting network."""
    print("DNS RECORDS")
    addresses: list[str] = []
    for record_type in RECORD_TYPES:
        try:
            values = dns_records(domain, record_type)
        except dns.resolver.NXDOMAIN:
            print(f"  {domain} does not exist.")
            return
        except dns.exception.DNSException:
            show(record_type, "lookup failed")
            continue
        if record_type == "A":
            addresses = values
        for value in values or [""]:
            show(record_type, value)

    print("\nREGISTRATION")
    data = rdap("domain", domain)
    if data is None:
        print("  No registration data available.")
    else:
        show("Registrar", entity_name(data, "registrar"))
        show("Owner", entity_name(data, "registrant"))
        show("Created", event_date(data, "registration"))
        show("Expires", event_date(data, "expiration"))

    if addresses:
        show_ip(addresses[0])


def main() -> None:
    parser = argparse.ArgumentParser(prog="cyrnex", description="CYRNEX DNS lookup")
    parser.add_argument("target", help="domain or IP address, e.g. example.com")
    target = parser.parse_args().target.strip().rstrip(".").lower()

    print(f"\nCYRNEX | looking up {target}\n")
    if is_ip(target):
        show_ip(target)
    else:
        show_domain(target)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nLookup stopped.")