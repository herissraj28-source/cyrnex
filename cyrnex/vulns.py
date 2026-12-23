"""CYRNEX vulnerability lookup: finds known CVEs for a software version.

Data comes from the US National Vulnerability Database (NVD).
"""

import argparse
import json
import os
import re
import textwrap
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = 60
SHOWN = 10

# How software announces itself -> the vendor:product names NVD files it under.
PRODUCTS = [
    (r"OpenSSH_([\d.]+)(p\d+)?", ["openbsd:openssh"]),
    (r"nginx/([\d.]+)()", ["f5:nginx", "f5:nginx_open_source"]),
    (r"Apache/([\d.]+)()", ["apache:http_server"]),
    (r"Microsoft-IIS/([\d.]+)()", ["microsoft:internet_information_services"]),
    (r"lighttpd/([\d.]+)()", ["lighttpd:lighttpd"]),
    (r"vsFTPd ([\d.]+)()", ["vsftpd_project:vsftpd"]),
    (r"PHP/([\d.]+)()", ["php:php"]),
    (r"Python/([\d.]+)()", ["python:python"]),
]


@dataclass
class Software:
    names: list[str]  # NVD vendor:product names
    version: str
    update: str       # Patch level, such as the p1 in OpenSSH 9.6p1


@dataclass
class Vulnerability:
    id: str
    score: float
    severity: str
    summary: str


class LookupFailed(Exception):
    """NVD could not be reached or refused the request."""


def identify(banner: str) -> list[Software]:
    """Find every product we know in a version string."""
    found = []
    for pattern, names in PRODUCTS:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            found.append(Software(names, match.group(1).strip("."), match.group(2) or ""))
    return found


def version_key(version: str) -> tuple[int, ...]:
    """Make versions comparable, so that 1.9 < 1.24 and 1.24 == 1.24.0."""
    numbers = [int(number) for number in re.findall(r"\d+", version)]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers)


def rule_matches(rule: dict, software: Software) -> bool:
    """Check one NVD rule, which covers either a single version or a range."""
    fields = re.split(r"(?<!\\):", rule["criteria"])  # cpe:2.3:a:vendor:product:version:update
    if not rule.get("vulnerable") or ":".join(fields[3:5]) not in software.names:
        return False

    version, update = fields[5], fields[6]
    ours = version_key(software.version)
    if version == "-":
        return False
    if version != "*":
        return version_key(version) == ours and update in ("*", "-", software.update)

    limits = [
        ("versionStartIncluding", lambda limit: ours >= limit),
        ("versionStartExcluding", lambda limit: ours > limit),
        ("versionEndIncluding", lambda limit: ours <= limit),
        ("versionEndExcluding", lambda limit: ours < limit),
    ]
    return all(test(version_key(rule[name])) for name, test in limits if name in rule)


def is_affected(cve: dict, software: Software) -> bool:
    return any(rule_matches(rule, software)
               for config in cve.get("configurations", [])
               for node in config.get("nodes", [])
               for rule in node.get("cpeMatch", []))


def read_cve(cve: dict) -> Vulnerability:
    """Keep only the parts of an NVD record that we show."""
    score, severity = 0.0, "UNRATED"
    for name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        if cve.get("metrics", {}).get(name):
            metric = cve["metrics"][name][0]
            score = metric["cvssData"]["baseScore"]
            severity = metric["cvssData"].get("baseSeverity") or metric.get("baseSeverity", "")
            break
    summary = next((item["value"] for item in cve.get("descriptions", [])
                    if item["lang"] == "en"), "")
    return Vulnerability(cve["id"], score, severity, " ".join(summary.split()))


def fetch(name: str) -> list[dict]:
    """Download every CVE that NVD lists for one product."""
    query = urllib.parse.urlencode({"virtualMatchString": f"cpe:2.3:a:{name}"})
    headers = {"User-Agent": "cyrnex/0.1"}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    request = urllib.request.Request(f"{NVD_URL}?{query}", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return [item["cve"] for item in json.load(response)["vulnerabilities"]]
    except (OSError, ValueError, KeyError) as error:
        raise LookupFailed(f"NVD lookup failed: {error}") from error


def find_vulnerabilities(software: Software) -> list[Vulnerability]:
    """Return the CVEs that affect this exact version, most severe first."""
    found: dict[str, Vulnerability] = {}
    for index, name in enumerate(software.names):
        if index:
            time.sleep(6)  # NVD allows 5 requests per 30 seconds without a key
        for cve in fetch(name):
            if is_affected(cve, software):
                found[cve["id"]] = read_cve(cve)
    return sorted(found.values(), key=lambda item: item.score, reverse=True)


def main() -> None:
    parser = argparse.ArgumentParser(prog="cyrnex", description="CYRNEX vulnerability lookup")
    parser.add_argument("software", help='software and version, e.g. "nginx/1.24.0"')
    banner = parser.parse_args().software

    products = identify(banner)
    if not products:
        parser.error(f"no known product found in '{banner}'")

    for software in products:
        product = software.names[0].split(":")[1]
        print(f"\nCYRNEX | checking {product} {software.version}{software.update}\n")
        try:
            results = find_vulnerabilities(software)
        except LookupFailed as error:
            print(f"  {error}")
            continue
        for item in results[:SHOWN]:
            print(f"  {item.score:<5}{item.severity:<10}{item.id}")
            print(textwrap.indent(textwrap.shorten(item.summary, 90, placeholder="..."), " " * 7))
        if len(results) > SHOWN:
            print(f"\n  ...and {len(results) - SHOWN} more")
        print(f"\n  {len(results)} possible CVEs. Matched by version only, so check each one.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nLookup stopped.")