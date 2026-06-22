"""
FR-3: IP-Based URL Detection
Detects URLs that use an IP address instead of a domain name.
Legitimate sites almost never use raw IPs; phishing sites often do.
"""

import ipaddress
import re
from urllib.parse import urlparse


class IPAnalyzer:
    """Checks whether the URL host is a raw IP address."""

    def __init__(self, url: str):
        self.url = url
        parsed = urlparse(url)
        # Strip port if present
        self.host = parsed.hostname or ""
        self.findings = []
        self.score = 0

    def analyze(self) -> dict:
        """Run IP checks and return results."""
        self._check_ip_in_host()
        self._check_ip_in_path()

        return {
            "analyzer": "IP-Based URL Detection",
            "host": self.host,
            "score": self.score,
            "findings": self.findings,
        }

    def _check_ip_in_host(self):
        """Detect if the host is a plain IPv4 or IPv6 address."""
        try:
            ipaddress.ip_address(self.host)
            self.score += 30
            self.findings.append(
                f"URL uses a raw IP address as host: {self.host} — strong phishing indicator"
            )
        except ValueError:
            # Not an IP address — that's normal
            pass

    def _check_ip_in_path(self):
        """Detect dotted-quad IPs embedded in the URL path or query."""
        ipv4_pattern = re.compile(
            r"(?<!\d)(\d{1,3}\.){3}\d{1,3}(?!\d)"
        )
        parsed = urlparse(self.url)
        full_path = (parsed.path or "") + "?" + (parsed.query or "")
        matches = ipv4_pattern.findall(full_path)
        if matches:
            self.score += 10
            self.findings.append(
                "IP address pattern found in URL path/query — possible obfuscation"
            )
