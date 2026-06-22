"""
FR-7: HTTPS Validation
Verifies SSL certificate validity and whether the site uses HTTPS.
Plain HTTP sites or those with invalid certificates are phishing indicators.
"""

import ssl
import socket
import datetime
from urllib.parse import urlparse


class HTTPSAnalyzer:
    """Validates HTTPS usage and SSL certificate health."""

    def __init__(self, url: str):
        self.url = url
        parsed = urlparse(url)
        self.scheme = parsed.scheme.lower()
        self.hostname = parsed.hostname or ""
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.findings = []
        self.score = 0

    def analyze(self) -> dict:
        """Run HTTPS and certificate checks."""
        self._check_scheme()
        if self.scheme == "https":
            self._check_certificate()

        return {
            "analyzer": "HTTPS Validation",
            "scheme": self.scheme,
            "score": self.score,
            "findings": self.findings,
        }

    def _check_scheme(self):
        """Penalize plain HTTP usage."""
        if self.scheme == "http":
            self.score += 20
            self.findings.append(
                "Site uses plain HTTP (no encryption) — phishing risk"
            )
        elif self.scheme == "https":
            self.findings.append("Site uses HTTPS — encrypted connection")
        else:
            self.score += 10
            self.findings.append(f"Unusual URL scheme detected: '{self.scheme}'")

    def _check_certificate(self):
        """Retrieve and validate the SSL certificate."""
        if not self.hostname:
            self.findings.append("No hostname available for certificate check")
            return

        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.hostname, self.port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert()

            # Check expiry
            expire_str = cert.get("notAfter", "")
            if expire_str:
                expire_date = datetime.datetime.strptime(
                    expire_str, "%b %d %H:%M:%S %Y %Z"
                )
                days_left = (expire_date - datetime.datetime.now()).days
                if days_left < 0:
                    self.score += 30
                    self.findings.append(
                        f"SSL certificate EXPIRED {abs(days_left)} days ago"
                    )
                elif days_left < 30:
                    self.score += 10
                    self.findings.append(
                        f"SSL certificate expiring soon: {days_left} days remaining"
                    )
                else:
                    self.findings.append(
                        f"SSL certificate valid: {days_left} days remaining"
                    )

            # Check subject CN
            subject = dict(x[0] for x in cert.get("subject", []))
            cn = subject.get("commonName", "")
            if cn:
                self.findings.append(f"Certificate issued to: {cn}")
                # Wildcard certs are sometimes used in phishing
                if cn.startswith("*."):
                    self.findings.append(
                        "Wildcard certificate in use — shared hosting, not necessarily malicious"
                    )

        except ssl.SSLCertVerificationError as e:
            self.score += 25
            self.findings.append(f"SSL certificate verification FAILED: {e.reason}")
        except ssl.SSLError as e:
            self.score += 20
            self.findings.append(f"SSL error: {str(e)}")
        except socket.timeout:
            self.findings.append("SSL check timed out")
        except Exception as e:
            self.findings.append(f"SSL check error: {str(e)}")
