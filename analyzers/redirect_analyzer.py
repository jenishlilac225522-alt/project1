"""
FR-5: Redirect Analysis
Detects excessive redirect chains. Phishing sites often chain through
multiple redirects to obscure the final malicious destination.
"""

import requests
from urllib.parse import urlparse


MAX_SAFE_REDIRECTS = 2
REQUEST_TIMEOUT = 8  # seconds


class RedirectAnalyzer:
    """Follows the redirect chain for a URL and evaluates its depth."""

    def __init__(self, url: str):
        self.url = url
        self.findings = []
        self.score = 0
        self.redirect_chain = []

    def analyze(self) -> dict:
        """Follow redirects and analyze the chain."""
        self._follow_redirects()

        return {
            "analyzer": "Redirect Analysis",
            "redirect_count": len(self.redirect_chain),
            "redirect_chain": self.redirect_chain,
            "score": self.score,
            "findings": self.findings,
        }

    def _follow_redirects(self):
        """Perform a HEAD request allowing redirects and record the chain."""
        try:
            response = requests.get(
                self.url,
                allow_redirects=True,
                timeout=REQUEST_TIMEOUT,
                headers={"User-Agent": "PhishingDetector/1.0"},
                stream=True,  # Don't download body
            )
            # requests stores the redirect history
            history = response.history
            self.redirect_chain = [r.url for r in history] + [response.url]

            redirect_count = len(history)

            if redirect_count == 0:
                self.findings.append("No redirects detected")
            elif redirect_count <= MAX_SAFE_REDIRECTS:
                self.findings.append(
                    f"Redirect chain length: {redirect_count} (acceptable)"
                )
            else:
                self.score += min(30, redirect_count * 8)
                self.findings.append(
                    f"Excessive redirects: {redirect_count} hops detected — suspicious"
                )

            # Check for cross-domain redirects (domain changes mid-chain)
            self._check_domain_changes(self.redirect_chain)

        except requests.exceptions.SSLError:
            self.score += 15
            self.findings.append("SSL error encountered during redirect check")
        except requests.exceptions.ConnectionError:
            self.findings.append("Could not connect to URL for redirect analysis")
        except requests.exceptions.Timeout:
            self.findings.append("Request timed out during redirect analysis")
        except Exception as e:
            self.findings.append(f"Redirect analysis error: {str(e)}")

    def _check_domain_changes(self, chain: list):
        """Flag if redirects cross into a different domain."""
        domains = []
        for url in chain:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            if domain and domain not in domains:
                domains.append(domain)

        if len(domains) > 2:
            self.score += 15
            self.findings.append(
                f"Cross-domain redirects detected across {len(domains)} domains: "
                + " → ".join(domains)
            )
