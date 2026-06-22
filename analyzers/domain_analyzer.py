"""
FR-2: Domain Analysis
Checks for suspicious keywords, typosquatting patterns, unusual TLDs, and domain age.
"""

import re
import datetime
from urllib.parse import urlparse

try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False


# Common legitimate brands that attackers typosquat
BRAND_KEYWORDS = [
    "paypal", "amazon", "google", "facebook", "apple", "microsoft",
    "netflix", "instagram", "twitter", "linkedin", "ebay", "chase",
    "wellsfargo", "bankofamerica", "citibank", "irs", "usps", "fedex",
    "dhl", "dropbox", "adobe", "yahoo", "gmail", "outlook",
]

# TLDs commonly associated with phishing
SUSPICIOUS_TLDS = [
    ".xyz", ".top", ".club", ".online", ".site", ".tk", ".ml",
    ".ga", ".cf", ".gq", ".pw", ".cc", ".icu", ".buzz",
]

# Suspicious words often found in phishing domains
SUSPICIOUS_KEYWORDS = [
    "secure", "login", "verify", "update", "account", "confirm",
    "banking", "signin", "password", "credential", "alert", "support",
    "helpdesk", "billing", "payment", "suspend", "unlock", "validate",
]


class DomainAnalyzer:
    """Analyzes the domain portion of a URL for phishing indicators."""

    def __init__(self, url: str):
        self.url = url
        parsed = urlparse(url)
        self.domain = parsed.netloc.lower().replace("www.", "")
        self.findings = []
        self.score = 0

    def analyze(self) -> dict:
        """Run all domain checks and return results."""
        self._check_suspicious_keywords()
        self._check_typosquatting()
        self._check_unusual_tld()
        self._check_domain_age()
        self._check_subdomain_depth()

        return {
            "analyzer": "Domain Analysis",
            "domain": self.domain,
            "score": self.score,
            "findings": self.findings,
        }

    def _check_suspicious_keywords(self):
        """Detect phishing-related keywords in the domain."""
        found = [kw for kw in SUSPICIOUS_KEYWORDS if kw in self.domain]
        if found:
            self.score += min(20, len(found) * 7)
            self.findings.append(
                f"Suspicious keywords in domain: {', '.join(found)}"
            )

    def _check_typosquatting(self):
        """Check if the domain impersonates a well-known brand."""
        for brand in BRAND_KEYWORDS:
            # Exact brand presence but domain is not the brand itself
            if brand in self.domain:
                # If it's not exactly the brand domain (e.g. paypal.com is fine)
                base = self.domain.split(".")[0]
                if base != brand:
                    self.score += 25
                    self.findings.append(
                        f"Possible typosquatting / brand impersonation: '{brand}' found in domain"
                    )
                    break

    def _check_unusual_tld(self):
        """Penalize uncommon TLDs frequently used in phishing."""
        for tld in SUSPICIOUS_TLDS:
            if self.domain.endswith(tld):
                self.score += 15
                self.findings.append(f"Suspicious TLD detected: '{tld}'")
                break

    def _check_domain_age(self):
        """Flag very recently registered domains (< 6 months old)."""
        if not WHOIS_AVAILABLE:
            self.findings.append("WHOIS lookup skipped (python-whois not installed)")
            return
        try:
            w = whois.whois(self.domain)
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            if creation_date:
                age_days = (datetime.datetime.now() - creation_date).days
                if age_days < 180:
                    self.score += 20
                    self.findings.append(
                        f"Recently registered domain: {age_days} days old (< 6 months)"
                    )
                else:
                    self.findings.append(
                        f"Domain age: {age_days} days (established)"
                    )
        except Exception:
            self.findings.append("WHOIS lookup failed or domain info unavailable")

    def _check_subdomain_depth(self):
        """Flag domains with excessive subdomains (e.g. login.secure.paypal.attacker.com)."""
        parts = self.domain.split(".")
        # More than 3 labels (excluding TLD) suggests spoofing
        if len(parts) > 4:
            self.score += 10
            self.findings.append(
                f"Excessive subdomain depth ({len(parts)} labels): possible spoofing"
            )
