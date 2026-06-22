"""
FR-8: Suspicious Character Detection
Detects characters and patterns commonly used in phishing URLs:
  - @ symbol (redirects browser to a different host)
  - Excessive hyphens
  - Percent-encoded characters (obfuscation)
  - Double slashes in path
  - Homograph / punycode domains (IDN spoofing)
"""

import re
from urllib.parse import urlparse, unquote


class CharacterAnalyzer:
    """Scans URL characters and patterns for phishing indicators."""

    def __init__(self, url: str):
        self.url = url
        self.parsed = urlparse(url)
        self.domain = self.parsed.netloc.lower()
        self.findings = []
        self.score = 0

    def analyze(self) -> dict:
        """Run all character-level checks and return results."""
        self._check_at_symbol()
        self._check_excessive_hyphens()
        self._check_encoded_characters()
        self._check_double_slash()
        self._check_punycode()
        self._check_multiple_dots()

        return {
            "analyzer": "Suspicious Character Detection",
            "score": self.score,
            "findings": self.findings,
        }

    def _check_at_symbol(self):
        """
        The @ symbol in a URL causes browsers to ignore everything before it.
        e.g. http://legit.com@phishing.com → navigates to phishing.com
        """
        if "@" in self.url:
            self.score += 25
            self.findings.append(
                "@ symbol detected in URL — browser will ignore the part before @ "
                "(classic phishing trick)"
            )

    def _check_excessive_hyphens(self):
        """Flag domains with many hyphens (e.g. secure-login-verify-account.com)."""
        hyphen_count = self.domain.count("-")
        if hyphen_count >= 4:
            self.score += 15
            self.findings.append(
                f"Excessive hyphens in domain ({hyphen_count}) — typical phishing pattern"
            )
        elif hyphen_count >= 2:
            self.score += 5
            self.findings.append(
                f"Multiple hyphens in domain ({hyphen_count}) — slightly suspicious"
            )

    def _check_encoded_characters(self):
        """Detect percent-encoded characters used to obscure the true URL."""
        # Count % occurrences in the raw URL (excluding the scheme)
        raw = self.parsed.path + "?" + (self.parsed.query or "")
        encoded_count = raw.count("%")
        if encoded_count > 4:
            self.score += 20
            self.findings.append(
                f"High percent-encoding detected ({encoded_count} encoded chars) — obfuscation attempt"
            )
        elif encoded_count > 0:
            self.score += 5
            self.findings.append(
                f"Percent-encoded characters detected ({encoded_count}) — possible obfuscation"
            )

    def _check_double_slash(self):
        """Detect double slashes in the path which can confuse URL parsers."""
        path = self.parsed.path or ""
        if "//" in path:
            self.score += 10
            self.findings.append(
                "Double slash (//) found in URL path — possible parser confusion trick"
            )

    def _check_punycode(self):
        """Detect internationalized domain names (IDN / punycode) used for homograph attacks."""
        if "xn--" in self.domain:
            self.score += 20
            self.findings.append(
                "Punycode/IDN domain detected (xn--) — possible homograph/lookalike attack"
            )

    def _check_multiple_dots(self):
        """Flag domains with an unusual number of dots."""
        # Remove port before counting
        host = self.domain.split(":")[0]
        dot_count = host.count(".")
        if dot_count > 4:
            self.score += 10
            self.findings.append(
                f"Unusual number of dots in domain ({dot_count}) — suspicious subdomain structure"
            )
