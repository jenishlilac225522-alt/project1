"""
FR-6: Blacklist Verification
Checks the URL against a local blacklist file and optionally against
the Google Safe Browsing API (if an API key is configured).
"""

import os
from urllib.parse import urlparse


# Path to local blacklist relative to this file's package root
BLACKLIST_PATH = os.path.join(
    os.path.dirname(__file__), "..", "data", "blacklist.txt"
)

# Optional: set GOOGLE_SAFE_BROWSING_API_KEY env variable for live checks
GSB_API_KEY = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "")
GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


class BlacklistAnalyzer:
    """Checks the URL domain against local and external blacklists."""

    def __init__(self, url: str):
        self.url = url
        parsed = urlparse(url)
        self.domain = parsed.netloc.lower().replace("www.", "")
        self.findings = []
        self.score = 0

    def analyze(self) -> dict:
        """Run blacklist checks and return results."""
        self._check_local_blacklist()
        if GSB_API_KEY:
            self._check_google_safe_browsing()
        else:
            self.findings.append(
                "Google Safe Browsing check skipped "
                "(set GOOGLE_SAFE_BROWSING_API_KEY env variable to enable)"
            )

        return {
            "analyzer": "Blacklist Verification",
            "domain_checked": self.domain,
            "score": self.score,
            "findings": self.findings,
        }

    def _check_local_blacklist(self):
        """Compare domain against local blacklist.txt."""
        blacklist_path = os.path.abspath(BLACKLIST_PATH)
        if not os.path.exists(blacklist_path):
            self.findings.append("Local blacklist file not found — skipping")
            return

        with open(blacklist_path, "r", encoding="utf-8") as f:
            entries = [
                line.strip().lower()
                for line in f
                if line.strip() and not line.startswith("#")
            ]

        if self.domain in entries:
            self.score += 50
            self.findings.append(
                f"BLACKLISTED: '{self.domain}' found in local blacklist"
            )
        else:
            self.findings.append(f"Domain '{self.domain}' not in local blacklist")

    def _check_google_safe_browsing(self):
        """Query Google Safe Browsing API v4 for threat matches."""
        try:
            import requests

            payload = {
                "client": {"clientId": "phishing-detector", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION",
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": self.url}],
                },
            }
            response = requests.post(
                GSB_ENDPOINT,
                params={"key": GSB_API_KEY},
                json=payload,
                timeout=5,
            )
            data = response.json()
            if data.get("matches"):
                self.score += 50
                threat_types = [m.get("threatType", "UNKNOWN") for m in data["matches"]]
                self.findings.append(
                    f"Google Safe Browsing match: {', '.join(set(threat_types))}"
                )
            else:
                self.findings.append("Google Safe Browsing: no threats found")
        except Exception as e:
            self.findings.append(f"Google Safe Browsing check failed: {str(e)}")
