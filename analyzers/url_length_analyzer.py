"""
FR-4: URL Length Analysis
Unusually long URLs are a common phishing tactic used to hide the true destination
or to embed fake-looking legitimate paths.
"""

from urllib.parse import urlparse


# Thresholds based on empirical phishing research
SHORT_URL_THRESHOLD = 54
MEDIUM_URL_THRESHOLD = 75
LONG_URL_THRESHOLD = 100


class URLLengthAnalyzer:
    """Analyzes the total length of the URL and its components."""

    def __init__(self, url: str):
        self.url = url
        self.parsed = urlparse(url)
        self.findings = []
        self.score = 0

    def analyze(self) -> dict:
        """Run length checks and return results."""
        self._check_total_length()
        self._check_path_length()
        self._check_query_complexity()

        return {
            "analyzer": "URL Length Analysis",
            "url_length": len(self.url),
            "score": self.score,
            "findings": self.findings,
        }

    def _check_total_length(self):
        """Score based on total URL length brackets."""
        length = len(self.url)
        if length <= SHORT_URL_THRESHOLD:
            self.findings.append(f"URL length: {length} chars (normal)")
        elif length <= MEDIUM_URL_THRESHOLD:
            self.score += 5
            self.findings.append(f"URL length: {length} chars (slightly long)")
        elif length <= LONG_URL_THRESHOLD:
            self.score += 15
            self.findings.append(f"URL length: {length} chars (suspicious — long URL)")
        else:
            self.score += 25
            self.findings.append(
                f"URL length: {length} chars (very long — high phishing risk)"
            )

    def _check_path_length(self):
        """Flag very deep or long paths."""
        path = self.parsed.path or ""
        segments = [s for s in path.split("/") if s]
        if len(segments) > 5:
            self.score += 10
            self.findings.append(
                f"Deep URL path: {len(segments)} segments — may be hiding true destination"
            )

    def _check_query_complexity(self):
        """Flag URLs with many query parameters."""
        query = self.parsed.query or ""
        params = [p for p in query.split("&") if p]
        if len(params) > 5:
            self.score += 5
            self.findings.append(
                f"Complex query string: {len(params)} parameters — possible obfuscation"
            )
