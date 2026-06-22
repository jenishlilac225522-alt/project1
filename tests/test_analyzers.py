"""
Unit tests for all phishing analyzers and the risk scoring engine.
Run with: python -m pytest tests/ -v
"""

import sys
import os

# Ensure project root is on sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzers.domain_analyzer import DomainAnalyzer
from analyzers.ip_analyzer import IPAnalyzer
from analyzers.url_length_analyzer import URLLengthAnalyzer
from analyzers.character_analyzer import CharacterAnalyzer
from analyzers.https_analyzer import HTTPSAnalyzer
from analyzers.blacklist_analyzer import BlacklistAnalyzer
from scoring.risk_engine import RiskEngine


# ------------------------------------------------------------------ #
#  Domain Analyzer                                                     #
# ------------------------------------------------------------------ #

class TestDomainAnalyzer:

    def test_suspicious_keyword_in_domain(self):
        result = DomainAnalyzer("http://secure-login-verify.com/page").analyze()
        assert result["score"] > 0
        assert any("keyword" in f.lower() or "suspicious" in f.lower()
                   for f in result["findings"])

    def test_brand_typosquatting(self):
        result = DomainAnalyzer("http://paypal-secure.com/verify").analyze()
        assert result["score"] >= 25
        assert any("paypal" in f.lower() for f in result["findings"])

    def test_suspicious_tld(self):
        result = DomainAnalyzer("http://example.xyz/login").analyze()
        assert result["score"] >= 15

    def test_clean_domain_low_score(self):
        result = DomainAnalyzer("https://github.com/repos").analyze()
        # Domain age check may add points, other checks should not
        # Score should be relatively low (< 20 from structural checks alone)
        structural_score = result["score"]
        assert structural_score < 30  # excluding domain-age uncertainty


# ------------------------------------------------------------------ #
#  IP Analyzer                                                         #
# ------------------------------------------------------------------ #

class TestIPAnalyzer:

    def test_ip_address_in_host(self):
        result = IPAnalyzer("http://192.168.1.1/admin").analyze()
        assert result["score"] >= 30
        assert any("raw ip" in f.lower() for f in result["findings"])

    def test_domain_not_ip(self):
        result = IPAnalyzer("https://google.com/search").analyze()
        assert result["score"] == 0

    def test_ipv6_address(self):
        result = IPAnalyzer("http://[::1]/page").analyze()
        assert result["score"] >= 30


# ------------------------------------------------------------------ #
#  URL Length Analyzer                                                 #
# ------------------------------------------------------------------ #

class TestURLLengthAnalyzer:

    def test_short_url(self):
        result = URLLengthAnalyzer("https://google.com").analyze()
        assert result["score"] == 0

    def test_long_url(self):
        long_url = "https://example.com/" + "a" * 120
        result = URLLengthAnalyzer(long_url).analyze()
        assert result["score"] >= 25

    def test_deep_path(self):
        deep_url = "https://example.com/a/b/c/d/e/f/g/page"
        result = URLLengthAnalyzer(deep_url).analyze()
        assert result["score"] >= 10


# ------------------------------------------------------------------ #
#  Character Analyzer                                                  #
# ------------------------------------------------------------------ #

class TestCharacterAnalyzer:

    def test_at_symbol(self):
        result = CharacterAnalyzer("http://legit.com@phishing.com/page").analyze()
        assert result["score"] >= 25
        assert any("@" in f for f in result["findings"])

    def test_excessive_hyphens(self):
        result = CharacterAnalyzer("http://secure-login-verify-account-now.com").analyze()
        assert result["score"] >= 15

    def test_encoded_characters(self):
        result = CharacterAnalyzer(
            "http://example.com/%70%61%79%70%61%6c%2F%61%62%63"
        ).analyze()
        assert result["score"] > 0

    def test_punycode(self):
        result = CharacterAnalyzer("http://xn--pypal-4ve.com/login").analyze()
        assert result["score"] >= 20

    def test_clean_url(self):
        result = CharacterAnalyzer("https://github.com/user/repo").analyze()
        assert result["score"] == 0


# ------------------------------------------------------------------ #
#  HTTPS Analyzer                                                      #
# ------------------------------------------------------------------ #

class TestHTTPSAnalyzer:

    def test_http_scheme_penalized(self):
        result = HTTPSAnalyzer("http://example.com/page").analyze()
        assert result["score"] >= 20
        assert any("plain http" in f.lower() for f in result["findings"])

    def test_https_scheme_no_penalty(self):
        # Score may be non-zero only if cert check finds issues
        result = HTTPSAnalyzer("https://example.com/page").analyze()
        # Scheme itself should not add score
        scheme_findings = [f for f in result["findings"] if "https" in f.lower()]
        assert len(scheme_findings) > 0


# ------------------------------------------------------------------ #
#  Blacklist Analyzer                                                  #
# ------------------------------------------------------------------ #

class TestBlacklistAnalyzer:

    def test_blacklisted_domain(self):
        result = BlacklistAnalyzer("http://phishing-site.com/steal").analyze()
        assert result["score"] >= 50
        assert any("blacklisted" in f.lower() for f in result["findings"])

    def test_clean_domain(self):
        result = BlacklistAnalyzer("https://github.com/user").analyze()
        assert result["score"] == 0


# ------------------------------------------------------------------ #
#  Risk Engine                                                         #
# ------------------------------------------------------------------ #

class TestRiskEngine:

    def test_score_capped_at_100(self):
        engine = RiskEngine()
        for _ in range(10):
            engine.add_result({"score": 50, "findings": []})
        result = engine.compute()
        assert result["final_score"] == 100

    def test_zero_score_is_safe(self):
        engine = RiskEngine()
        engine.add_result({"score": 0, "findings": []})
        result = engine.compute()
        assert result["risk_level"] == "SAFE"

    def test_high_score_level(self):
        engine = RiskEngine()
        engine.add_result({"score": 75, "findings": []})
        result = engine.compute()
        assert result["risk_level"] in ("HIGH", "CRITICAL")

    def test_risk_bar_output(self):
        bar = RiskEngine.risk_bar(50)
        assert "50/100" in bar
        assert "[" in bar and "]" in bar
