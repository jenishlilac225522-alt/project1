"""
Analyzers package for phishing detection.
Each module handles a specific phishing indicator check.
"""

from .domain_analyzer import DomainAnalyzer
from .ip_analyzer import IPAnalyzer
from .url_length_analyzer import URLLengthAnalyzer
from .redirect_analyzer import RedirectAnalyzer
from .blacklist_analyzer import BlacklistAnalyzer
from .https_analyzer import HTTPSAnalyzer
from .character_analyzer import CharacterAnalyzer

__all__ = [
    "DomainAnalyzer",
    "IPAnalyzer",
    "URLLengthAnalyzer",
    "RedirectAnalyzer",
    "BlacklistAnalyzer",
    "HTTPSAnalyzer",
    "CharacterAnalyzer",
]
