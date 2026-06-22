"""
CLI-Based Phishing Detection System
=====================================
Entry point. Parses arguments, runs all analyzers, scores the URL,
and generates the requested reports.

Usage:
    python main.py <URL> [options]

Examples:
    python main.py http://192.168.1.1/login
    python main.py https://paypal-secure-login.xyz/verify --txt --json
    python main.py https://google.com --output reports/my_scan
"""

import sys
import os
import argparse
from colorama import Fore, Style, init

# Ensure project root is on sys.path so sub-packages resolve correctly
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from analyzers import (
    DomainAnalyzer,
    IPAnalyzer,
    URLLengthAnalyzer,
    RedirectAnalyzer,
    BlacklistAnalyzer,
    HTTPSAnalyzer,
    CharacterAnalyzer,
)
from scoring import RiskEngine
from reports import ReportGenerator

init(autoreset=True)


# ------------------------------------------------------------------ #
#  Argument Parsing                                                    #
# ------------------------------------------------------------------ #

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishing-detector",
        description=(
            "CLI-Based Phishing Detection System\n"
            "Analyzes a URL for phishing indicators and generates a risk report."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python main.py https://paypal-secure-verify.xyz\n"
            "  python main.py http://192.168.0.1/admin --txt --json\n"
            "  python main.py https://google.com --output reports/scan --no-redirects\n"
        ),
    )

    parser.add_argument(
        "url",
        help="The URL to scan for phishing indicators",
    )
    parser.add_argument(
        "--txt",
        action="store_true",
        help="Export a plain-text report",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Export a JSON report",
    )
    parser.add_argument(
        "--output",
        default="reports/scan",
        metavar="PATH",
        help="Base path for exported reports (default: reports/scan)",
    )
    parser.add_argument(
        "--no-redirects",
        action="store_true",
        help="Skip live redirect-chain analysis (faster, offline-friendly)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress console report; only show final score line",
    )

    return parser


# ------------------------------------------------------------------ #
#  URL Normalization                                                   #
# ------------------------------------------------------------------ #

def normalize_url(url: str) -> str:
    """Prepend https:// if the user omitted a scheme."""
    if not url.startswith(("http://", "https://")):
        print(
            Fore.YELLOW
            + f"  [!] No scheme detected — assuming https://{url}"
            + Style.RESET_ALL
        )
        url = "https://" + url
    return url


# ------------------------------------------------------------------ #
#  Main                                                                #
# ------------------------------------------------------------------ #

def main():
    parser = build_parser()
    args = parser.parse_args()

    url = normalize_url(args.url.strip())

    print()
    print(Fore.WHITE + Style.BRIGHT + "  Phishing Detection System  v1.0")
    print(Fore.WHITE + "  Scanning: " + Fore.CYAN + url)
    print()

    engine = RiskEngine()

    # List of (label, analyzer_instance) pairs
    analyzers = [
        ("Domain Analysis",              DomainAnalyzer(url)),
        ("IP-Based URL Detection",       IPAnalyzer(url)),
        ("URL Length Analysis",          URLLengthAnalyzer(url)),
        ("Blacklist Verification",       BlacklistAnalyzer(url)),
        ("HTTPS Validation",             HTTPSAnalyzer(url)),
        ("Suspicious Character Detection", CharacterAnalyzer(url)),
    ]

    # Redirect analysis is network-heavy — allow skipping
    if not args.no_redirects:
        analyzers.insert(4, ("Redirect Analysis", RedirectAnalyzer(url)))
    else:
        print(Fore.YELLOW + "  [!] Redirect analysis skipped (--no-redirects)")

    # Run each analyzer
    for label, analyzer in analyzers:
        print(Fore.WHITE + f"  → Running {label}...", end="", flush=True)
        try:
            result = analyzer.analyze()
            engine.add_result(result)
            print(Fore.GREEN + " done")
        except Exception as e:
            print(Fore.RED + f" ERROR: {e}")

    print()

    # Compute final score
    scan_result = engine.compute()
    reporter = ReportGenerator(url, scan_result)

    # Console report
    if not args.quiet:
        reporter.print_console()
    else:
        score = scan_result["final_score"]
        level = scan_result["risk_level"]
        color = scan_result["color"]
        print(f"  Result: {color}{Style.BRIGHT}{level}{Style.RESET_ALL}  ({score}/100)")

    # Export reports
    if args.txt:
        reporter.save_txt(args.output + ".txt")

    if args.json:
        reporter.save_json(args.output + ".json")

    # Exit code: non-zero if risk is HIGH or CRITICAL
    if scan_result["final_score"] >= 60:
        sys.exit(2)
    elif scan_result["final_score"] >= 40:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
