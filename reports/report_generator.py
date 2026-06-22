"""
FR-10: Report Generation
Generates Console, TXT, and JSON reports from scan results.
"""

import json
import os
import datetime
from colorama import Fore, Back, Style, init

# Initialize colorama for Windows compatibility
init(autoreset=True)

DIVIDER = "=" * 65
THIN_DIVIDER = "-" * 65


class ReportGenerator:
    """Formats and outputs scan results in multiple formats."""

    def __init__(self, url: str, scan_result: dict):
        self.url = url
        self.result = scan_result
        self.timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # ------------------------------------------------------------------ #
    #  Console Report                                                       #
    # ------------------------------------------------------------------ #

    def print_console(self):
        """Print a rich, color-coded report to stdout."""
        score = self.result["final_score"]
        level = self.result["risk_level"]
        color = self.result["color"]

        print()
        print(Fore.WHITE + Style.BRIGHT + DIVIDER)
        print(Fore.WHITE + Style.BRIGHT + "  PHISHING DETECTION REPORT")
        print(Fore.WHITE + Style.BRIGHT + DIVIDER)
        print(f"  URL      : {Fore.CYAN}{self.url}{Style.RESET_ALL}")
        print(f"  Scanned  : {self.timestamp}")
        print(THIN_DIVIDER)

        # Risk score bar
        from scoring.risk_engine import RiskEngine
        bar = RiskEngine.risk_bar(score)
        print(f"  Risk Score : {color}{bar}{Style.RESET_ALL}")
        print(f"  Risk Level : {color}{Style.BRIGHT}{level}{Style.RESET_ALL}")
        print(THIN_DIVIDER)

        # Per-analyzer findings
        for analyzer_result in self.result["analyzer_results"]:
            name = analyzer_result.get("analyzer", "Unknown")
            sub_score = analyzer_result.get("score", 0)
            findings = analyzer_result.get("findings", [])

            score_color = Fore.GREEN if sub_score == 0 else (
                Fore.YELLOW if sub_score < 20 else Fore.RED
            )
            print(f"\n  {Fore.WHITE + Style.BRIGHT}{name}{Style.RESET_ALL}  "
                  f"(+{score_color}{sub_score}{Style.RESET_ALL} pts)")

            for finding in findings:
                bullet = "  ✔" if sub_score == 0 else "  ⚠"
                bullet_color = Fore.GREEN if sub_score == 0 else Fore.YELLOW
                print(f"{bullet_color}{bullet}{Style.RESET_ALL} {finding}")

        print()
        print(DIVIDER)
        print(f"  {color + Style.BRIGHT}VERDICT: {level} RISK  (Score: {score}/100){Style.RESET_ALL}")
        print(DIVIDER)
        print()

    # ------------------------------------------------------------------ #
    #  TXT Report                                                           #
    # ------------------------------------------------------------------ #

    def save_txt(self, output_path: str):
        """Write a plain-text report to a file."""
        lines = [
            DIVIDER,
            "PHISHING DETECTION REPORT",
            DIVIDER,
            f"URL      : {self.url}",
            f"Scanned  : {self.timestamp}",
            THIN_DIVIDER,
            f"Risk Score : {self.result['final_score']}/100",
            f"Risk Level : {self.result['risk_level']}",
            THIN_DIVIDER,
        ]

        for analyzer_result in self.result["analyzer_results"]:
            name = analyzer_result.get("analyzer", "Unknown")
            sub_score = analyzer_result.get("score", 0)
            findings = analyzer_result.get("findings", [])

            lines.append(f"\n[{name}]  (+{sub_score} pts)")
            for finding in findings:
                lines.append(f"  - {finding}")

        lines += [
            "",
            DIVIDER,
            f"VERDICT: {self.result['risk_level']} RISK  (Score: {self.result['final_score']}/100)",
            DIVIDER,
        ]

        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

        print(Fore.GREEN + f"  [✔] TXT report saved: {output_path}")

    # ------------------------------------------------------------------ #
    #  JSON Report                                                          #
    # ------------------------------------------------------------------ #

    def save_json(self, output_path: str):
        """Write a structured JSON report to a file."""
        report = {
            "url": self.url,
            "scanned_at": self.timestamp,
            "final_score": self.result["final_score"],
            "risk_level": self.result["risk_level"],
            "analyzers": [
                {
                    "name": r.get("analyzer"),
                    "score": r.get("score", 0),
                    "findings": r.get("findings", []),
                }
                for r in self.result["analyzer_results"]
            ],
        }

        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        print(Fore.GREEN + f"  [✔] JSON report saved: {output_path}")
