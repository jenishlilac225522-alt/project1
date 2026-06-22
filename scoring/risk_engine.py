"""
FR-9: Risk Scoring Engine
Aggregates scores from all analyzers into a final 0–100 risk score
and assigns a human-readable risk level.
"""

from colorama import Fore, Style


# Risk level thresholds
RISK_LEVELS = [
    (80, "CRITICAL",  Fore.RED + Style.BRIGHT),
    (60, "HIGH",      Fore.RED),
    (40, "MEDIUM",    Fore.YELLOW),
    (20, "LOW",       Fore.CYAN),
    (0,  "SAFE",      Fore.GREEN),
]


class RiskEngine:
    """
    Collects individual analyzer results and computes an overall risk score.
    Score is capped at 100.
    """

    def __init__(self):
        self.analyzer_results: list[dict] = []
        self.total_raw_score: int = 0

    def add_result(self, result: dict):
        """Register one analyzer's result."""
        self.analyzer_results.append(result)
        self.total_raw_score += result.get("score", 0)

    def compute(self) -> dict:
        """
        Compute the final capped score (0–100) and determine risk level.
        Returns a summary dict.
        """
        final_score = min(100, self.total_raw_score)
        level, color = self._get_risk_level(final_score)

        return {
            "final_score": final_score,
            "risk_level": level,
            "color": color,
            "analyzer_results": self.analyzer_results,
        }

    @staticmethod
    def _get_risk_level(score: int) -> tuple[str, str]:
        for threshold, label, color in RISK_LEVELS:
            if score >= threshold:
                return label, color
        return "SAFE", Fore.GREEN

    @staticmethod
    def risk_bar(score: int, width: int = 40) -> str:
        """Return a visual ASCII progress bar for the risk score."""
        filled = int((score / 100) * width)
        bar = "█" * filled + "░" * (width - filled)
        return f"[{bar}] {score}/100"
