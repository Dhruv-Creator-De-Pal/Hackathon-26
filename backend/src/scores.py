"""Shared score calculation for email findings."""


def calculate_score(findings):
    """Return a score from zero to 100 based on finding points."""
    if not findings:
        return 0

    return min(100, sum(
        finding.get("points", 0)
        for finding in findings
        if isinstance(finding.get("points", 0), (int, float))
    ))