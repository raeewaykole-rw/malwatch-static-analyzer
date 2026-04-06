from typing import List, Tuple

from config import (
    RISK_THRESHOLD_HIGH,
    SUSPICIOUS_STRINGS_WEIGHT,
    VT_MALICIOUS_WEIGHT,
    YARA_HIT_WEIGHT,
)

SUSPICIOUS_KEYWORDS = ["cmd.exe", "powershell", "http://", "https://", "bitcoin", "encrypt"]


def calculate_risk(vt_result: dict, yara_result: dict, strings: List[str]) -> Tuple[int, str, List[str]]:
    score = 0
    notes: List[str] = []

    if vt_result.get("status") == "ok":
        stats = vt_result.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        if malicious > 0:
            vt_points = malicious * VT_MALICIOUS_WEIGHT
            score += vt_points
            notes.append(f"VirusTotal malicious engines: {malicious} (+{vt_points})")

    yara_matches = yara_result.get("matches", [])
    if yara_result.get("status") == "ok" and yara_matches:
        score += YARA_HIT_WEIGHT
        notes.append(f"YARA matches found: {len(yara_matches)} (+{YARA_HIT_WEIGHT})")

    corpus = " ".join(strings).lower()
    if any(keyword in corpus for keyword in SUSPICIOUS_KEYWORDS):
        score += SUSPICIOUS_STRINGS_WEIGHT
        notes.append(f"Suspicious string keywords detected (+{SUSPICIOUS_STRINGS_WEIGHT})")

    score = min(score, 100)
    if score >= RISK_THRESHOLD_HIGH:
        level = "HIGH"
    elif score >= 40:
        level = "MEDIUM"
    else:
        level = "LOW"

    if not notes:
        notes.append("No strong static indicators found.")
    return score, level, notes
