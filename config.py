import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RULES_PATH = BASE_DIR / "rules" / "malware_rules.yar"
OUTPUT_PATH = BASE_DIR / "output" / "report.json"

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
REQUEST_TIMEOUT = 15

# Risk scoring knobs
RISK_THRESHOLD_HIGH = 70
VT_MALICIOUS_WEIGHT = 5
YARA_HIT_WEIGHT = 30
SUSPICIOUS_STRINGS_WEIGHT = 20
