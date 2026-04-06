from config import RULES_PATH


def scan_with_yara(file_path: str) -> dict:
    try:
        import yara  # type: ignore
    except Exception:
        return {"status": "skipped", "reason": "yara-python is not installed", "matches": []}

    if not RULES_PATH.exists():
        return {"status": "skipped", "reason": f"rules_not_found: {RULES_PATH}", "matches": []}

    try:
        rules = yara.compile(filepath=str(RULES_PATH))
        matches = rules.match(file_path)
    except Exception as exc:
        return {"status": "error", "reason": f"yara_error: {exc}", "matches": []}

    return {"status": "ok", "matches": [match.rule for match in matches]}
