import argparse
from pathlib import Path

from analyzer.file_detector import detect_file_type
from analyzer.hash_generator import generate_hashes
from analyzer.risk_calculator import calculate_risk
from analyzer.string_extractor import extract_strings
from analyzer.vt_lookup import check_virustotal
from analyzer.yara_scanner import scan_with_yara
from reports.report_generator import generate_report
from utils.helpers import utc_now_iso


def analyze_file(file_path: str) -> dict:
    target = Path(file_path)
    if not target.exists() or not target.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    hashes = generate_hashes(file_path)
    file_type = detect_file_type(file_path)
    strings = extract_strings(file_path)
    vt_result = check_virustotal(hashes["sha256"])
    yara_result = scan_with_yara(file_path)
    risk_score, risk_level, risk_notes = calculate_risk(vt_result, yara_result, strings)

    report = {
        "analyzed_at_utc": utc_now_iso(),
        "file": str(target.resolve()),
        "type": file_type,
        "hashes": hashes,
        "strings_sample": strings[:25],
        "total_strings_found": len(strings),
        "virustotal": vt_result,
        "yara_matches": yara_result,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_notes": risk_notes,
    }
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="MalWatch Static Analyzer")
    parser.add_argument("file", help="Path to the file to analyze")
    args = parser.parse_args()

    report = analyze_file(args.file)
    output_path = generate_report(report)
    print(f"[+] Analysis complete. Report saved to: {output_path}")


if __name__ == "__main__":
    main()
