from typing import Any, Dict

import requests

from config import REQUEST_TIMEOUT, VT_API_KEY


def check_virustotal(file_hash: str) -> Dict[str, Any]:
    if not VT_API_KEY:
        return {"status": "skipped", "reason": "VT_API_KEY is not set"}

    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
    except requests.RequestException as exc:
        return {"status": "error", "reason": f"request_failed: {exc}"}

    if response.status_code == 200:
        payload = response.json()
        attrs = payload.get("data", {}).get("attributes", {})
        return {
            "status": "ok",
            "last_analysis_stats": attrs.get("last_analysis_stats", {}),
            "reputation": attrs.get("reputation"),
            "last_analysis_date": attrs.get("last_analysis_date"),
            "meaningful_name": attrs.get("meaningful_name"),
        }
    if response.status_code == 404:
        return {"status": "not_found", "reason": "hash_not_found"}
    if response.status_code in (401, 403):
        return {"status": "error", "reason": "invalid_or_unauthorized_api_key"}
    return {"status": "error", "reason": f"http_{response.status_code}"}
