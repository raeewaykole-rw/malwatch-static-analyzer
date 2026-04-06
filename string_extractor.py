import re
from typing import List

PRINTABLE_STRINGS_RE = re.compile(rb"[ -~]{4,}")


def extract_strings(file_path: str) -> List[str]:
    with open(file_path, "rb") as file:
        data = file.read()
    raw_strings = PRINTABLE_STRINGS_RE.findall(data)
    return [value.decode("utf-8", errors="ignore") for value in raw_strings if value]
