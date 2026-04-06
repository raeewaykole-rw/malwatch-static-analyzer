# MalWatch Static Analyzer

A modular static malware analysis toolkit written in Python.

## Features

- File hashing: `MD5`, `SHA1`, `SHA256`
- Static string extraction
- File type detection (`python-magic` with signature fallback)
- VirusTotal hash lookup (optional)
- YARA rule scanning
- Risk scoring (`LOW`/`MEDIUM`/`HIGH`)
- JSON report export to `output/report.json`

## Project Structure

```text
malwatch-static-analyzer/
├── main.py
├── config.py
├── analyzer/
├── reports/
├── rules/
├── samples/
├── output/
└── utils/
```

## Setup

```bash
pip install -r requirements.txt
```

Optional VirusTotal setup:

```bash
# Windows PowerShell
$env:VT_API_KEY="[interst your key]"
```

## Run

```bash
python main.py samples/test_file.exe
```

## Output

- Report path: `output/report.json`
