def detect_file_type(file_path: str) -> str:
    try:
        import magic  # type: ignore

        return magic.from_file(file_path)
    except Exception:
        pass

    with open(file_path, "rb") as file:
        signature = file.read(8)
    if signature.startswith(b"MZ"):
        return "PE executable (MZ header)"
    if signature.startswith(b"\x7fELF"):
        return "ELF executable"
    if signature.startswith(b"%PDF"):
        return "PDF document"
    if signature.startswith(b"PK\x03\x04"):
        return "ZIP archive / Office Open XML"
    return "Unknown binary format"
