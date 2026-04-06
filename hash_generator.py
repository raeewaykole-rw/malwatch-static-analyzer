import hashlib


def _digest_stream(file_path: str, algorithm: str, chunk_size: int = 8192) -> str:
    hasher = hashlib.new(algorithm)
    with open(file_path, "rb") as file:
        chunk = file.read(chunk_size)
        while chunk:
            hasher.update(chunk)
            chunk = file.read(chunk_size)
    return hasher.hexdigest()


def generate_hashes(file_path: str) -> dict:
    return {
        "md5": _digest_stream(file_path, "md5"),
        "sha1": _digest_stream(file_path, "sha1"),
        "sha256": _digest_stream(file_path, "sha256"),
    }
