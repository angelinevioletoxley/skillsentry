import hashlib
from pathlib import Path


CHUNK_SIZE = 1024 * 1024


def calculate_sha256(file_path: str | Path) -> str:
    """
    Calculate SHA-256 fingerprint without loading
    the entire file into memory.
    """
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    if not path.is_file():
        raise ValueError(f"Not a regular file: {path}")

    if path.is_symlink():
        raise ValueError("Symbolic links are not supported.")

    sha256 = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(CHUNK_SIZE), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def get_fingerprint(file_path: str | Path) -> dict:
    """Return file metadata and SHA-256 fingerprint."""
    path = Path(file_path)

    fingerprint = calculate_sha256(path)

    return {
        "file_name": path.name,
        "file_size": path.stat().st_size,
        "algorithm": "SHA-256",
        "hash": fingerprint,
    }
