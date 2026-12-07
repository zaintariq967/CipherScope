import os, re
MAX_BYTES = 25 * 1024 * 1024
def check_size(data: bytes, limit: int = MAX_BYTES) -> bytes:
    if len(data) > limit:
        raise ValueError(f"File exceeds {limit // (1024*1024)} MB limit")
    return data
def sanitize_filename(name: str) -> str:
    name = os.path.basename((name or "").replace("\\", "/"))
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip(".")
    if not name or ".." in name:
        raise ValueError("Invalid filename")
    return name[:100]
