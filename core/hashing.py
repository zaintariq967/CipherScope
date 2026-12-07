import hashlib, hmac
ALGOS = ["sha256", "sha384", "sha512", "sha3_256", "sha3_512", "blake2b", "blake2s"]
def digest(data: bytes, algo: str = "sha256") -> str:
    if algo not in ALGOS: raise ValueError("Unsupported algorithm")
    return hashlib.new(algo, data).hexdigest()
def hmac_hex(key: bytes, data: bytes, algo: str = "sha256") -> str:
    return hmac.new(key, data, algo).hexdigest()
def hmac_verify(key: bytes, data: bytes, tag_hex: str, algo: str = "sha256") -> bool:
    return hmac.compare_digest(hmac_hex(key, data, algo), tag_hex.strip().lower())
def checksum_verify(data: bytes, expected: str, algo: str = "sha256") -> bool:
    return hmac.compare_digest(digest(data, algo), expected.strip().lower())
