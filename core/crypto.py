"""AES-256-GCM with scrypt key derivation. Container: MAGIC|ver|log2n|salt16|nonce12|ct+tag."""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag
MAGIC, VERSION, LOG2N = b"CSC1", 1, 15
class DecryptionError(Exception): pass
def _key(password: str, salt: bytes, log2n: int) -> bytes:
    if not password: raise ValueError("Password required")
    return Scrypt(salt=salt, length=32, n=2**log2n, r=8, p=1).derive(password.encode())
def encrypt(data: bytes, password: str) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    header = MAGIC + bytes([VERSION, LOG2N]) + salt + nonce
    return header + AESGCM(_key(password, salt, LOG2N)).encrypt(nonce, data, header)
def decrypt(blob: bytes, password: str) -> bytes:
    if len(blob) < 34 + 16 or blob[:4] != MAGIC or blob[4] != VERSION:
        raise DecryptionError("Not a valid CipherScope container")
    log2n = blob[5]
    if not 14 <= log2n <= 20: raise DecryptionError("Unsupported KDF parameters")
    header, ct = blob[:34], blob[34:]
    try:
        return AESGCM(_key(password, blob[6:22], log2n)).decrypt(blob[22:34], ct, header)
    except InvalidTag:
        raise DecryptionError("Wrong password or data has been tampered with")
