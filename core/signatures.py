from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, padding
from cryptography.exceptions import InvalidSignature
def generate(kind: str, passphrase: str):
    if not passphrase: raise ValueError("Passphrase required to protect the private key")
    key = ed25519.Ed25519PrivateKey.generate() if kind == "ed25519" else rsa.generate_private_key(65537, 3072)
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.BestAvailableEncryption(passphrase.encode()))
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, pub
_PSS = lambda: padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.DIGEST_LENGTH)
def sign(priv_pem: bytes, passphrase: str, data: bytes) -> bytes:
    k = serialization.load_pem_private_key(priv_pem, passphrase.encode())
    return k.sign(data) if isinstance(k, ed25519.Ed25519PrivateKey) else k.sign(data, _PSS(), hashes.SHA256())
def verify(pub_pem: bytes, sig: bytes, data: bytes) -> bool:
    k = serialization.load_pem_public_key(pub_pem)
    try:
        if isinstance(k, ed25519.Ed25519PublicKey): k.verify(sig, data)
        else: k.verify(sig, data, _PSS(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False
