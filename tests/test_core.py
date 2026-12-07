import os, sys, pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from core import crypto, hashing, signatures, passwords, re_tools, utils
def test_roundtrip():
    assert crypto.decrypt(crypto.encrypt(b"secret", "pw"), "pw") == b"secret"
def test_wrong_password():
    with pytest.raises(crypto.DecryptionError): crypto.decrypt(crypto.encrypt(b"x", "pw"), "bad")
def test_tamper_every_region():
    blob = crypto.encrypt(b"hello world", "pw")
    for i in (5, 10, 25, 36, len(blob) - 1):
        t = bytearray(blob); t[i] ^= 1
        with pytest.raises(crypto.DecryptionError): crypto.decrypt(bytes(t), "pw")
def test_nonce_salt_unique():
    blobs = [crypto.encrypt(b"a", "pw") for _ in range(50)]
    assert len({b[22:34] for b in blobs}) == 50 and len({b[6:22] for b in blobs}) == 50
def test_invalid_container():
    with pytest.raises(crypto.DecryptionError): crypto.decrypt(b"junk" * 20, "pw")
def test_hash_vectors():
    assert hashing.digest(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert hashing.digest(b"abc", "sha3_256") == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
def test_hmac_rfc4231():
    assert hashing.hmac_hex(b"\x0b"*20, b"Hi There") == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    assert hashing.hmac_verify(b"k", b"d", hashing.hmac_hex(b"k", b"d"))
    assert not hashing.hmac_verify(b"k", b"d2", hashing.hmac_hex(b"k", b"d"))
@pytest.mark.parametrize("kind", ["ed25519", "rsa"])
def test_signatures(kind):
    priv, pub = signatures.generate(kind, "pp")
    sig = signatures.sign(priv, "pp", b"msg")
    assert signatures.verify(pub, sig, b"msg") and not signatures.verify(pub, sig, b"msg2")
    with pytest.raises(Exception): signatures.sign(priv, "wrong", b"msg")
def test_entropy():
    assert re_tools.entropy(b"aaaa") == 0
    assert abs(re_tools.entropy(bytes(range(256))) - 8) < 1e-9
def test_filetype():
    assert re_tools.detect_type(b"\x7fELF\x02") == "ELF executable"
    assert re_tools.detect_type(b"MZ\x90") == "PE/DOS executable"
def test_strings_flag():
    s = re_tools.extract_strings(b"\x00\x01hello world\x00http://evil.test/x\x00")
    assert any("http" in x for x in re_tools.flag_suspicious(s))
def test_path_traversal():
    assert utils.sanitize_filename("../../etc/passwd") == "passwd"
    assert utils.sanitize_filename("..\\..\\boot.ini") == "boot.ini"
    with pytest.raises(ValueError): utils.sanitize_filename("..")
def test_size_limit():
    with pytest.raises(ValueError): utils.check_size(b"x" * 11, 10)
def test_password_tools():
    assert passwords.analyze("password")["rating"] == "Weak"
    assert len(passwords.generate(24)) == 24
