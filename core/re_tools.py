"""Static analysis only. Files are never executed."""
import math, re
from collections import Counter
MAGIC = [(b"MZ","PE/DOS executable"),(b"\x7fELF","ELF executable"),(b"%PDF","PDF document"),(b"PK\x03\x04","ZIP/Office/JAR archive"),
         (b"\x89PNG","PNG image"),(b"\xff\xd8\xff","JPEG image"),(b"GIF8","GIF image"),(b"\x1f\x8b","GZIP archive"),
         (b"SQLite format 3","SQLite database"),(b"CSC1","CipherScope encrypted container"),(b"\xca\xfe\xba\xbe","Mach-O/Java class")]
SUSPICIOUS = [r"https?://\S+", r"cmd\.exe", r"powershell", r"CreateRemoteThread", r"VirtualAlloc", r"WriteProcessMemory",
              r"/bin/(ba)?sh", r"LoadLibrary", r"GetProcAddress", r"(?i)password", r"HKEY_[A-Z_]+", r"\b\d{1,3}(\.\d{1,3}){3}\b"]
def detect_type(data: bytes) -> str:
    for sig, name in MAGIC:
        if data.startswith(sig): return name
    return "Text" if data and all(b in range(9,14) or 32 <= b < 127 for b in data[:512]) else "Unknown/binary"
def entropy(data: bytes) -> float:
    if not data: return 0.0
    n = len(data)
    return -sum(c/n * math.log2(c/n) for c in Counter(data).values())
def entropy_blocks(data: bytes, block: int = 1024) -> list:
    return [round(entropy(data[i:i+block]), 3) for i in range(0, len(data), block)]
def extract_strings(data: bytes, min_len: int = 5, limit: int = 2000) -> list:
    out = [m.group().decode() for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data)]
    return out[:limit]
def flag_suspicious(strings: list) -> list:
    return sorted({s[:120] for s in strings for p in SUSPICIOUS if re.search(p, s)})
def hexdump(data: bytes, length: int = 512, offset: int = 0) -> str:
    rows = []
    for i in range(offset, min(len(data), offset + length), 16):
        c = data[i:i+16]
        rows.append(f"{i:08x}  {' '.join(f'{b:02x}' for b in c):<47}  {''.join(chr(b) if 32<=b<127 else '.' for b in c)}")
    return "\n".join(rows)
def explain(info: dict) -> str:
    notes = [f"Detected type: {info['type']}."]
    e = info["entropy"]
    notes.append("Entropy is very high (>7.5): the data is likely encrypted or compressed/packed." if e > 7.5
                 else "Entropy is moderate: typical of structured code or data." if e > 5 else "Entropy is low: mostly text or repetitive data.")
    if info["suspicious"]: notes.append(f"{len(info['suspicious'])} suspicious strings found (URLs, API names, shell paths). Review them in context; they are indicators, not proof of malice.")
    return " ".join(notes)
