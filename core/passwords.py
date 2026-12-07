import math, secrets, string
COMMON = {"password","123456","qwerty","letmein","admin","welcome","iloveyou","abc123","111111"}
def analyze(pw: str) -> dict:
    pool = sum(n for c, n in [(string.ascii_lowercase,26),(string.ascii_uppercase,26),(string.digits,10),(string.punctuation,32)] if any(ch in c for ch in pw))
    bits = len(pw) * math.log2(pool) if pool else 0.0
    issues = []
    if pw.lower() in COMMON or any(c in pw.lower() for c in COMMON): issues.append("Contains a very common password")
    if len(pw) < 12: issues.append("Shorter than 12 characters")
    if len(set(pw)) < max(1, len(pw)//2): issues.append("Many repeated characters")
    if bits and issues: bits = min(bits, 40)
    label = "Weak" if bits < 40 else "Fair" if bits < 60 else "Strong" if bits < 80 else "Excellent"
    return {"entropy_bits": round(bits, 1), "rating": label, "issues": issues}
def generate(length: int = 20, symbols: bool = True) -> str:
    if not 8 <= length <= 128: raise ValueError("Length must be 8-128")
    alpha = string.ascii_letters + string.digits + (string.punctuation if symbols else "")
    return "".join(secrets.choice(alpha) for _ in range(length))
