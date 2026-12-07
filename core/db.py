"""Metadata-only history. Never stores keys, passwords or plaintext."""
import sqlite3, os, datetime
PATH = os.environ.get("CIPHERSCOPE_DB", "cipherscope.db")
def _c():
    c = sqlite3.connect(PATH)
    c.execute("CREATE TABLE IF NOT EXISTS ops(id INTEGER PRIMARY KEY, ts TEXT, module TEXT, action TEXT, detail TEXT, ok INTEGER)")
    return c
def log(module: str, action: str, detail: str = "", ok: bool = True):
    with _c() as c:
        c.execute("INSERT INTO ops(ts,module,action,detail,ok) VALUES(?,?,?,?,?)",
                  (datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"), module, action, detail[:200], int(ok)))
def recent(n: int = 100):
    with _c() as c:
        return c.execute("SELECT ts,module,action,detail,ok FROM ops ORDER BY id DESC LIMIT ?", (n,)).fetchall()
def report_md() -> str:
    rows = recent(500)
    return "# CipherScope Report\n\n| Time (UTC) | Module | Action | Detail | OK |\n|---|---|---|---|---|\n" + \
        "\n".join(f"| {a} | {b} | {c} | {d.replace('|','/')} | {'yes' if e else 'no'} |" for a,b,c,d,e in rows)
