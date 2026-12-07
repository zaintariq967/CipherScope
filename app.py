import io, streamlit as st, plotly.graph_objects as go
from core import crypto, hashing, signatures, passwords, re_tools, db
from core.utils import check_size, sanitize_filename

st.set_page_config(page_title="CipherScope", page_icon="🛡️", layout="wide")
st.markdown("""<style>
#MainMenu, footer {visibility:hidden}
.block-container{padding-top:2rem;max-width:1200px}
[data-testid=stSidebar]{background:#0a0f1c;border-right:1px solid #1e293b}
[data-testid=stMetric]{background:#111a2e;border:1px solid #1e293b;border-radius:12px;padding:16px}
.stButton>button{background:linear-gradient(135deg,#0891b2,#22d3ee);color:#04111d;border:0;border-radius:8px;font-weight:600}
h1,h2,h3{letter-spacing:-.02em}
.brand{font-size:1.4rem;font-weight:700;color:#22d3ee}
</style>""", unsafe_allow_html=True)

def up(label, key):
    f = st.file_uploader(label, key=key)
    return (sanitize_filename(f.name), check_size(f.getvalue())) if f else (None, None)

def guard(module, action, fn):
    try:
        r = fn(); db.log(module, action); return r
    except Exception as e:
        db.log(module, action, type(e).__name__, ok=False); st.error(str(e))

st.sidebar.markdown('<div class="brand">🛡️ CipherScope</div>', unsafe_allow_html=True)
page = st.sidebar.radio("Navigate", ["📊 Dashboard","🔐 Encryption Lab","#️⃣ Hashing & Integrity","✍️ Digital Signatures",
        "🔑 Password Tools","🔬 Reverse Engineering","🧾 History & Reports","ℹ️ Security Notes"], label_visibility="collapsed")

if page.startswith("📊"):
    st.title("Dashboard")
    rows = db.recent(500)
    c = st.columns(3); c[0].metric("Operations", len(rows)); c[1].metric("Failures", sum(1 for r in rows if not r[4])); c[2].metric("Modules used", len({r[1] for r in rows}))
    if rows:
        cnt = {}
        for r in rows: cnt[r[1]] = cnt.get(r[1], 0) + 1
        st.plotly_chart(go.Figure(go.Bar(x=list(cnt), y=list(cnt.values()), marker_color="#22d3ee")).update_layout(template="plotly_dark", height=320, title="Operations by module"), use_container_width=True)
    else: st.info("No activity yet. Try a module from the sidebar.")

elif page.startswith("🔐"):
    st.title("Encryption Lab"); st.caption("AES-256-GCM, scrypt key derivation, random salt and nonce per encryption.")
    t1, t2 = st.tabs(["Encrypt", "Decrypt"])
    with t1:
        mode = st.radio("Input", ["Text", "File"], horizontal=True, key="em")
        pw = st.text_input("Password", type="password", key="ep")
        if mode == "Text":
            txt = st.text_area("Plaintext")
            if st.button("Encrypt text") and txt:
                b = guard("Encryption", "encrypt-text", lambda: crypto.encrypt(txt.encode(), pw))
                if b: st.code(b.hex(), language=None); st.download_button("Download .csc", b, "message.csc")
        else:
            n, d = up("File to encrypt", "ef")
            if d is not None and st.button("Encrypt file"):
                b = guard("Encryption", "encrypt-file", lambda: crypto.encrypt(d, pw))
                if b: st.download_button("Download encrypted file", b, n + ".csc"); st.success("Encrypted.")
    with t2:
        pw2 = st.text_input("Password", type="password", key="dp")
        n, d = up("Encrypted .csc file", "df")
        if d is not None and st.button("Decrypt"):
            p = guard("Encryption", "decrypt", lambda: crypto.decrypt(d, pw2))
            if p is not None:
                st.success("Authenticated and decrypted."); st.download_button("Download plaintext", p, n.removesuffix(".csc") or "decrypted.bin")

elif page.startswith("#"):
    st.title("Hashing & Integrity")
    n, d = up("File", "hf"); algo = st.selectbox("Algorithm", hashing.ALGOS)
    if d is not None:
        h = guard("Hashing", f"hash-{algo}", lambda: hashing.digest(d, algo)); st.code(h, language=None)
        exp = st.text_input("Expected checksum (optional)")
        if exp: st.success("Match") if hashing.checksum_verify(d, exp, algo) else st.error("MISMATCH")
        st.subheader("HMAC"); k = st.text_input("HMAC key", type="password")
        if k:
            tag = hashing.hmac_hex(k.encode(), d, algo); st.code(tag, language=None)
            v = st.text_input("Verify tag")
            if v: st.success("Valid") if hashing.hmac_verify(k.encode(), d, v, algo) else st.error("Invalid")

elif page.startswith("✍️"):
    st.title("Digital Signatures")
    g, s, v = st.tabs(["Generate keys", "Sign", "Verify"])
    with g:
        kind = st.selectbox("Type", ["ed25519", "rsa"]); pp = st.text_input("Private key passphrase", type="password", key="gp")
        if st.button("Generate"):
            r = guard("Signatures", f"keygen-{kind}", lambda: signatures.generate(kind, pp))
            if r: st.download_button("Private key (encrypted PEM)", r[0], "private.pem"); st.download_button("Public key PEM", r[1], "public.pem")
    with s:
        _, k = up("Private key PEM", "sk"); pp2 = st.text_input("Passphrase", type="password", key="sp"); _, m = up("File to sign", "sm")
        if k and m is not None and st.button("Sign"):
            sig = guard("Signatures", "sign", lambda: signatures.sign(k, pp2, m))
            if sig: st.download_button("Download signature", sig, "file.sig")
    with v:
        _, k = up("Public key PEM", "vk"); _, sg = up("Signature", "vs"); _, m = up("Signed file", "vm")
        if k and sg and m is not None and st.button("Verify"):
            r = guard("Signatures", "verify", lambda: signatures.verify(k, sg, m))
            if r is not None: st.success("Signature VALID") if r else st.error("Signature INVALID")

elif page.startswith("🔑"):
    st.title("Password Tools")
    pw = st.text_input("Analyze a password (not stored)", type="password")
    if pw:
        a = passwords.analyze(pw); c = st.columns(2); c[0].metric("Entropy (bits)", a["entropy_bits"]); c[1].metric("Rating", a["rating"])
        for i in a["issues"]: st.warning(i)
    st.subheader("Generator"); L = st.slider("Length", 8, 64, 20)
    if st.button("Generate"): st.code(passwords.generate(L, st.checkbox("Symbols", True)), language=None)

elif page.startswith("🔬"):
    st.title("Reverse Engineering Toolkit"); st.caption("Static analysis only. Uploaded files are never executed.")
    n, d = up("File to analyze", "rf")
    if d is not None:
        ss = re_tools.extract_strings(d)
        info = {"type": re_tools.detect_type(d), "entropy": re_tools.entropy(d), "suspicious": re_tools.flag_suspicious(ss)}
        db.log("Reverse Eng", "analyze", info["type"])
        c = st.columns(4); c[0].metric("Type", info["type"]); c[1].metric("Size", f"{len(d):,} B"); c[2].metric("Entropy", f"{info['entropy']:.2f}"); c[3].metric("SHA-256", hashing.digest(d)[:12] + "…")
        st.info(re_tools.explain(info))
        st.plotly_chart(go.Figure(go.Scatter(y=re_tools.entropy_blocks(d), line_color="#22d3ee")).update_layout(template="plotly_dark", height=280, title="Entropy per 1 KB block", yaxis_range=[0, 8]), use_container_width=True)
        t1, t2, t3 = st.tabs(["Hex", "Strings", "Suspicious"])
        off = t1.number_input("Offset", 0, max(len(d) - 1, 0), 0, 256); t1.code(re_tools.hexdump(d, 1024, int(off)), language=None)
        t2.text_area("Strings", "\n".join(ss), height=300); t3.write(info["suspicious"] or "None flagged")

elif page.startswith("🧾"):
    st.title("History & Reports"); rows = db.recent(100)
    st.dataframe([{"Time": r[0], "Module": r[1], "Action": r[2], "Detail": r[3], "OK": bool(r[4])} for r in rows], use_container_width=True)
    st.download_button("Export Markdown report", db.report_md(), "cipherscope_report.md")

else:
    st.title("Security Notes")
    st.markdown("""CipherScope is an **educational tool, not an audited product**.
- AES-256-GCM via the `cryptography` library; scrypt (n=2^15, r=8, p=1); random 16-byte salt and 12-byte nonce per encryption; the header is authenticated.
- History stores metadata only, never keys, passwords or plaintext.
- Uploaded files are size-limited (25 MB), never executed, and held in memory.
- Streamlit holds uploads in server memory; do not use for highly sensitive data on shared hosting.""")
