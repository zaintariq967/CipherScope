# 🛡️ CipherScope

**CipherScope** is an interactive cryptographic security and static reverse-engineering workbench built with Python, Streamlit, `cryptography`, and Plotly.

> **Disclaimer:** CipherScope is an educational tool, not an audited security product.

---

## ✨ Features

- **📊 Dashboard** — Live telemetry of operations, failure counts, and module usage backed by SQLite and visualized with Plotly.
- **🔐 Encryption Lab** — Authenticated encryption/decryption for text and files using **AES-256-GCM** with `scrypt` key derivation (`n=2^15, r=8, p=1`), random 16-byte salt, and random 12-byte nonce per operation (`.csc` format with authenticated header).
- **#️⃣ Hashing & Integrity** — Cryptographic digests, checksum verification, and **HMAC** generation/verification.
- **✍️ Digital Signatures** — Generate passphrase-encrypted PEM keypairs (**Ed25519** / **RSA**), sign files, and verify signatures.
- **🔑 Password Tools** — Password entropy & weakness analyzer (never stored) and customizable password generator.
- **🔬 Reverse Engineering Toolkit** — Static-only file inspection (uploaded files are size-limited to 25 MB, held in memory, and never executed): magic-byte file type detection, Shannon entropy metrics + 1 KB block entropy chart, hex dump viewer, ASCII string extraction, and suspicious indicator flagging.
- **🧾 History & Reports** — Operation audit log (metadata only — never keys, passwords, or plaintext) with one-click Markdown report export (`cipherscope_report.md`).

---

## 🛠️ Tech Stack

- **Python** 3.11+
- **UI & Visualization:** `streamlit>=1.40`, `plotly>=5.20`
- **Cryptography:** `cryptography>=43`
- **Storage:** SQLite (`cipherscope.db` created locally at runtime)
- **Testing:** `pytest>=8`

---

## 🚀 Getting Started

### 1. Clone the repository
```bash
git clone https://github.com/<your-username>/CipherScope.git
cd CipherScope
```

### 2. Create & activate a virtual environment

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Run tests & launch the app
```bash
pytest -v
streamlit run app.py
```

---

## ☁️ Deployment (Streamlit Community Cloud)

1. Push this repository to GitHub.
2. In [Streamlit Community Cloud](https://share.streamlit.io/), create a new app pointing to `app.py`.
3. No secrets configuration is required. *(Note: local SQLite history is ephemeral on Community Cloud.)*

---

## 📁 Project Structure

```text
CipherScope/
├── .streamlit/         # Streamlit theme & configuration
├── core/               # Core modules
│   ├── crypto.py       # AES-256-GCM + scrypt encryption/decryption
│   ├── hashing.py      # Digests, checksums, and HMAC
│   ├── signatures.py   # Ed25519 / RSA keygen, signing, verification
│   ├── passwords.py    # Entropy analysis & password generator
│   ├── re_tools.py     # Static file analysis, entropy blocks, hexdump, strings
│   ├── db.py           # SQLite metadata logging & Markdown report export
│   └── utils.py        # Input validation & filename sanitization
├── tests/              # Unit tests (test_core.py)
├── app.py              # Streamlit application entrypoint
├── requirements.txt    # Python dependencies
└── README.md
```
