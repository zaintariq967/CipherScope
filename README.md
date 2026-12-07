<div align="center">

# 🛡️ CipherScope

**A cryptographic security and static reverse-engineering workbench**

Encrypt, hash, sign and inspect files in one clean interface, with correct primitives and visible failure cases.

[![Live Demo](https://img.shields.io/badge/Live%20Demo-cipherscope--pk.streamlit.app-22d3ee?style=for-the-badge&logo=streamlit&logoColor=white)](https://cipherscope-pk.streamlit.app/)

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-1.40%2B-FF4B4B?logo=streamlit&logoColor=white)
![Cryptography](https://img.shields.io/badge/cryptography-43%2B-0f172a)
![Tests](https://img.shields.io/badge/tests-pytest-0A9EDC?logo=pytest&logoColor=white)
![Status](https://img.shields.io/badge/status-educational-orange)

### 🔗 [Open the live app → cipherscope-pk.streamlit.app](https://cipherscope-pk.streamlit.app/)

</div>

> **Disclaimer:** CipherScope is an educational project and has **not** been independently audited. Do not use it to protect highly sensitive or regulated data. See [Limitations](#-limitations-and-security-notes).

---

## 📑 Table of Contents

- [Overview](#-overview)
- [Live Demo](#-live-demo)
- [Features](#-features)
- [Screenshots](#-screenshots)
- [Security Design](#-security-design)
- [Architecture](#-architecture)
- [Getting Started](#-getting-started)
- [Testing](#-testing)
- [Deployment](#-deployment-streamlit-community-cloud)
- [Use Cases](#-use-cases)
- [Limitations and Security Notes](#-limitations-and-security-notes)
- [Roadmap](#-roadmap)
- [References](#-references)

---

## 🎯 Overview

Applied cryptography is easy to get wrong: reused nonces, fast password hashes, non-constant-time comparisons and unprotected private keys are all common mistakes. Inspecting an unknown file safely usually means switching between several unrelated tools.

CipherScope brings these tasks into one application. All cryptography comes from the well-reviewed [`cryptography`](https://cryptography.io/) library (no custom algorithms), the core logic is separated from the UI so it can be unit-tested directly, and every module shows what a **rejected** operation looks like: wrong password, tampered ciphertext, invalid signature or mismatched checksum.

Uploaded files are **never executed**. Analysis is static only.

## 🌐 Live Demo

**https://cipherscope-pk.streamlit.app/**

> The hosted demo is a shared public instance with no user accounts, and its operation history is shared between visitors and resets on restart. **Do not upload real secrets or sensitive files to it.** Run it locally for anything private.
>
> Free Streamlit apps go to sleep after a period of inactivity; if the page shows a wake-up button, click it and wait a few seconds.

## ✨ Features

| Module | What it does |
|---|---|
| 📊 **Dashboard** | Operation counts, failure counts and module usage, charted with Plotly from the SQLite log. |
| 🔐 **Encryption Lab** | Authenticated encryption and decryption of text and files with **AES-256-GCM** and **scrypt** key derivation. Output is a versioned `.csc` container with an authenticated header. |
| #️⃣ **Hashing & Integrity** | SHA-2, SHA-3 and BLAKE2 digests, checksum verification, and HMAC generation and verification with constant-time comparison. |
| ✍️ **Digital Signatures** | Generate **Ed25519** or **RSA-3072 (PSS)** key pairs, export private keys as passphrase-encrypted PEM, sign files and verify signatures. |
| 🔑 **Password Tools** | Entropy-based strength analysis with weakness checks (nothing is stored) and a generator built on Python's `secrets` module. |
| 🔬 **Reverse Engineering Toolkit** | Static-only inspection: magic-byte file type detection, Shannon entropy with a per-1 KB-block chart, hex viewer, ASCII strings extraction, suspicious-indicator flagging and a plain-language summary. |
| 🧾 **History & Reports** | Metadata-only audit log (never keys, passwords or plaintext) with one-click Markdown report export. |
| ℹ️ **Security Notes** | An in-app page stating the tool's design and limits. |

## 🖼️ Screenshots

> Add your images to `docs/screenshots/` using the file names below.

| Dashboard | Encryption Lab |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Encryption Lab](docs/screenshots/encryption.png) |

| Tamper / wrong password rejected | Reverse Engineering (entropy) |
|---|---|
| ![Rejected decryption](docs/screenshots/rejected.png) | ![Reverse Engineering](docs/screenshots/reverse-engineering.png) |

## 🔒 Security Design

| Area | Implementation |
|---|---|
| Cipher | AES-256-GCM (authenticated encryption) |
| Key derivation | scrypt, `n=2^15`, `r=8`, `p=1`, 32-byte key |
| Salt / nonce | Fresh random 16-byte salt and 12-byte nonce for **every** encryption, so every encryption also uses a new key |
| Header integrity | The container header is passed to GCM as authenticated data; changing any header byte fails decryption |
| Failure behavior | Wrong password and any tampering produce the same error: *"Wrong password or data has been tampered with"* |
| Comparisons | `hmac.compare_digest` for HMACs and checksums |
| Signatures | Ed25519, or RSA-3072 with PSS (MGF1-SHA256) |
| Private keys | Exported only as passphrase-encrypted PKCS#8 PEM; an empty passphrase is refused |
| Randomness | `secrets` and `os.urandom` |
| Logging | Metadata only; parameterized SQL |
| Input handling | 25 MB upload limit, filename sanitization (path traversal rejected), no execution of uploads |

### `.csc` container format

| Field | Size | Purpose |
|---|---|---|
| Magic `CSC1` | 4 bytes | Format identifier |
| Version | 1 byte | Format version (currently `1`) |
| log2(N) | 1 byte | scrypt cost parameter |
| Salt | 16 bytes | Key-derivation salt |
| Nonce | 12 bytes | GCM nonce |
| Ciphertext + tag | variable | Encrypted data plus 16-byte authentication tag |

The first 34 bytes (everything before the ciphertext) are authenticated.

## 🏗️ Architecture

```text
CipherScope/
├── .streamlit/
│   └── config.toml        # Theme and upload limit
├── core/                  # Security logic (no Streamlit dependency)
│   ├── crypto.py          # AES-256-GCM + scrypt container
│   ├── hashing.py         # Digests, checksums, HMAC
│   ├── signatures.py      # Ed25519 / RSA keygen, sign, verify
│   ├── passwords.py       # Entropy analysis and generator
│   ├── re_tools.py        # Static analysis: type, entropy, strings, hex
│   ├── db.py              # SQLite metadata log and Markdown export
│   └── utils.py           # Size limit and filename sanitization
├── tests/
│   └── test_core.py       # Unit tests for the core layer
├── docs/screenshots/      # README images
├── app.py                 # Streamlit UI and navigation
├── requirements.txt
└── README.md
```

**Layers:** Presentation (`app.py`) → Core logic (`core/`) → Storage (SQLite). The core layer never imports Streamlit, which keeps it independently testable.

**Tech stack:** Python 3.11+, Streamlit, `cryptography`, Plotly, SQLite, pytest.

## 🚀 Getting Started

### 1. Clone

```bash
git clone https://github.com/<your-username>/CipherScope.git
cd CipherScope
```

### 2. Create and activate a virtual environment

**Windows (PowerShell)**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Run

```bash
python -m streamlit run app.py
```

The app opens at `http://localhost:8501`.

> **Tip:** Using `python -m pip` and `python -m streamlit` instead of the bare `pip` / `streamlit` commands avoids problems on locked-down Windows machines where an application-control policy blocks launcher executables.

## 🧪 Testing

```bash
python -m pytest -v
```

The suite in `tests/test_core.py` covers:

- Encrypt/decrypt round trip
- Wrong password rejection
- Tamper detection at five positions (scrypt parameter byte, salt, nonce, ciphertext, final tag byte)
- Salt and nonce uniqueness across 50 encryptions
- Malformed container rejection
- Known SHA-256 and SHA3-256 vectors, and the RFC 4231 HMAC vector
- Ed25519 and RSA signatures (valid, altered message, wrong passphrase)
- Entropy calculation and file type detection
- Strings extraction and suspicious flagging
- Path traversal and upload size limit
- Password analyzer and generator

The tests target the `core/` layer. The Streamlit UI and the SQLite module are not yet covered by automated tests.

## ☁️ Deployment (Streamlit Community Cloud)

1. Push this repository to GitHub.
2. Open [share.streamlit.io](https://share.streamlit.io/) and choose **Create app**.
3. Select the repository and branch, and set the main file to `app.py`.
4. Choose a custom subdomain (this project uses `cipherscope-pk`) and deploy.

No secrets are required. The SQLite history file is created at runtime and is **ephemeral** on Community Cloud.

## 💡 Use Cases

- Encrypt a file or message before sharing it, and decrypt it later.
- Demonstrate tamper detection and wrong-password rejection to students or colleagues.
- Verify a downloaded file against a published checksum.
- Compute and verify HMACs for message authenticity.
- Sign a document and let others verify it with your public key.
- Check password strength and generate random passwords.
- Identify a mystery file by its real type, inspect its entropy, strings and bytes, and flag suspicious indicators without running it.
- Learn applied cryptography with a readable reference implementation.

## ⚠️ Limitations and Security Notes

- **Not audited.** No independent security review has been performed.
- **Not for sensitive data on shared hosting.** Streamlit holds uploads in server memory, and files (up to 25 MB) are processed in memory rather than streamed.
- **Attacker-chosen KDF cost.** Decryption reads the scrypt cost from the file and accepts values up to `2^20`, which can require roughly 1 GiB of memory per attempt. Tightening this bound is on the roadmap.
- **Heuristic password scoring.** Entropy estimates do not model dictionary or targeted attacks.
- **Static analysis only.** Flags are indicators for human review, not proof of malicious behavior; packed or obfuscated files can evade simple checks. There is no sandboxing or dynamic analysis, and PE/ELF header parsing is not implemented yet.
- **No accounts or access control.** Anyone with access to an instance shares its history.
- **Not a replacement** for GPG, VeraCrypt or a password manager.

## 🗺️ Roadmap

- [ ] PE and ELF header and section parsing
- [ ] AI-assisted plain-language explanations (with a rule-based fallback)
- [ ] PDF report export
- [ ] Hybrid public-key encryption using the existing key types
- [ ] Streaming encryption for larger files
- [ ] Stricter scrypt parameter bounds and hostile-input tests
- [ ] Tests for the database layer and UI
- [ ] YARA-style rule matching and batch analysis

## 📚 References

- NIST SP 800-38D: Galois/Counter Mode (GCM) and GMAC
- RFC 7914: The scrypt Password-Based Key Derivation Function
- RFC 2104 / RFC 4231: HMAC and test vectors
- RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)
- RFC 8017: PKCS #1 v2.2 (RSA-PSS)
- FIPS 180-4 (SHA-2) and FIPS 202 (SHA-3)
- RFC 7693: BLAKE2

---

<div align="center">

Built by **[Muhammad Zain Tariq]** · [LinkedIn](https://www.linkedin.com/in/mzaintariq967) · [GitHub](https://github.com/zaintariq967)

</div>
