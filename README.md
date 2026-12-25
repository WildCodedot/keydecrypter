# KEY DECRYPTER — Version 1.0

A local educational cryptography web app.

## Run on Ubuntu / Linux
```bash
cd key_decrypter
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000 in your browser.

## Features
- Binary (8-bit), hexadecimal and Base64 decoding
- Caesar cipher all-shifts analysis
- Vigenere and repeating-key XOR decryption with supplied key
- AES-256-GCM encryption/decryption with a password-derived key
- Format hints and character frequency analysis
- MD5, SHA-1, SHA-256 and SHA-512 hash generation

## Important limitations
There is no universal key or program that can decrypt every encryption algorithm. Strong modern encryption is designed to be infeasible to break without the correct key. Hashes are one-way digests, not encrypted text. AES decryption here supports payloads created by this app and requires the correct password.

Use only on data you own or are authorized to inspect. This app does not bypass logins, authentication, or access controls. It is an educational demo, not a production security product. The server binds to localhost and limits requests to 10 MB.
