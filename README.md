# cryptor

A command-line utility that encrypts a string using answers to two security
questions. It uses PBKDF2-HMAC-SHA256 for key derivation and AES-256-GCM from
the `cryptography` package for authenticated encryption.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
```

## Usage

Encrypt a string:

```bash
python3 encrypt.py
```

The script prints the encrypted package and saves the same value to a local
`encrypted_<timestamp>.txt` file. These generated files are excluded from Git.

Decrypt an encoded string or file:

```bash
python3 decrypt.py
```

Security-question answers must be a single word containing lowercase Latin
letters `a-z` only, without spaces, digits, or special characters. Answers are
never written to a file or included in the encrypted package.

## Security notice

Security-question answers often have low entropy. Use long, non-obvious answers
that cannot be guessed easily from publicly available information.
