# Quantum-Resistant Message Encryption

Encrypt and decrypt text messages with a password using **AES-256-GCM** and **scrypt** key derivation.

## Why quantum-resistant?
Quantum computers break public-key crypto like RSA (Shor's algorithm), but symmetric ciphers only get weakened by Grover's algorithm, which halves the effective key strength. AES-256 still keeps ~128-bit security, which is considered safe against quantum attacks.

## Setup
```
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Usage
```
.venv/bin/python encrypt.py "my secret message"
.venv/bin/python decrypt.py "<encrypted text>"
```
You'll be prompted for a password. Use a long, strong password — it is the weakest link.
