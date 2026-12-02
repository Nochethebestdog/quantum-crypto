"""Encrypt a message with AES-256-GCM using a password (quantum-resistant symmetric crypto).

Usage: python encrypt.py "your secret message"
       (or run with no arguments to be prompted)
"""
import base64
import getpass
import os
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VERSION = b"\x01"
SALT_LEN = 16
NONCE_LEN = 12


def derive_key(password: str, salt: bytes) -> bytes:
    # scrypt is memory-hard, which makes brute-forcing passwords slow and expensive.
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode())


def encrypt(message: str, password: str) -> str:
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, message.encode(), VERSION)
    return base64.b64encode(VERSION + salt + nonce + ciphertext).decode()


def main():
    message = " ".join(sys.argv[1:]) or input("Message to encrypt: ")
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Confirm password: "):
        sys.exit("Passwords do not match.")
    print("\nEncrypted message:\n" + encrypt(message, password))


if __name__ == "__main__":
    main()
