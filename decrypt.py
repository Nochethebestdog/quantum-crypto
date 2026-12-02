"""Decrypt a message produced by encrypt.py.

Usage: python decrypt.py "<encrypted text>"
       (or run with no arguments to be prompted)
"""
import base64
import binascii
import getpass
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encrypt import NONCE_LEN, SALT_LEN, VERSION, derive_key


def decrypt(token: str, password: str) -> str:
    data = base64.b64decode(token.strip(), validate=True)
    if data[:1] != VERSION or len(data) < 1 + SALT_LEN + NONCE_LEN + 16:
        raise ValueError("Not a valid encrypted message.")
    salt = data[1:1 + SALT_LEN]
    nonce = data[1 + SALT_LEN:1 + SALT_LEN + NONCE_LEN]
    ciphertext = data[1 + SALT_LEN + NONCE_LEN:]
    key = derive_key(password, salt)
    return AESGCM(key).decrypt(nonce, ciphertext, VERSION).decode()


def main():
    token = " ".join(sys.argv[1:]) or input("Encrypted message: ")
    password = getpass.getpass("Password: ")
    try:
        print("\nDecrypted message:\n" + decrypt(token, password))
    except (InvalidTag, ValueError, binascii.Error):
        sys.exit("Decryption failed: wrong password or corrupted message.")


if __name__ == "__main__":
    main()
