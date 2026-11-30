import os
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = Path(__file__).resolve().parent.parent
KEY_PATH = BASE_DIR / "storage" / "aes.key"


def get_aes_key():
    KEY_PATH.parent.mkdir(parents=True, exist_ok=True)

    if not KEY_PATH.exists():
        key = AESGCM.generate_key(bit_length=256)

        with open(KEY_PATH, "xb") as f:
            f.write(key)

    key = KEY_PATH.read_bytes()

    if len(key) != 32:
        raise ValueError("Cle AES invalide.")

    return key


def calculate_sha256(data):
    return hashlib.sha256(data).hexdigest()


def encrypt_file(data):
    key = get_aes_key()
    aesgcm = AESGCM(key)

    nonce = os.urandom(12)
    encrypted_data = aesgcm.encrypt(nonce, data, None)

    return encrypted_data, nonce


def decrypt_file(encrypted_data, nonce):
    key = get_aes_key()
    aesgcm = AESGCM(key)

    return aesgcm.decrypt(nonce, encrypted_data, None)
