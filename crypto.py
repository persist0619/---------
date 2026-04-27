import os
import base64
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


def generate_dek() -> bytes:
    return os.urandom(32)


def encrypt_file(data: bytes, key: bytes) -> bytes:
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(data, AES.block_size))
    return iv + ciphertext


def decrypt_file(encrypted_data: bytes, key: bytes) -> bytes:
    iv = encrypted_data[:16]
    ciphertext = encrypted_data[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size)


def encrypt_dek(dek: bytes, cmk: bytes) -> str:
    iv = os.urandom(16)
    cipher = AES.new(cmk, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(pad(dek, AES.block_size))
    return base64.b64encode(iv + encrypted).decode('utf-8')


def decrypt_dek(encrypted_dek_str: str, cmk: bytes) -> bytes:
    data = base64.b64decode(encrypted_dek_str)
    iv = data[:16]
    ciphertext = data[16:]
    cipher = AES.new(cmk, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size)
