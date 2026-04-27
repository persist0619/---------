import pytest
from crypto import encrypt_file, decrypt_file, generate_dek, encrypt_dek, decrypt_dek


def test_generate_dek_length():
    dek = generate_dek()
    assert len(dek) == 32

def test_encrypt_decrypt_roundtrip():
    dek = generate_dek()
    data = b'Hello, this is a test file content.'
    encrypted = encrypt_file(data, dek)
    decrypted = decrypt_file(encrypted, dek)
    assert decrypted == data

def test_encrypt_produces_different_output():
    dek = generate_dek()
    data = b'same content'
    enc1 = encrypt_file(data, dek)
    enc2 = encrypt_file(data, dek)
    assert enc1 != enc2

def test_encrypted_data_is_not_plaintext():
    dek = generate_dek()
    data = b'sensitive plaintext'
    encrypted = encrypt_file(data, dek)
    assert b'sensitive plaintext' not in encrypted

def test_dek_encrypt_decrypt_roundtrip():
    cmk = generate_dek()
    dek = generate_dek()
    encrypted_str = encrypt_dek(dek, cmk)
    recovered = decrypt_dek(encrypted_str, cmk)
    assert recovered == dek

def test_encrypt_dek_returns_string():
    cmk = generate_dek()
    dek = generate_dek()
    result = encrypt_dek(dek, cmk)
    assert isinstance(result, str)
