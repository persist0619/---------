import os
from crypto import generate_dek, encrypt_dek, decrypt_dek

_cmk: bytes | None = None


def reset_cmk_for_test():
    global _cmk
    _cmk = None


def get_or_create_cmk() -> bytes:
    global _cmk
    if _cmk is None:
        _cmk = os.urandom(32)
    return _cmk


def create_dek_raw() -> tuple:
    """Return (encrypted_dek_str, raw_dek_bytes). Never store raw_dek_bytes."""
    cmk = get_or_create_cmk()
    dek = generate_dek()
    encrypted_str = encrypt_dek(dek, cmk)
    return encrypted_str, dek


def get_dek_from_key(kms_key) -> bytes:
    """Decrypt and return raw DEK for a KMSKey model instance."""
    cmk = get_or_create_cmk()
    return decrypt_dek(kms_key.encrypted_dek, cmk)


def rotate_all_deks(app):
    """Generate new CMK, re-encrypt all active DEKs, discard old CMK."""
    global _cmk
    from models import db, KMSKey
    from datetime import datetime

    old_cmk = get_or_create_cmk()
    new_cmk = os.urandom(32)

    with app.app_context():
        active_keys = KMSKey.query.filter(
            KMSKey.key_status == 'active'
        ).all()
        for key in active_keys:
            dek = decrypt_dek(key.encrypted_dek, old_cmk)
            key.encrypted_dek = encrypt_dek(dek, new_cmk)
            key.key_status = 'rotated'
            key.rotated_at = datetime.utcnow()
        db.session.commit()

    _cmk = new_cmk


def import_cmk(hex_key: str):
    global _cmk
    try:
        key_bytes = bytes.fromhex(hex_key)
    except ValueError:
        raise ValueError("密钥必须是十六进制字符串")
    if len(key_bytes) != 32:
        raise ValueError("主密钥必须是 256 位（32 字节 / 64 个十六进制字符）")
    _cmk = key_bytes


def get_cmk_status() -> dict:
    return {
        'active': _cmk is not None,
        'in_memory': True,
        'on_disk': False,
    }
