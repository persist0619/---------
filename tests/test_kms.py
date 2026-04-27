import pytest
from kms import get_or_create_cmk, create_dek_raw, import_cmk, get_cmk_status, reset_cmk_for_test
from crypto import decrypt_dek


def test_cmk_is_32_bytes():
    reset_cmk_for_test()
    cmk = get_or_create_cmk()
    assert len(cmk) == 32

def test_cmk_is_consistent():
    reset_cmk_for_test()
    cmk1 = get_or_create_cmk()
    cmk2 = get_or_create_cmk()
    assert cmk1 == cmk2

def test_create_dek_raw_returns_encrypted_string_and_bytes():
    reset_cmk_for_test()
    encrypted_str, dek_bytes = create_dek_raw()
    assert isinstance(encrypted_str, str)
    assert len(dek_bytes) == 32

def test_dek_can_be_recovered():
    reset_cmk_for_test()
    cmk = get_or_create_cmk()
    encrypted_str, original_dek = create_dek_raw()
    recovered = decrypt_dek(encrypted_str, cmk)
    assert recovered == original_dek

def test_import_cmk_valid():
    reset_cmk_for_test()
    valid_hex = 'a' * 64
    import_cmk(valid_hex)
    cmk = get_or_create_cmk()
    assert cmk == bytes.fromhex(valid_hex)

def test_import_cmk_invalid_length():
    reset_cmk_for_test()
    with pytest.raises(ValueError):
        import_cmk('aabb')

def test_cmk_status_active():
    reset_cmk_for_test()
    get_or_create_cmk()
    status = get_cmk_status()
    assert status['active'] is True
    assert status['on_disk'] is False
