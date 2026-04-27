import pytest
from ddm import mask_phone, mask_id_card, mask_name, apply_ddm


class FakeProfile:
    def __init__(self):
        self.real_name = '张伟'
        self.phone = '13812345678'
        self.id_card = '110101199001010001'
        self.email = 'test@example.com'


def test_mask_phone_security_admin():
    assert mask_phone('13812345678', 'security_admin') == '13812345678'

def test_mask_phone_admin():
    assert mask_phone('13812345678', 'admin') == '138****5678'

def test_mask_phone_user():
    assert mask_phone('13812345678', 'user') == '138****5678'

def test_mask_phone_empty():
    assert mask_phone('', 'admin') == ''

def test_mask_id_card_security_admin():
    assert mask_id_card('110101199001010001', 'security_admin') == '110101199001010001'

def test_mask_id_card_admin():
    result = mask_id_card('110101199001010001', 'admin')
    assert result.startswith('1101')
    assert result.endswith('01')
    assert '**' in result

def test_mask_name_security_admin():
    assert mask_name('张伟', 'security_admin') == '张伟'

def test_mask_name_admin():
    assert mask_name('张伟', 'admin') == '张*'

def test_apply_ddm_enabled():
    p = FakeProfile()
    result = apply_ddm(p, 'admin', ddm_enabled=True)
    assert result['phone'] == '138****5678'
    assert result['real_name'] == '张*'

def test_apply_ddm_disabled():
    p = FakeProfile()
    result = apply_ddm(p, 'admin', ddm_enabled=False)
    assert result['phone'] == '13812345678'
    assert result['real_name'] == '张伟'
