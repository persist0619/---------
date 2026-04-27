def mask_phone(phone: str, role: str) -> str:
    if not phone:
        return ''
    if role == 'security_admin':
        return phone
    return phone[:3] + '****' + phone[-4:]


def mask_id_card(id_card: str, role: str) -> str:
    if not id_card:
        return ''
    if role == 'security_admin':
        return id_card
    return id_card[:4] + '**********' + id_card[-2:]


def mask_name(name: str, role: str) -> str:
    if not name:
        return ''
    if role == 'security_admin':
        return name
    return name[0] + '*' * (len(name) - 1)


def apply_ddm(profile, role: str, ddm_enabled: bool) -> dict:
    if not ddm_enabled:
        return {
            'real_name': profile.real_name,
            'phone': profile.phone,
            'id_card': profile.id_card,
            'email': profile.email,
        }
    return {
        'real_name': mask_name(profile.real_name, role),
        'phone': mask_phone(profile.phone, role),
        'id_card': mask_id_card(profile.id_card, role),
        'email': profile.email,
    }
