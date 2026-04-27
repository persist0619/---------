import os
import io
import uuid
from datetime import datetime

import bcrypt
from flask import (Blueprint, render_template, request, redirect,
                   url_for, flash, send_file)
from flask_login import login_user, logout_user, login_required, current_user

from models import db, User, UserProfile, EncryptedFile, KMSKey, AuditLog, SystemConfig
from auth import role_required
from ddm import apply_ddm
from crypto import encrypt_file, decrypt_file
from kms import create_dek_raw, get_dek_from_key, rotate_all_deks, import_cmk, get_cmk_status
from audit import log_action

main = Blueprint('main', __name__)


# ── 辅助函数 ──────────────────────────────────────────────

def get_config_bool(key: str, default: bool = False) -> bool:
    """从 system_config 表读取布尔配置。"""
    cfg = SystemConfig.query.filter_by(key=key).first()
    if cfg is None:
        return default
    return cfg.value == 'true'


def set_config(key: str, value: bool):
    """写入 system_config 表。"""
    cfg = SystemConfig.query.filter_by(key=key).first()
    if cfg is None:
        cfg = SystemConfig(key=key)
        db.session.add(cfg)
    cfg.value = 'true' if value else 'false'
    cfg.updated_by = current_user.id
    cfg.updated_at = datetime.utcnow()
    db.session.commit()
