# 云计算外包数据隐私保护演示平台 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 构建一个用于论文答辩的 Flask Web 平台，演示 DDM / AES-256 / RBAC+Audit / KMS 四种数据隐私保护技术的对比效果。

**Architecture:** 单 Flask 应用，按功能模块分文件（ddm.py / crypto.py / kms.py / audit.py），SQLAlchemy ORM + SQLite（预留 MySQL 切换），Blueprint 统一路由，Bootstrap 5 CDN + Jinja2 服务端渲染，所有角色逻辑在服务端处理。

**Tech Stack:** Flask 2.3+, Flask-SQLAlchemy 3.0+, Flask-Login 0.6+, pycryptodome 3.18+, bcrypt 4.0+, Bootstrap 5 (CDN), SQLite, pytest

---

## 文件结构总览

```
项目根目录/
├── app.py              # Flask 应用工厂 + 启动入口
├── config.py           # 配置（含 MySQL 切换占位）
├── models.py           # SQLAlchemy 模型（6张表）
├── auth.py             # role_required 装饰器
├── ddm.py              # 动态脱敏逻辑
├── crypto.py           # AES-256 加密/解密
├── kms.py              # CMK 内存管理 + DEK 操作
├── audit.py            # 审计日志记录
├── routes.py           # Blueprint：所有页面路由
├── init_db.py          # 数据库初始化脚本（含预置数据）
├── requirements.txt
├── uploads/            # 存放 .enc 密文文件（git ignore）
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── dashboard.html
│   ├── users.html
│   ├── files.html
│   ├── security.html
│   ├── audit.html
│   ├── config.html
│   └── demo_script.html
└── tests/
    ├── conftest.py
    ├── test_ddm.py
    ├── test_crypto.py
    └── test_kms.py
```

---

## Task 1: 项目结构 + 配置 + 依赖

**Files:**
- Create: `requirements.txt`
- Create: `config.py`
- Create: `uploads/.gitkeep`
- Create: `tests/__init__.py`

- [ ] **Step 1: 创建 requirements.txt**

```
Flask>=2.3
Flask-SQLAlchemy>=3.0
Flask-Login>=0.6
pycryptodome>=3.18
bcrypt>=4.0
pytest>=7.0
```

- [ ] **Step 2: 创建 config.py**

```python
import os

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-secret-key-for-demo-only')
    # 当前使用 SQLite（零配置，答辩直接用）
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        'DATABASE_URL', 'sqlite:///app.db'
    )
    # 切换 MySQL 只需替换上面那行为：
    # SQLALCHEMY_DATABASE_URI = "mysql+pymysql://user:pass@localhost/privacy_demo"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    UPLOAD_FOLDER = 'uploads'
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024
```

- [ ] **Step 3: 创建占位目录 + 空 tests 包**

```bash
mkdir -p uploads tests
touch uploads/.gitkeep tests/__init__.py
```

- [ ] **Step 4: 安装依赖**

```bash
pip install -r requirements.txt
```

Expected: 所有包安装成功，无 ERROR。

- [ ] **Step 5: Commit**

```bash
git init
git add requirements.txt config.py uploads/.gitkeep tests/__init__.py
git commit -m "chore: project setup with config and dependencies"
```

---

## Task 2: 数据库模型

**Files:**
- Create: `models.py`

- [ ] **Step 1: 创建 models.py**

```python
from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin

db = SQLAlchemy()


class User(UserMixin, db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='user')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    profile = db.relationship('UserProfile', backref='user', uselist=False)
    files = db.relationship('EncryptedFile', backref='uploader', foreign_keys='EncryptedFile.uploader_id')


class UserProfile(db.Model):
    __tablename__ = 'user_profiles'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    real_name = db.Column(db.String(50))
    phone = db.Column(db.String(20))
    id_card = db.Column(db.String(20))
    email = db.Column(db.String(100))


class KMSKey(db.Model):
    __tablename__ = 'kms_keys'
    id = db.Column(db.Integer, primary_key=True)
    key_alias = db.Column(db.String(100), nullable=False)
    encrypted_dek = db.Column(db.Text, nullable=False)
    key_status = db.Column(db.String(20), default='active')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    rotated_at = db.Column(db.DateTime)

    files = db.relationship('EncryptedFile', backref='dek_key')


class EncryptedFile(db.Model):
    __tablename__ = 'encrypted_files'
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(200), nullable=False)
    stored_path = db.Column(db.String(300), nullable=False)
    file_size = db.Column(db.Integer)
    uploader_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    dek_id = db.Column(db.Integer, db.ForeignKey('kms_keys.id'), nullable=False)
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)


class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    username_snapshot = db.Column(db.String(50))
    action = db.Column(db.String(50), nullable=False)
    target = db.Column(db.String(200))
    ip_address = db.Column(db.String(50))
    result = db.Column(db.String(20), default='SUCCESS')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    user = db.relationship('User', foreign_keys=[user_id])


class SystemConfig(db.Model):
    __tablename__ = 'system_config'
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(50), unique=True, nullable=False)
    value = db.Column(db.String(20), nullable=False, default='true')
    updated_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)
```

- [ ] **Step 2: 验证模型可导入**

```bash
python -c "from models import db, User, UserProfile, KMSKey, EncryptedFile, AuditLog, SystemConfig; print('OK')"
```

Expected: `OK`

- [ ] **Step 3: Commit**

```bash
git add models.py
git commit -m "feat: add SQLAlchemy models for all 6 tables"
```

---

## Task 3: DDM 模块 + 测试

**Files:**
- Create: `ddm.py`
- Create: `tests/test_ddm.py`

- [ ] **Step 1: 写失败测试**

`tests/test_ddm.py`:
```python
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
```

- [ ] **Step 2: 运行测试确认失败**

```bash
pytest tests/test_ddm.py -v
```

Expected: `ImportError: No module named 'ddm'`

- [ ] **Step 3: 实现 ddm.py**

```python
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
```

- [ ] **Step 4: 运行测试确认通过**

```bash
pytest tests/test_ddm.py -v
```

Expected: 全部 PASSED（10 tests）

- [ ] **Step 5: Commit**

```bash
git add ddm.py tests/test_ddm.py
git commit -m "feat: add DDM masking module with tests"
```

---

## Task 4: Crypto 模块 + 测试

**Files:**
- Create: `crypto.py`
- Create: `tests/test_crypto.py`

- [ ] **Step 1: 写失败测试**

`tests/test_crypto.py`:
```python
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
    # IV is random, so ciphertext differs each time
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
```

- [ ] **Step 2: 运行测试确认失败**

```bash
pytest tests/test_crypto.py -v
```

Expected: `ImportError: No module named 'crypto'`

- [ ] **Step 3: 实现 crypto.py**

```python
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
```

- [ ] **Step 4: 运行测试确认通过**

```bash
pytest tests/test_crypto.py -v
```

Expected: 全部 PASSED（6 tests）

- [ ] **Step 5: Commit**

```bash
git add crypto.py tests/test_crypto.py
git commit -m "feat: add AES-256 crypto module with tests"
```

---

## Task 5: KMS 模块 + 测试

**Files:**
- Create: `kms.py`
- Create: `tests/test_kms.py`

- [ ] **Step 1: 写失败测试**

`tests/test_kms.py`:
```python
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
```

- [ ] **Step 2: 运行测试确认失败**

```bash
pytest tests/test_kms.py -v
```

Expected: `ImportError: No module named 'kms'`

- [ ] **Step 3: 实现 kms.py**

```python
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


def create_dek_raw() -> tuple[str, bytes]:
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
```

- [ ] **Step 4: 运行测试确认通过**

```bash
pytest tests/test_kms.py -v
```

Expected: 全部 PASSED（7 tests）

- [ ] **Step 5: 运行全部测试**

```bash
pytest tests/ -v
```

Expected: 全部 PASSED（23 tests）

- [ ] **Step 6: Commit**

```bash
git add kms.py tests/test_kms.py
git commit -m "feat: add KMS module with in-memory CMK and DEK management"
```

---

## Task 6: Audit 模块 + Auth 装饰器

**Files:**
- Create: `audit.py`
- Create: `auth.py`

- [ ] **Step 1: 创建 audit.py**

```python
from datetime import datetime


def log_action(action: str, target: str = '', result: str = 'SUCCESS'):
    """记录关键操作到审计日志。在 Flask 请求上下文中调用。"""
    from flask import request
    from flask_login import current_user
    from models import db, AuditLog

    user_id = None
    username_snapshot = '未登录'
    if current_user and current_user.is_authenticated:
        user_id = current_user.id
        username_snapshot = current_user.username

    try:
        ip = request.remote_addr
    except RuntimeError:
        ip = '0.0.0.0'

    log = AuditLog(
        user_id=user_id,
        username_snapshot=username_snapshot,
        action=action,
        target=target,
        ip_address=ip,
        result=result,
        created_at=datetime.utcnow(),
    )
    db.session.add(log)
    db.session.commit()
```

- [ ] **Step 2: 创建 auth.py**

```python
from functools import wraps
from flask import redirect, url_for, flash
from flask_login import current_user
from audit import log_action


def role_required(*roles):
    """装饰器：限制路由只允许指定角色访问。"""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if not current_user.is_authenticated:
                return redirect(url_for('main.login'))
            if current_user.role not in roles:
                log_action(
                    'PERMISSION_DENIED',
                    f'尝试访问 {f.__name__}',
                    result='DENIED',
                )
                flash('权限不足，无法访问该页面', 'danger')
                return redirect(url_for('main.dashboard'))
            return f(*args, **kwargs)
        return decorated
    return decorator
```

- [ ] **Step 3: 验证可导入**

```bash
python -c "from audit import log_action; from auth import role_required; print('OK')"
```

Expected: `OK`

- [ ] **Step 4: Commit**

```bash
git add audit.py auth.py
git commit -m "feat: add audit logger and role_required decorator"
```

---

## Task 7: Flask 应用工厂

**Files:**
- Create: `app.py`

- [ ] **Step 1: 创建 app.py**

```python
import os
from flask import Flask
from flask_login import LoginManager
from models import db, User
from config import Config


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

    db.init_app(app)

    login_manager = LoginManager()
    login_manager.login_view = 'main.login'
    login_manager.login_message = '请先登录后访问该页面'
    login_manager.login_message_category = 'warning'
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    from routes import main as main_blueprint
    app.register_blueprint(main_blueprint)

    return app


app = create_app()

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
```

- [ ] **Step 2: 验证应用工厂可运行**

```bash
python -c "from app import create_app; a = create_app(); print('App created:', a.name)"
```

Expected: `App created: app`（若 routes.py 不存在会报错，下一步创建）

- [ ] **Step 3: Commit**

```bash
git add app.py
git commit -m "feat: add Flask app factory with login manager"
```

---

## Task 8: 路由骨架 + 辅助函数

**Files:**
- Create: `routes.py`（骨架，后续步骤逐步填充）

- [ ] **Step 1: 创建 routes.py 骨架**

```python
import os
import io
import uuid
from datetime import datetime, timedelta

import bcrypt
from flask import (Blueprint, render_template, request, redirect,
                   url_for, flash, send_file, jsonify)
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
```

- [ ] **Step 2: 验证骨架可导入**

```bash
python -c "from app import create_app; a = create_app(); print('Blueprint registered OK')"
```

Expected: `Blueprint registered OK`

- [ ] **Step 3: Commit**

```bash
git add routes.py
git commit -m "feat: add routes blueprint skeleton with helper functions"
```

---

## Task 9: 登录 / 登出路由 + 登录模板

**Files:**
- Modify: `routes.py`（追加路由）
- Create: `templates/base.html`
- Create: `templates/login.html`

- [ ] **Step 1: 在 routes.py 末尾追加登录/登出路由**

```python
# ── 认证路由 ─────────────────────────────────────────────

@main.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = User.query.filter_by(username=username).first()
        if user and bcrypt.checkpw(password.encode(), user.password_hash.encode()):
            login_user(user)
            log_action('LOGIN_SUCCESS', f'用户 {username} 登录成功')
            return redirect(url_for('main.dashboard'))
        log_action('LOGIN_FAIL', f'用户名 {username} 登录失败', result='DENIED')
        flash('用户名或密码错误', 'danger')
    return render_template('login.html')


@main.route('/logout')
@login_required
def logout():
    log_action('LOGOUT', f'用户 {current_user.username} 登出')
    logout_user()
    flash('已退出登录', 'info')
    return redirect(url_for('main.login'))
```

- [ ] **Step 2: 创建 templates/base.html**

```html
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{% block title %}隐私保护演示平台{% endblock %}</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
  <style>
    .naked-mode-banner { position: sticky; top: 0; z-index: 1050; }
    .role-badge-user { background: #0dcaf0; }
    .role-badge-admin { background: #ffc107; color: #000; }
    .role-badge-security_admin { background: #dc3545; }
    .cipher-text { font-family: monospace; font-size: 0.75rem; color: #6c757d; word-break: break-all; }
  </style>
</head>
<body>
{% if current_user.is_authenticated %}
  {% set naked = get_config_bool('naked_mode') %}
  {% if naked %}
  <div class="naked-mode-banner alert alert-danger text-center mb-0 rounded-0 fw-bold">
    ⚠️ 警告：当前处于裸奔模式，所有数据保护已关闭！演示风险场景中
  </div>
  {% endif %}

  <nav class="navbar navbar-expand-lg navbar-dark bg-dark">
    <div class="container-fluid">
      <a class="navbar-brand fw-bold" href="{{ url_for('main.dashboard') }}">🔒 隐私保护平台</a>
      <div class="navbar-nav ms-auto align-items-center gap-2">
        <a class="nav-link text-white" href="{{ url_for('main.users') }}">用户信息(DDM)</a>
        <a class="nav-link text-white" href="{{ url_for('main.files') }}">文件加密</a>
        {% if current_user.role == 'security_admin' %}
        <a class="nav-link text-white" href="{{ url_for('main.security') }}">安全中心</a>
        <a class="nav-link text-white" href="{{ url_for('main.audit') }}">审计日志</a>
        <a class="nav-link text-white" href="{{ url_for('main.config_page') }}">系统配置</a>
        <a class="nav-link text-warning fw-bold" href="{{ url_for('main.demo_script') }}">📋 演示剧本</a>
        {% endif %}
        <span class="badge 
          {% if current_user.role == 'security_admin' %}role-badge-security_admin
          {% elif current_user.role == 'admin' %}role-badge-admin
          {% else %}role-badge-user{% endif %}">
          {{ current_user.username }} ({{ current_user.role }})
        </span>
        <a class="btn btn-outline-light btn-sm" href="{{ url_for('main.logout') }}">退出</a>
      </div>
    </div>
  </nav>
{% endif %}

<div class="container mt-4">
  {% with messages = get_flashed_messages(with_categories=true) %}
    {% for category, msg in messages %}
    <div class="alert alert-{{ category }} alert-dismissible fade show">
      {{ msg }}<button type="button" class="btn-close" data-bs-dismiss="alert"></button>
    </div>
    {% endfor %}
  {% endwith %}
  {% block content %}{% endblock %}
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
```

- [ ] **Step 3: 在 app.py 的 create_app() 中注入 get_config_bool 到模板全局**

在 `app.py` 的 `create_app()` 函数中，`db.init_app(app)` 之后添加：

```python
    @app.context_processor
    def inject_helpers():
        from routes import get_config_bool
        return dict(get_config_bool=get_config_bool)
```

- [ ] **Step 4: 创建 templates/login.html**

```html
{% extends 'base.html' %}
{% block title %}登录 — 隐私保护演示平台{% endblock %}
{% block content %}
<div class="row justify-content-center">
  <div class="col-md-5">
    <div class="card shadow">
      <div class="card-header bg-dark text-white text-center fw-bold">
        🔐 登录演示系统
      </div>
      <div class="card-body">
        <form method="POST">
          <div class="mb-3">
            <label class="form-label">用户名</label>
            <input type="text" name="username" class="form-control" required autofocus>
          </div>
          <div class="mb-3">
            <label class="form-label">密码</label>
            <input type="password" name="password" class="form-control" required>
          </div>
          <button type="submit" class="btn btn-dark w-100">登录</button>
        </form>
      </div>
      <div class="card-footer text-muted small">
        <strong>演示账号（密码均为 demo123）：</strong><br>
        normal_user_01~08（普通用户）｜admin（普通管理员）｜sec_admin（安全管理员）
      </div>
    </div>
  </div>
</div>
{% endblock %}
```

- [ ] **Step 5: 运行应用测试登录页面**

```bash
python app.py
```

打开 `http://localhost:5000/login`，确认页面正常显示（此时数据库尚未初始化，无需登录成功）。

- [ ] **Step 6: Commit**

```bash
git add routes.py templates/base.html templates/login.html app.py
git commit -m "feat: add login/logout routes and base template"
```

---

## Task 10: Dashboard 路由 + 模板

**Files:**
- Modify: `routes.py`
- Create: `templates/dashboard.html`

- [ ] **Step 1: 在 routes.py 末尾追加 dashboard 路由**

```python
# ── 首页 ─────────────────────────────────────────────────

@main.route('/')
@login_required
def dashboard():
    stats = {}
    if current_user.role in ('admin', 'security_admin'):
        stats['user_count'] = User.query.count()
        stats['file_count'] = EncryptedFile.query.count()
    if current_user.role == 'security_admin':
        stats['audit_count'] = AuditLog.query.count()
        stats['key_count'] = KMSKey.query.filter_by(key_status='active').count()
    ddm_enabled = get_config_bool('ddm_enabled', True)
    naked_mode = get_config_bool('naked_mode', False)
    return render_template('dashboard.html', stats=stats,
                           ddm_enabled=ddm_enabled, naked_mode=naked_mode)
```

- [ ] **Step 2: 创建 templates/dashboard.html**

```html
{% extends 'base.html' %}
{% block title %}首页 — 隐私保护演示平台{% endblock %}
{% block content %}
<h2>欢迎，{{ current_user.username }}
  <span class="badge bg-secondary ms-2">{{ current_user.role }}</span>
</h2>

<div class="row mt-4">
  <!-- 当前状态 -->
  <div class="col-md-4">
    <div class="card border-0 shadow-sm">
      <div class="card-body">
        <h5 class="card-title">🛡️ 保护状态</h5>
        <table class="table table-sm">
          <tr>
            <td>动态脱敏 (DDM)</td>
            <td>
              {% if naked_mode %}
                <span class="badge bg-danger">裸奔模式</span>
              {% elif ddm_enabled %}
                <span class="badge bg-success">已开启</span>
              {% else %}
                <span class="badge bg-warning text-dark">已关闭</span>
              {% endif %}
            </td>
          </tr>
          <tr>
            <td>存储加密 (AES-256)</td>
            <td><span class="badge bg-success">始终开启</span></td>
          </tr>
          <tr>
            <td>主密钥 (CMK)</td>
            <td><span class="badge bg-success">内存中（不落盘）</span></td>
          </tr>
        </table>
      </div>
    </div>
  </div>

  <!-- 我的权限 -->
  <div class="col-md-4">
    <div class="card border-0 shadow-sm">
      <div class="card-body">
        <h5 class="card-title">🔑 我的权限</h5>
        <ul class="list-unstyled small">
          {% if current_user.role == 'security_admin' %}
          <li>✅ 查看所有用户明文数据</li>
          <li>✅ 查看/解密所有文件</li>
          <li>✅ 管理密钥（KMS）</li>
          <li>✅ 查看审计日志</li>
          <li>✅ 修改系统配置</li>
          {% elif current_user.role == 'admin' %}
          <li>✅ 查看所有用户（脱敏）</li>
          <li>✅ 上传文件</li>
          <li>❌ 查看用户明文</li>
          <li>❌ 审计日志/KMS/配置</li>
          {% else %}
          <li>✅ 查看自己的信息（脱敏）</li>
          <li>✅ 上传文件</li>
          <li>❌ 查看其他用户数据</li>
          {% endif %}
        </ul>
      </div>
    </div>
  </div>

  {% if current_user.role in ('admin', 'security_admin') %}
  <!-- 统计 -->
  <div class="col-md-4">
    <div class="card border-0 shadow-sm">
      <div class="card-body">
        <h5 class="card-title">📊 系统统计</h5>
        <ul class="list-unstyled">
          <li>用户总数：<strong>{{ stats.user_count }}</strong></li>
          <li>加密文件：<strong>{{ stats.file_count }}</strong></li>
          {% if current_user.role == 'security_admin' %}
          <li>审计记录：<strong>{{ stats.audit_count }}</strong></li>
          <li>活跃密钥：<strong>{{ stats.key_count }}</strong></li>
          {% endif %}
        </ul>
      </div>
    </div>
  </div>
  {% endif %}
</div>

{% if current_user.role == 'security_admin' %}
<div class="mt-4">
  <a href="{{ url_for('main.demo_script') }}" class="btn btn-warning btn-lg">
    📋 开始演示剧本
  </a>
</div>
{% endif %}
{% endblock %}
```

- [ ] **Step 3: Commit**

```bash
git add routes.py templates/dashboard.html
git commit -m "feat: add dashboard route and template with role-based views"
```

---

## Task 11: 用户信息页（DDM 演示）

**Files:**
- Modify: `routes.py`
- Create: `templates/users.html`

- [ ] **Step 1: 在 routes.py 末尾追加 users 路由**

```python
# ── 用户信息页（DDM 演示）────────────────────────────────

@main.route('/users')
@login_required
def users():
    ddm_enabled = get_config_bool('ddm_enabled', True)
    naked_mode = get_config_bool('naked_mode', False)
    effective_ddm = ddm_enabled and not naked_mode

    role = current_user.role
    if role == 'user':
        raw_profiles = UserProfile.query.filter_by(user_id=current_user.id).all()
    else:
        raw_profiles = (UserProfile.query
                        .join(User, UserProfile.user_id == User.id)
                        .all())

    profiles = []
    for p in raw_profiles:
        masked = apply_ddm(p, role, effective_ddm)
        masked['username'] = p.user.username
        masked['user_role'] = p.user.role
        masked['user_id'] = p.user_id
        profiles.append(masked)

    action = 'VIEW_MASKED' if effective_ddm else 'VIEW_PLAINTEXT'
    log_action(action, f'查看用户信息列表（共{len(profiles)}条）')

    return render_template('users.html',
                           profiles=profiles,
                           ddm_enabled=ddm_enabled,
                           naked_mode=naked_mode,
                           effective_ddm=effective_ddm)
```

- [ ] **Step 2: 创建 templates/users.html**

```html
{% extends 'base.html' %}
{% block title %}用户信息 — DDM 演示{% endblock %}
{% block content %}
<div class="d-flex justify-content-between align-items-center mb-3">
  <h2>👤 用户信息展示 <small class="text-muted fs-6">动态脱敏 (DDM) 演示</small></h2>
  <div>
    {% if effective_ddm %}
      <span class="badge bg-success fs-6">🛡️ DDM 已开启：数据脱敏中</span>
    {% elif naked_mode %}
      <span class="badge bg-danger fs-6">⚠️ 裸奔模式：明文暴露</span>
    {% else %}
      <span class="badge bg-warning text-dark fs-6">⚠️ DDM 已关闭：明文显示</span>
    {% endif %}
  </div>
</div>

<!-- 演示说明卡片 -->
<div class="alert alert-info small mb-3">
  <strong>演示说明：</strong>
  同一张表，<strong>安全管理员</strong>看到完整明文，<strong>普通管理员</strong>看到脱敏数据，<strong>普通用户</strong>只能看到自己的脱敏数据。
  当前角色：<strong>{{ current_user.role }}</strong>
</div>

<div class="table-responsive">
  <table class="table table-bordered table-hover align-middle">
    <thead class="table-dark">
      <tr>
        <th>用户名</th>
        <th>姓名</th>
        <th>手机号</th>
        <th>身份证号</th>
        <th>邮箱</th>
      </tr>
    </thead>
    <tbody>
      {% for p in profiles %}
      <tr>
        <td>{{ p.username }}
          {% if p.user_role == 'security_admin' %}
            <span class="badge bg-danger">安全管理员</span>
          {% elif p.user_role == 'admin' %}
            <span class="badge bg-warning text-dark">管理员</span>
          {% endif %}
        </td>
        <td>{{ p.real_name }}</td>
        <td>
          <code>{{ p.phone }}</code>
          {% if not effective_ddm and p.phone %}
            <span class="badge bg-danger ms-1">明文</span>
          {% endif %}
        </td>
        <td><code>{{ p.id_card }}</code></td>
        <td>{{ p.email }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</div>

{% if current_user.role == 'security_admin' %}
<div class="card mt-3 border-warning">
  <div class="card-body">
    <h6>🔬 对比演示</h6>
    <p class="small mb-2">切换 DDM 开关，在新窗口/无痕窗口用不同账号登录，对比同一数据的显示差异。</p>
    <a href="{{ url_for('main.config_page') }}" class="btn btn-sm btn-outline-warning">
      前往系统配置切换 DDM
    </a>
  </div>
</div>
{% endif %}
{% endblock %}
```

- [ ] **Step 3: Commit**

```bash
git add routes.py templates/users.html
git commit -m "feat: add users DDM demo page with role-based masking"
```

---

## Task 12: 文件管理页（加密演示）

**Files:**
- Modify: `routes.py`
- Create: `templates/files.html`

- [ ] **Step 1: 在 routes.py 末尾追加文件相关路由**

```python
# ── 文件管理（加密演示）──────────────────────────────────

@main.route('/files')
@login_required
def files():
    if current_user.role == 'security_admin':
        file_list = (EncryptedFile.query
                     .join(User, EncryptedFile.uploader_id == User.id)
                     .all())
    else:
        file_list = EncryptedFile.query.filter_by(
            uploader_id=current_user.id).all()
    return render_template('files.html', files=file_list)


@main.route('/files/upload', methods=['POST'])
@login_required
def upload_file():
    if 'file' not in request.files or request.files['file'].filename == '':
        flash('请选择要上传的文件', 'warning')
        return redirect(url_for('main.files'))

    file = request.files['file']
    file_data = file.read()
    original_name = file.filename

    # 创建 DEK，加密文件，写密文到磁盘
    encrypted_dek_str, dek = create_dek_raw()
    kms_key = KMSKey(
        key_alias=f'DEK-{original_name}-{datetime.utcnow().strftime("%Y%m%d%H%M%S")}',
        encrypted_dek=encrypted_dek_str,
    )
    db.session.add(kms_key)
    db.session.flush()

    encrypted_data = encrypt_file(file_data, dek)
    stored_name = str(uuid.uuid4()) + '.enc'
    stored_path = os.path.join('uploads', stored_name)
    with open(stored_path, 'wb') as f:
        f.write(encrypted_data)

    enc_file = EncryptedFile(
        filename=original_name,
        stored_path=stored_path,
        file_size=len(file_data),
        uploader_id=current_user.id,
        dek_id=kms_key.id,
    )
    db.session.add(enc_file)
    db.session.commit()

    log_action('UPLOAD_FILE', f'上传并加密文件: {original_name}')
    flash(f'文件 {original_name} 已加密上传（{len(file_data)} 字节明文 → 磁盘存密文）', 'success')
    return redirect(url_for('main.files'))


@main.route('/files/<int:file_id>/compare')
@login_required
@role_required('security_admin')
def file_compare(file_id):
    enc_file = EncryptedFile.query.get_or_404(file_id)
    with open(enc_file.stored_path, 'rb') as f:
        raw_bytes = f.read()

    dek = get_dek_from_key(enc_file.dek_key)
    decrypted_bytes = decrypt_file(raw_bytes, dek)

    # 磁盘密文：hex 编码，每行64字符
    hex_lines = [raw_bytes.hex()[i:i+64] for i in range(0, len(raw_bytes.hex()), 64)]

    # 解密内容：尝试 UTF-8 文本，否则显示 hex
    try:
        decrypted_text = decrypted_bytes.decode('utf-8')
        is_text = True
    except UnicodeDecodeError:
        decrypted_text = decrypted_bytes.hex()
        is_text = False

    log_action('VIEW_PLAINTEXT', f'查看文件密文/解密对比 ID:{file_id} 文件名:{enc_file.filename}')
    return render_template('file_compare.html',
                           enc_file=enc_file,
                           hex_lines=hex_lines,
                           decrypted_text=decrypted_text,
                           is_text=is_text,
                           raw_size=len(raw_bytes))


@main.route('/files/<int:file_id>/download')
@login_required
def file_download(file_id):
    enc_file = EncryptedFile.query.get_or_404(file_id)
    if current_user.role != 'security_admin' and enc_file.uploader_id != current_user.id:
        log_action('PERMISSION_DENIED', f'尝试下载文件 ID:{file_id}', result='DENIED')
        flash('权限不足', 'danger')
        return redirect(url_for('main.files'))

    with open(enc_file.stored_path, 'rb') as f:
        raw_bytes = f.read()
    dek = get_dek_from_key(enc_file.dek_key)
    file_data = decrypt_file(raw_bytes, dek)

    log_action('DOWNLOAD_FILE', f'解密下载文件: {enc_file.filename}')
    return send_file(
        io.BytesIO(file_data),
        download_name=enc_file.filename,
        as_attachment=True,
    )
```

- [ ] **Step 2: 创建 templates/files.html**

```html
{% extends 'base.html' %}
{% block title %}文件管理 — 加密存储演示{% endblock %}
{% block content %}
<h2>📁 文件管理 <small class="text-muted fs-6">AES-256 加密存储演示</small></h2>

<div class="alert alert-info small mt-2">
  <strong>演示说明：</strong>文件上传后立即在内存中加密，磁盘上只存密文（.enc 文件）。
  安全管理员可点击「密文/解密对比」直观查看加密效果。
</div>

<!-- 上传表单 -->
<div class="card mb-4">
  <div class="card-body">
    <h5>上传文件（将自动加密存储）</h5>
    <form method="POST" action="{{ url_for('main.upload_file') }}" enctype="multipart/form-data" class="d-flex gap-2 align-items-end">
      <input type="file" name="file" class="form-control" required style="max-width:300px">
      <button type="submit" class="btn btn-primary">🔒 加密上传</button>
    </form>
    <small class="text-muted">建议上传 .txt 文本文件以获得最佳演示效果</small>
  </div>
</div>

<!-- 文件列表 -->
<table class="table table-bordered align-middle">
  <thead class="table-dark">
    <tr>
      <th>文件名</th>
      <th>上传者</th>
      <th>原始大小</th>
      <th>上传时间</th>
      <th>磁盘存储</th>
      <th>操作</th>
    </tr>
  </thead>
  <tbody>
    {% for f in files %}
    <tr>
      <td>{{ f.filename }}</td>
      <td>{{ f.uploader.username }}</td>
      <td>{{ f.file_size }} B</td>
      <td>{{ f.uploaded_at.strftime('%Y-%m-%d %H:%M') }}</td>
      <td><span class="badge bg-secondary">{{ f.stored_path.split('/')[-1] }}</span></td>
      <td class="d-flex gap-1 flex-wrap">
        <a href="{{ url_for('main.file_download', file_id=f.id) }}" class="btn btn-sm btn-outline-primary">
          ⬇️ 下载解密
        </a>
        {% if current_user.role == 'security_admin' %}
        <a href="{{ url_for('main.file_compare', file_id=f.id) }}" class="btn btn-sm btn-danger">
          🔬 密文/解密对比
        </a>
        {% endif %}
      </td>
    </tr>
    {% endfor %}
  </tbody>
</table>
{% endblock %}
```

- [ ] **Step 3: 创建 templates/file_compare.html**

```html
{% extends 'base.html' %}
{% block title %}文件对比 — {{ enc_file.filename }}{% endblock %}
{% block content %}
<h2>🔬 文件加密对比演示</h2>
<p class="text-muted">文件：<strong>{{ enc_file.filename }}</strong>（{{ enc_file.file_size }} B 原始 → {{ raw_size }} B 密文）</p>

<div class="row">
  <!-- 左：磁盘密文 -->
  <div class="col-md-6">
    <div class="card border-danger">
      <div class="card-header bg-danger text-white fw-bold">
        💾 磁盘上存储的密文（AES-256 加密）
        <small class="d-block fw-normal">路径：{{ enc_file.stored_path }}</small>
      </div>
      <div class="card-body p-0">
        <pre class="cipher-text p-3 mb-0" style="max-height:500px; overflow-y:auto; background:#1e1e1e; color:#00ff41;">{% for line in hex_lines %}{{ line }}
{% endfor %}</pre>
      </div>
      <div class="card-footer text-danger small">
        ⚠️ 即使直接拿走磁盘文件，看到的就是这些乱码，无法还原内容
      </div>
    </div>
  </div>

  <!-- 右：解密内容 -->
  <div class="col-md-6">
    <div class="card border-success">
      <div class="card-header bg-success text-white fw-bold">
        ✅ 解密后的正常内容（内存中解密，不落盘）
        {% if not is_text %}
        <small class="d-block fw-normal">（二进制文件，以 hex 显示）</small>
        {% endif %}
      </div>
      <div class="card-body p-0">
        <pre class="p-3 mb-0" style="max-height:500px; overflow-y:auto; background:#f8fff8;">{{ decrypted_text }}</pre>
      </div>
      <div class="card-footer text-success small">
        ✅ 持有正确密钥才能看到这些内容——密钥存在内存中，云厂商无法获取
      </div>
    </div>
  </div>
</div>

<a href="{{ url_for('main.files') }}" class="btn btn-secondary mt-3">← 返回文件列表</a>
{% endblock %}
```

- [ ] **Step 4: Commit**

```bash
git add routes.py templates/files.html templates/file_compare.html
git commit -m "feat: add file encryption demo with ciphertext/decrypted split view"
```

---

## Task 13: 安全中心（KMS 演示）

**Files:**
- Modify: `routes.py`
- Create: `templates/security.html`

- [ ] **Step 1: 在 routes.py 末尾追加安全中心路由**

```python
# ── 安全中心（KMS 演示）──────────────────────────────────

from flask import current_app

@main.route('/security')
@login_required
@role_required('security_admin')
def security():
    keys = KMSKey.query.order_by(KMSKey.created_at.desc()).all()
    cmk_status = get_cmk_status()
    # 统计每个 DEK 加密的文件数
    key_file_counts = {}
    for k in keys:
        key_file_counts[k.id] = EncryptedFile.query.filter_by(dek_id=k.id).count()
    return render_template('security.html',
                           keys=keys,
                           cmk_status=cmk_status,
                           key_file_counts=key_file_counts)


@main.route('/security/rotate', methods=['POST'])
@login_required
@role_required('security_admin')
def security_rotate():
    rotate_all_deks(current_app._get_current_object())
    log_action('KEY_ROTATE', '触发全量 CMK 轮转，所有 DEK 已重新加密')
    flash('密钥轮转成功！新 CMK 已生成，所有 DEK 已用新 CMK 重新加密。', 'success')
    return redirect(url_for('main.security'))


@main.route('/security/import', methods=['POST'])
@login_required
@role_required('security_admin')
def security_import_cmk():
    hex_key = request.form.get('hex_key', '').strip()
    try:
        import_cmk(hex_key)
        log_action('KEY_GENERATE', f'导入自定义 CMK（BYOK 模式）')
        flash('自定义主密钥导入成功（BYOK 模式）', 'success')
    except ValueError as e:
        flash(f'导入失败：{e}', 'danger')
    return redirect(url_for('main.security'))


@main.route('/security/keys/<int:key_id>/disable', methods=['POST'])
@login_required
@role_required('security_admin')
def security_disable_key(key_id):
    key = KMSKey.query.get_or_404(key_id)
    key.key_status = 'disabled'
    db.session.commit()
    log_action('KEY_ROTATE', f'禁用 DEK ID:{key_id} alias:{key.key_alias}')
    flash(f'密钥 {key.key_alias} 已禁用', 'warning')
    return redirect(url_for('main.security'))
```

- [ ] **Step 2: 创建 templates/security.html**

```html
{% extends 'base.html' %}
{% block title %}安全中心 — KMS 密钥管理{% endblock %}
{% block content %}
<h2>🔐 安全中心 <small class="text-muted fs-6">KMS 密钥管理演示</small></h2>

<!-- CMK 状态 -->
<div class="card mb-4 border-primary">
  <div class="card-header bg-primary text-white fw-bold">主密钥 (CMK) 状态</div>
  <div class="card-body">
    <div class="row align-items-center">
      <div class="col-md-6">
        <table class="table table-sm mb-0">
          <tr>
            <td>状态</td>
            <td>
              {% if cmk_status.active %}
                <span class="badge bg-success">● 活跃</span>
              {% else %}
                <span class="badge bg-danger">● 未初始化</span>
              {% endif %}
            </td>
          </tr>
          <tr>
            <td>存储位置</td>
            <td><span class="badge bg-info text-dark">内存中（进程变量）</span></td>
          </tr>
          <tr>
            <td>是否落盘</td>
            <td>
              {% if cmk_status.on_disk %}
                <span class="badge bg-danger">是（危险！）</span>
              {% else %}
                <span class="badge bg-success">否（安全）</span>
              {% endif %}
            </td>
          </tr>
        </table>
      </div>
      <div class="col-md-6">
        <div class="alert alert-warning small mb-0">
          <strong>核心安全原则：</strong>
          主密钥(CMK)明文永不落盘，仅存于进程内存。数据密钥(DEK)以 CMK 加密后存数据库。
          "云上加密，本地密钥"——即使云厂商导出数据库，也无法解密文件。
        </div>
      </div>
    </div>
    <!-- 操作按钮 -->
    <div class="mt-3 d-flex gap-2 flex-wrap">
      <form method="POST" action="{{ url_for('main.security_rotate') }}"
            onsubmit="return confirm('轮转将生成新 CMK 并重新加密所有 DEK，继续？')">
        <button type="submit" class="btn btn-warning">🔄 全量密钥轮转</button>
      </form>
      <button class="btn btn-outline-secondary" data-bs-toggle="collapse" data-bs-target="#byok-panel">
        🔑 导入自定义密钥 (BYOK)
      </button>
    </div>
    <div id="byok-panel" class="collapse mt-3">
      <form method="POST" action="{{ url_for('main.security_import_cmk') }}" class="d-flex gap-2">
        <input type="text" name="hex_key" class="form-control font-monospace"
               placeholder="输入 64 位十六进制字符串（256-bit AES 密钥）" maxlength="64">
        <button type="submit" class="btn btn-danger btn-sm">导入</button>
      </form>
      <small class="text-muted">BYOK 模式：自带密钥，确保云厂商也无法触碰你的明文密钥</small>
    </div>
  </div>
</div>

<!-- DEK 列表 -->
<div class="card">
  <div class="card-header fw-bold">数据密钥 (DEK) 列表</div>
  <div class="card-body p-0">
    <table class="table table-bordered mb-0 align-middle">
      <thead class="table-secondary">
        <tr>
          <th>ID</th>
          <th>别名</th>
          <th>状态</th>
          <th>加密文件数</th>
          <th>创建时间</th>
          <th>轮转时间</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        {% for k in keys %}
        <tr>
          <td>{{ k.id }}</td>
          <td><code>{{ k.key_alias }}</code></td>
          <td>
            {% if k.key_status == 'active' %}
              <span class="badge bg-success">active</span>
            {% elif k.key_status == 'rotated' %}
              <span class="badge bg-warning text-dark">rotated</span>
            {% else %}
              <span class="badge bg-secondary">disabled</span>
            {% endif %}
          </td>
          <td>{{ key_file_counts[k.id] }}</td>
          <td>{{ k.created_at.strftime('%Y-%m-%d %H:%M') }}</td>
          <td>{{ k.rotated_at.strftime('%Y-%m-%d %H:%M') if k.rotated_at else '—' }}</td>
          <td>
            {% if k.key_status == 'active' %}
            <form method="POST" action="{{ url_for('main.security_disable_key', key_id=k.id) }}"
                  class="d-inline" onsubmit="return confirm('禁用后关联文件将无法解密，确认？')">
              <button class="btn btn-sm btn-outline-danger">禁用</button>
            </form>
            {% endif %}
          </td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
</div>
{% endblock %}
```

- [ ] **Step 3: Commit**

```bash
git add routes.py templates/security.html
git commit -m "feat: add KMS security center with key rotation and BYOK"
```

---

## Task 14: 审计日志页

**Files:**
- Modify: `routes.py`
- Create: `templates/audit.html`

- [ ] **Step 1: 在 routes.py 末尾追加审计日志路由**

```python
# ── 审计日志 ──────────────────────────────────────────────

@main.route('/audit')
@login_required
@role_required('security_admin')
def audit():
    query = AuditLog.query

    filter_user = request.args.get('user', '').strip()
    filter_action = request.args.get('action', '').strip()
    filter_result = request.args.get('result', '').strip()

    if filter_user:
        query = query.filter(AuditLog.username_snapshot.like(f'%{filter_user}%'))
    if filter_action:
        query = query.filter(AuditLog.action == filter_action)
    if filter_result:
        query = query.filter(AuditLog.result == filter_result)

    logs = query.order_by(AuditLog.created_at.desc()).limit(200).all()
    action_types = db.session.query(AuditLog.action).distinct().all()
    action_types = [a[0] for a in action_types]

    return render_template('audit.html', logs=logs,
                           action_types=action_types,
                           filter_user=filter_user,
                           filter_action=filter_action,
                           filter_result=filter_result)
```

- [ ] **Step 2: 创建 templates/audit.html**

```html
{% extends 'base.html' %}
{% block title %}审计日志{% endblock %}
{% block content %}
<h2>📋 审计日志 <small class="text-muted fs-6">操作记录追踪</small></h2>

<!-- 筛选表单 -->
<form method="GET" class="row g-2 mb-3">
  <div class="col-auto">
    <input type="text" name="user" class="form-control" placeholder="按用户名筛选" value="{{ filter_user }}">
  </div>
  <div class="col-auto">
    <select name="action" class="form-select">
      <option value="">全部操作类型</option>
      {% for a in action_types %}
      <option value="{{ a }}" {% if filter_action == a %}selected{% endif %}>{{ a }}</option>
      {% endfor %}
    </select>
  </div>
  <div class="col-auto">
    <select name="result" class="form-select">
      <option value="">全部结果</option>
      <option value="SUCCESS" {% if filter_result == 'SUCCESS' %}selected{% endif %}>SUCCESS</option>
      <option value="DENIED" {% if filter_result == 'DENIED' %}selected{% endif %}>DENIED</option>
    </select>
  </div>
  <div class="col-auto">
    <button type="submit" class="btn btn-primary">筛选</button>
    <a href="{{ url_for('main.audit') }}" class="btn btn-outline-secondary">重置</a>
  </div>
</form>

<p class="text-muted small">显示最近 200 条，共 {{ logs|length }} 条</p>

<table class="table table-sm table-bordered align-middle">
  <thead class="table-dark">
    <tr>
      <th>时间</th>
      <th>用户</th>
      <th>操作</th>
      <th>对象</th>
      <th>IP</th>
      <th>结果</th>
    </tr>
  </thead>
  <tbody>
    {% for log in logs %}
    <tr class="{% if log.result == 'DENIED' %}table-danger{% elif log.action == 'VIEW_PLAINTEXT' %}table-warning{% endif %}">
      <td class="text-nowrap small">{{ log.created_at.strftime('%m-%d %H:%M:%S') }}</td>
      <td>{{ log.username_snapshot }}</td>
      <td><code class="small">{{ log.action }}</code></td>
      <td class="small">{{ log.target }}</td>
      <td class="small text-muted">{{ log.ip_address }}</td>
      <td>
        {% if log.result == 'DENIED' %}
          <span class="badge bg-danger">DENIED</span>
        {% else %}
          <span class="badge bg-success">SUCCESS</span>
        {% endif %}
      </td>
    </tr>
    {% endfor %}
  </tbody>
</table>
{% endblock %}
```

- [ ] **Step 3: Commit**

```bash
git add routes.py templates/audit.html
git commit -m "feat: add audit log page with filtering and highlight"
```

---

## Task 15: 系统配置页

**Files:**
- Modify: `routes.py`
- Create: `templates/config.html`

- [ ] **Step 1: 在 routes.py 末尾追加配置路由**

```python
# ── 系统配置 ──────────────────────────────────────────────

@main.route('/config', methods=['GET', 'POST'])
@login_required
@role_required('security_admin')
def config_page():
    if request.method == 'POST':
        ddm_val = request.form.get('ddm_enabled') == 'on'
        naked_val = request.form.get('naked_mode') == 'on'
        set_config('ddm_enabled', ddm_val)
        set_config('naked_mode', naked_val)
        log_action('CONFIG_CHANGE',
                   f'DDM={ddm_val}, 裸奔模式={naked_val}')
        flash('配置已保存', 'success')
        return redirect(url_for('main.config_page'))

    ddm_enabled = get_config_bool('ddm_enabled', True)
    naked_mode = get_config_bool('naked_mode', False)
    return render_template('config.html',
                           ddm_enabled=ddm_enabled,
                           naked_mode=naked_mode)
```

- [ ] **Step 2: 创建 templates/config.html**

```html
{% extends 'base.html' %}
{% block title %}系统配置{% endblock %}
{% block content %}
<h2>⚙️ 系统配置 <small class="text-muted fs-6">演示开关控制</small></h2>

<div class="card">
  <div class="card-body">
    <form method="POST">
      <h5 class="mb-3">隐私保护开关</h5>
      <div class="mb-3 form-check form-switch">
        <input class="form-check-input" type="checkbox" name="ddm_enabled" id="ddm_switch"
               {% if ddm_enabled %}checked{% endif %}>
        <label class="form-check-label fw-bold" for="ddm_switch">
          动态脱敏 (DDM)
          <span class="badge {% if ddm_enabled %}bg-success{% else %}bg-warning text-dark{% endif %} ms-2">
            {% if ddm_enabled %}已开启{% else %}已关闭{% endif %}
          </span>
        </label>
        <div class="text-muted small">关闭后，所有用户均可看到敏感数据明文（演示风险）</div>
      </div>

      <div class="mb-4 form-check form-switch">
        <input class="form-check-input" type="checkbox" name="naked_mode" id="naked_switch"
               {% if naked_mode %}checked{% endif %}>
        <label class="form-check-label fw-bold text-danger" for="naked_switch">
          裸奔模式（关闭所有保护）
          <span class="badge {% if naked_mode %}bg-danger{% else %}bg-secondary{% endif %} ms-2">
            {% if naked_mode %}已开启{% else %}已关闭{% endif %}
          </span>
        </label>
        <div class="text-muted small">开启后，无论 DDM 开关状态，所有角色看到明文。顶部显示红色警告横幅。</div>
      </div>

      <button type="submit" class="btn btn-primary">保存配置</button>
    </form>
  </div>
</div>

<div class="card mt-4 border-info">
  <div class="card-body">
    <h6>📖 演示剧本快速跳转</h6>
    <p class="small">在答辩中，依次执行以下操作来展示保护效果对比：</p>
    <ol class="small">
      <li>开启裸奔模式 → 前往用户信息页，展示明文泄露风险</li>
      <li>关闭裸奔模式，开启 DDM → 同一页面，数据变脱敏</li>
      <li>前往文件管理，演示密文/解密对比</li>
      <li>前往审计日志，展示所有操作记录</li>
    </ol>
    <a href="{{ url_for('main.demo_script') }}" class="btn btn-sm btn-warning">打开演示剧本向导</a>
  </div>
</div>
{% endblock %}
```

- [ ] **Step 3: Commit**

```bash
git add routes.py templates/config.html
git commit -m "feat: add system config page with DDM and naked mode toggles"
```

---

## Task 16: 演示剧本页

**Files:**
- Modify: `routes.py`
- Create: `templates/demo_script.html`

- [ ] **Step 1: 在 routes.py 末尾追加演示剧本路由**

```python
# ── 演示剧本 ──────────────────────────────────────────────

@main.route('/demo')
@login_required
@role_required('security_admin')
def demo_script():
    ddm_enabled = get_config_bool('ddm_enabled', True)
    naked_mode = get_config_bool('naked_mode', False)
    file_count = EncryptedFile.query.count()
    audit_count = AuditLog.query.count()
    key_count = KMSKey.query.filter_by(key_status='active').count()
    return render_template('demo_script.html',
                           ddm_enabled=ddm_enabled,
                           naked_mode=naked_mode,
                           file_count=file_count,
                           audit_count=audit_count,
                           key_count=key_count)


@main.route('/demo/reset', methods=['POST'])
@login_required
@role_required('security_admin')
def demo_reset():
    """一键重置到安全状态（开启所有保护，关闭裸奔）"""
    set_config('ddm_enabled', True)
    set_config('naked_mode', False)
    log_action('CONFIG_CHANGE', '演示剧本：重置到安全保护状态')
    flash('已重置：DDM 已开启，裸奔模式已关闭', 'success')
    return redirect(url_for('main.demo_script'))


@main.route('/demo/naked', methods=['POST'])
@login_required
@role_required('security_admin')
def demo_naked():
    """一键切换到裸奔模式"""
    set_config('naked_mode', True)
    log_action('CONFIG_CHANGE', '演示剧本：开启裸奔模式')
    flash('已开启裸奔模式，顶部将显示警告横幅', 'warning')
    return redirect(url_for('main.demo_script'))
```

- [ ] **Step 2: 创建 templates/demo_script.html**

```html
{% extends 'base.html' %}
{% block title %}演示剧本{% endblock %}
{% block content %}
<h2>📋 演示剧本 <small class="text-muted fs-6">论文答辩引导流程</small></h2>

<!-- 当前状态总览 -->
<div class="row mb-4">
  <div class="col">
    <div class="card bg-dark text-white">
      <div class="card-body d-flex gap-4 flex-wrap">
        <div>DDM：<span class="badge {% if naked_mode %}bg-danger{% elif ddm_enabled %}bg-success{% else %}bg-warning text-dark{% endif %}">
          {% if naked_mode %}裸奔{% elif ddm_enabled %}已开启{% else %}已关闭{% endif %}
        </span></div>
        <div>加密文件：<span class="badge bg-info text-dark">{{ file_count }} 个</span></div>
        <div>审计记录：<span class="badge bg-info text-dark">{{ audit_count }} 条</span></div>
        <div>活跃密钥：<span class="badge bg-info text-dark">{{ key_count }} 个</span></div>
      </div>
    </div>
  </div>
</div>

<!-- 快捷操作 -->
<div class="d-flex gap-2 mb-4">
  <form method="POST" action="{{ url_for('main.demo_naked') }}">
    <button class="btn btn-danger">⚠️ 切换到裸奔模式</button>
  </form>
  <form method="POST" action="{{ url_for('main.demo_reset') }}">
    <button class="btn btn-success">🛡️ 恢复安全保护</button>
  </form>
</div>

<!-- 演示步骤 -->
<div class="accordion" id="demoAccordion">

  <div class="accordion-item border-danger">
    <h2 class="accordion-header">
      <button class="accordion-button bg-danger text-white" type="button" data-bs-toggle="collapse" data-bs-target="#step1">
        步骤 1：裸奔模式 — 展示无保护的风险
      </button>
    </h2>
    <div id="step1" class="accordion-collapse collapse show">
      <div class="accordion-body">
        <ol>
          <li>点击上方「切换到裸奔模式」按钮</li>
          <li>前往 <a href="{{ url_for('main.users') }}" target="_blank">用户信息页</a>（建议在新标签打开）</li>
          <li>可以看到所有用户的手机号、身份证号完整明文</li>
          <li><strong>讲解要点：</strong>"这就是数据库泄露或内部人员越权时的场景——任何人都能看到敏感数据"</li>
        </ol>
      </div>
    </div>
  </div>

  <div class="accordion-item border-success">
    <h2 class="accordion-header">
      <button class="accordion-button collapsed bg-success text-white" type="button" data-bs-toggle="collapse" data-bs-target="#step2">
        步骤 2：开启 DDM — 展示动态脱敏效果
      </button>
    </h2>
    <div id="step2" class="accordion-collapse collapse">
      <div class="accordion-body">
        <ol>
          <li>点击「恢复安全保护」按钮（开启 DDM，关闭裸奔）</li>
          <li>刷新 <a href="{{ url_for('main.users') }}" target="_blank">用户信息页</a></li>
          <li>普通管理员视角：手机号变为 138****5678，身份证变为 1101**********01</li>
          <li>安全管理员视角：仍可看到明文（权限差异演示）</li>
          <li><strong>讲解要点：</strong>"相同数据库，不同角色看到不同数据——DDM 实现了数据可用不可见"</li>
        </ol>
      </div>
    </div>
  </div>

  <div class="accordion-item border-primary">
    <h2 class="accordion-header">
      <button class="accordion-button collapsed bg-primary text-white" type="button" data-bs-toggle="collapse" data-bs-target="#step3">
        步骤 3：文件加密 — 展示 AES-256 存储加密
      </button>
    </h2>
    <div id="step3" class="accordion-collapse collapse">
      <div class="accordion-body">
        <ol>
          <li>前往 <a href="{{ url_for('main.files') }}" target="_blank">文件管理页</a></li>
          <li>上传一个 .txt 文本文件</li>
          <li>点击「密文/解密对比」按钮</li>
          <li>左侧：磁盘上的乱码密文；右侧：解密后的正常内容</li>
          <li><strong>讲解要点：</strong>"即使云厂商直接导出磁盘，拿到的也是乱码——防拖库攻击"</li>
        </ol>
      </div>
    </div>
  </div>

  <div class="accordion-item border-warning">
    <h2 class="accordion-header">
      <button class="accordion-button collapsed" type="button" data-bs-toggle="collapse" data-bs-target="#step4">
        步骤 4：审计追踪 — 展示操作记录
      </button>
    </h2>
    <div id="step4" class="accordion-collapse collapse">
      <div class="accordion-body">
        <ol>
          <li>前往 <a href="{{ url_for('main.audit') }}" target="_blank">审计日志页</a></li>
          <li>展示刚才所有操作的完整记录（登录、查看、上传、配置变更）</li>
          <li>筛选 result=DENIED，展示权限拦截记录</li>
          <li>筛选 action=VIEW_PLAINTEXT，展示明文访问高亮（黄色行）</li>
          <li><strong>讲解要点：</strong>"谁、在什么时候、看了什么、结果如何——完整审计追踪"</li>
        </ol>
      </div>
    </div>
  </div>

  <div class="accordion-item border-dark">
    <h2 class="accordion-header">
      <button class="accordion-button collapsed bg-dark text-white" type="button" data-bs-toggle="collapse" data-bs-target="#step5">
        步骤 5：密钥管理 — 展示 KMS 与密钥轮转
      </button>
    </h2>
    <div id="step5" class="accordion-collapse collapse">
      <div class="accordion-body">
        <ol>
          <li>前往 <a href="{{ url_for('main.security') }}" target="_blank">安全中心</a></li>
          <li>展示 CMK 状态：活跃、存于内存、不落盘</li>
          <li>展示 DEK 列表：每个文件有独立的加密密钥</li>
          <li>点击「全量密钥轮转」，观察 DEK 状态变为 rotated，新 DEK 生成</li>
          <li>演示 BYOK：输入自定义 64 位十六进制密钥导入</li>
          <li><strong>讲解要点：</strong>"两层密钥体系——CMK 不落盘，DEK 加密存储。即使拿走数据库，没有内存中的 CMK 也无法解密"</li>
        </ol>
      </div>
    </div>
  </div>

</div>
{% endblock %}
```

- [ ] **Step 3: Commit**

```bash
git add routes.py templates/demo_script.html
git commit -m "feat: add demo script page with 5-step guided presentation"
```

---

## Task 17: 数据库初始化脚本

**Files:**
- Create: `init_db.py`

- [ ] **Step 1: 创建 init_db.py**

```python
"""
运行方式：python init_db.py
效果：重置数据库，创建 10 个预置账号 + 敏感信息 + 1 个演示加密文件
"""
import os
import uuid
import bcrypt
from app import create_app
from models import db, User, UserProfile, KMSKey, EncryptedFile, SystemConfig
from crypto import encrypt_file
from kms import create_dek_raw, get_or_create_cmk

USERS_DATA = [
    # (username, role, real_name, phone, id_card, email)
    ('normal_user_01', 'user',           '张伟',   '13812345678', '110101199001010001', 'zhangwei@demo.com'),
    ('normal_user_02', 'user',           '李娜',   '13987654321', '310101199203150002', 'lina@demo.com'),
    ('normal_user_03', 'user',           '王芳',   '15012345678', '440101199506200003', 'wangfang@demo.com'),
    ('normal_user_04', 'user',           '刘洋',   '13611112222', '330101198811110004', 'liuyang@demo.com'),
    ('normal_user_05', 'user',           '陈秀英', '17788889999', '210101200001010005', 'chenxy@demo.com'),
    ('normal_user_06', 'user',           '赵雷',   '13344445555', '130101197505050006', 'zhaolei@demo.com'),
    ('normal_user_07', 'user',           '周婷',   '15566667777', '610101199812120007', 'zhouting@demo.com'),
    ('normal_user_08', 'user',           '吴刚',   '18899990000', '510101200107070008', 'wugang@demo.com'),
    ('admin',          'admin',          '张管理', '13900000001', '110101198001010009', 'admin@demo.com'),
    ('sec_admin',      'security_admin', '李安全', '13900000002', '110101198001010010', 'secadmin@demo.com'),
]

DEMO_FILE_CONTENT = """=== 演示文件：云计算外包数据隐私保护演示 ===

本文件包含模拟敏感业务数据，用于演示 AES-256 加密存储效果。

公司名称：新神互联科技有限公司
密级：内部机密
数据类型：2024年度客户营收报告

客户数据：
  客户A（北京）：年收益 120 万元，合同编号 BJ-2024-001
  客户B（上海）：年收益  85 万元，合同编号 SH-2024-002
  客户C（广州）：年收益 200 万元，合同编号 GZ-2024-003
  客户D（深圳）：年收益 156 万元，合同编号 SZ-2024-004

联系人信息：
  张经理：138-8888-0001，zhang@clienta.com
  李总监：139-9999-0002，li@clientb.com

================================================
如果您能正常阅读这段文字，说明解密成功！
如果磁盘上存储的是乱码，说明加密已生效。
================================================
""".encode('utf-8')


def init():
    app = create_app()

    # 确保 CMK 已初始化（在 app context 外先触发一次，写入内存）
    get_or_create_cmk()

    with app.app_context():
        db.drop_all()
        db.create_all()

        password_hash = bcrypt.hashpw(b'demo123', bcrypt.gensalt()).decode()

        created_users = {}
        for username, role, real_name, phone, id_card, email in USERS_DATA:
            user = User(username=username, password_hash=password_hash, role=role)
            db.session.add(user)
            db.session.flush()

            profile = UserProfile(
                user_id=user.id,
                real_name=real_name,
                phone=phone,
                id_card=id_card,
                email=email,
            )
            db.session.add(profile)
            created_users[username] = user

        # 系统配置默认值
        configs = [
            SystemConfig(key='ddm_enabled', value='true'),
            SystemConfig(key='naked_mode',  value='false'),
        ]
        for c in configs:
            db.session.add(c)

        db.session.flush()

        # 预置演示加密文件
        os.makedirs('uploads', exist_ok=True)
        encrypted_dek_str, dek = create_dek_raw()
        kms_key = KMSKey(
            key_alias='DEK-演示报告.txt-初始化',
            encrypted_dek=encrypted_dek_str,
        )
        db.session.add(kms_key)
        db.session.flush()

        encrypted_data = encrypt_file(DEMO_FILE_CONTENT, dek)
        stored_name = str(uuid.uuid4()) + '.enc'
        stored_path = os.path.join('uploads', stored_name)
        with open(stored_path, 'wb') as f:
            f.write(encrypted_data)

        sec_admin = created_users['sec_admin']
        enc_file = EncryptedFile(
            filename='演示报告.txt',
            stored_path=stored_path,
            file_size=len(DEMO_FILE_CONTENT),
            uploader_id=sec_admin.id,
            dek_id=kms_key.id,
        )
        db.session.add(enc_file)
        db.session.commit()

        print("=" * 50)
        print("数据库初始化成功！")
        print("=" * 50)
        print("预置账号（密码均为 demo123）：")
        for username, role, *_ in USERS_DATA:
            print(f"  {username:<20} ({role})")
        print()
        print("预置演示文件：演示报告.txt（已加密）")
        print(f"启动应用：python app.py")
        print(f"访问地址：http://localhost:5000")


if __name__ == '__main__':
    init()
```

- [ ] **Step 2: 运行初始化脚本**

```bash
python init_db.py
```

Expected 输出：
```
==================================================
数据库初始化成功！
==================================================
预置账号（密码均为 demo123）：
  normal_user_01       (user)
  ...
  sec_admin            (security_admin)

预置演示文件：演示报告.txt（已加密）
启动应用：python app.py
访问地址：http://localhost:5000
```

- [ ] **Step 3: 启动应用并验证登录**

```bash
python app.py
```

打开 `http://localhost:5000/login`，用 `sec_admin / demo123` 登录，确认：
- 首页显示统计数据（用户数10、文件数1）
- 导航栏出现所有菜单项

- [ ] **Step 4: Commit**

```bash
git add init_db.py
git commit -m "feat: add init_db script with 10 preset accounts and demo file"
```

---

## Task 18: 端到端冒烟测试

**Files:**
- Create: `tests/test_smoke.py`

- [ ] **Step 1: 创建冒烟测试**

`tests/test_smoke.py`:
```python
import pytest
import os
import tempfile
from app import create_app
from models import db, User, SystemConfig
import bcrypt


@pytest.fixture
def app():
    app = create_app()
    app.config['TESTING'] = True
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    app.config['UPLOAD_FOLDER'] = tempfile.mkdtemp()
    app.config['WTF_CSRF_ENABLED'] = False

    with app.app_context():
        db.create_all()
        # 创建测试账号
        pw = bcrypt.hashpw(b'test123', bcrypt.gensalt()).decode()
        for username, role in [('u', 'user'), ('a', 'admin'), ('s', 'security_admin')]:
            db.session.add(User(username=username, password_hash=pw, role=role))
        db.session.add(SystemConfig(key='ddm_enabled', value='true'))
        db.session.add(SystemConfig(key='naked_mode', value='false'))
        db.session.commit()
        yield app


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, username, password='test123'):
    return client.post('/login', data={'username': username, 'password': password},
                       follow_redirects=True)


def test_login_success(client):
    resp = login(client, 'u')
    assert resp.status_code == 200


def test_login_fail(client):
    resp = client.post('/login', data={'username': 'u', 'password': 'wrong'},
                       follow_redirects=True)
    assert '用户名或密码错误' in resp.data.decode()


def test_dashboard_requires_login(client):
    resp = client.get('/', follow_redirects=True)
    assert '登录' in resp.data.decode()


def test_users_page_accessible_after_login(client):
    login(client, 'u')
    resp = client.get('/users')
    assert resp.status_code == 200


def test_audit_page_blocked_for_normal_user(client):
    login(client, 'u')
    resp = client.get('/audit', follow_redirects=True)
    assert resp.status_code == 200
    assert '权限不足' in resp.data.decode()


def test_audit_page_accessible_for_security_admin(client):
    login(client, 's')
    resp = client.get('/audit')
    assert resp.status_code == 200


def test_config_page_blocked_for_admin(client):
    login(client, 'a')
    resp = client.get('/config', follow_redirects=True)
    assert '权限不足' in resp.data.decode()


def test_config_page_accessible_for_security_admin(client):
    login(client, 's')
    resp = client.get('/config')
    assert resp.status_code == 200
```

- [ ] **Step 2: 运行冒烟测试**

```bash
pytest tests/test_smoke.py -v
```

Expected: 全部 PASSED（8 tests）

- [ ] **Step 3: 运行全部测试**

```bash
pytest tests/ -v
```

Expected: 全部 PASSED（31 tests 以上）

- [ ] **Step 4: Final commit**

```bash
git add tests/test_smoke.py
git commit -m "test: add smoke tests for auth and RBAC access control"
```

---

## 完成后验证清单

- [ ] `python init_db.py` 无报错，输出10个账号
- [ ] `python app.py` 启动，访问 `http://localhost:5000`
- [ ] 用 `normal_user_01` 登录 → 用户信息页只看到自己的脱敏数据
- [ ] 用 `admin` 登录 → 看到所有用户脱敏数据，无法访问审计/KMS/配置
- [ ] 用 `sec_admin` 登录 → 看到所有用户明文，可访问所有页面
- [ ] 关闭 DDM → 所有角色看到明文，顶部无红色横幅
- [ ] 开启裸奔模式 → 顶部出现红色横幅
- [ ] 上传一个 .txt 文件 → 点击「密文/解密对比」看到乱码 vs 正文
- [ ] 触发密钥轮转 → DEK 状态变为 rotated
- [ ] 审计日志页展示所有操作记录，DENIED 高亮红色

---

## 注意事项

> ⚠️ **演示时不要重启应用**：CMK 只存内存，重启后旧文件无法解密。
> 如需重置：执行 `python init_db.py` 重新初始化（会清空所有数据）。
