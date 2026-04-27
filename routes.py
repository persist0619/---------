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


@main.route('/files/<int:file_id>/delete', methods=['POST'])
@login_required
def delete_file(file_id):
    enc_file = EncryptedFile.query.get_or_404(file_id)
    if current_user.role != 'security_admin' and enc_file.uploader_id != current_user.id:
        log_action('PERMISSION_DENIED', f'尝试删除文件: {enc_file.filename}', result='DENIED')
        flash('无权删除该文件', 'danger')
        return redirect(url_for('main.files'))
    filename = enc_file.filename
    if os.path.exists(enc_file.stored_path):
        os.remove(enc_file.stored_path)
    db.session.delete(enc_file)
    db.session.commit()
    log_action('DELETE_FILE', f'删除文件: {filename}')
    flash(f'文件 {filename} 已删除', 'success')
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

    hex_lines = [raw_bytes.hex()[i:i+64] for i in range(0, len(raw_bytes.hex()), 64)]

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


# ── 安全中心（KMS 演示）──────────────────────────────────

from flask import current_app

@main.route('/security')
@login_required
@role_required('security_admin')
def security():
    keys = KMSKey.query.order_by(KMSKey.created_at.desc()).all()
    cmk_status = get_cmk_status()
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
        log_action('KEY_GENERATE', '导入自定义 CMK（BYOK 模式）')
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
    set_config('ddm_enabled', True)
    set_config('naked_mode', False)
    log_action('CONFIG_CHANGE', '演示剧本：重置到安全保护状态')
    flash('已重置：DDM 已开启，裸奔模式已关闭', 'success')
    return redirect(url_for('main.demo_script'))


@main.route('/demo/naked', methods=['POST'])
@login_required
@role_required('security_admin')
def demo_naked():
    set_config('naked_mode', True)
    log_action('CONFIG_CHANGE', '演示剧本：开启裸奔模式')
    flash('已开启裸奔模式，顶部将显示警告横幅', 'warning')
    return redirect(url_for('main.demo_script'))
