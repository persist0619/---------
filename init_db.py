"""
init_db.py — Database initialization script for the Flask privacy demo application.

Creates all tables, inserts preset accounts, system configs, and a demo encrypted file.
"""

import os
import uuid
from datetime import datetime

import bcrypt

from app import create_app
from models import db, User, UserProfile, KMSKey, EncryptedFile, SystemConfig
import kms
import crypto

# ---------------------------------------------------------------------------
# Preset account data
# ---------------------------------------------------------------------------
PRESET_ACCOUNTS = [
    dict(username='normal_user_01', role='user',           real_name='张伟',   phone='13812345678', id_card='110101199001011234', email='zhangwei@example.com'),
    dict(username='normal_user_02', role='user',           real_name='李娜',   phone='13987654321', id_card='310101199203152345', email='lina@example.com'),
    dict(username='normal_user_03', role='user',           real_name='王芳',   phone='13611112222', id_card='440101199405203456', email='wangfang@example.com'),
    dict(username='normal_user_04', role='user',           real_name='刘洋',   phone='13733334444', id_card='210101199607174567', email='liuyang@example.com'),
    dict(username='normal_user_05', role='user',           real_name='陈静',   phone='13855556666', id_card='330101199809085678', email='chenjing@example.com'),
    dict(username='normal_user_06', role='user',           real_name='杨帆',   phone='13977778888', id_card='510101200001016789', email='yangfan@example.com'),
    dict(username='normal_user_07', role='user',           real_name='赵磊',   phone='13599990000', id_card='120101198811220987', email='zhaolei@example.com'),
    dict(username='normal_user_08', role='user',           real_name='孙丽',   phone='13722221111', id_card='320101199512181098', email='sunli@example.com'),
    dict(username='admin',          role='admin',          real_name='管理员', phone='13900001111', id_card='110101198505052019', email='admin@example.com'),
    dict(username='sec_admin',      role='security_admin', real_name='安全管理员', phone='13900002222', id_card='110101198012031234', email='secadmin@example.com'),
]

# Demo file content (Chinese business report excerpt)
DEMO_CONTENT = """云计算外包业务演示报告

一、项目概述
本项目旨在展示基于云计算环境下的数据外包隐私保护方案。通过采用先进的加密技术和访问控制机制，
确保用户数据在云端存储和传输过程中的安全性与保密性。

二、技术架构
系统采用AES-256-CBC对称加密算法对文件进行加密存储，密钥管理采用两级密钥体系：
- 客户主密钥（CMK）：在内存中保存，用于加密数据加密密钥
- 数据加密密钥（DEK）：每个文件独立生成，经CMK加密后存储于数据库

三、隐私保护措施
1. 动态数据脱敏（DDM）：对敏感字段（手机号、身份证号等）进行自动脱敏展示
2. 裸奔模式检测：系统支持配置审计模式，记录所有敏感数据访问行为
3. 审计日志：完整记录用户操作行为，支持安全审计与追溯

四、演示数据说明
本系统预置了10个演示账户，涵盖普通用户、管理员和安全管理员三种角色。
所有演示数据均为虚构信息，仅用于功能展示目的。

五、结论
通过本方案，可有效保障云端外包数据的隐私安全，满足等保2.0及相关法规要求。

报告生成时间：2026年4月27日
"""


def main():
    app = create_app()

    with app.app_context():
        # ------------------------------------------------------------------ #
        # 1. Reset and create all tables
        # ------------------------------------------------------------------ #
        print("正在重置数据库...")
        db.drop_all()
        db.create_all()
        print("数据库表创建完成。")

        # ------------------------------------------------------------------ #
        # 2. Create preset accounts with profiles
        # ------------------------------------------------------------------ #
        print("\n正在创建预设账户...")
        password_hash = bcrypt.hashpw(b'demo123', bcrypt.gensalt()).decode()

        user_objects = {}
        for acct in PRESET_ACCOUNTS:
            user = User(
                username=acct['username'],
                password_hash=password_hash,
                role=acct['role'],
            )
            db.session.add(user)
            db.session.flush()  # get user.id before committing

            profile = UserProfile(
                user_id=user.id,
                real_name=acct['real_name'],
                phone=acct['phone'],
                id_card=acct['id_card'],
                email=acct['email'],
            )
            db.session.add(profile)
            user_objects[acct['username']] = user

        db.session.commit()
        print(f"已创建 {len(PRESET_ACCOUNTS)} 个账户。")

        # ------------------------------------------------------------------ #
        # 3. Insert SystemConfig entries
        # ------------------------------------------------------------------ #
        sec_admin_user = user_objects['sec_admin']

        configs = [
            SystemConfig(key='ddm_enabled',  value='true',  updated_by=sec_admin_user.id, updated_at=datetime.utcnow()),
            SystemConfig(key='naked_mode',   value='false', updated_by=sec_admin_user.id, updated_at=datetime.utcnow()),
        ]
        for cfg in configs:
            db.session.add(cfg)
        db.session.commit()
        print("系统配置已写入（ddm_enabled=true, naked_mode=false）。")

        # ------------------------------------------------------------------ #
        # 4. Create uploads/ directory if missing
        # ------------------------------------------------------------------ #
        uploads_dir = app.config.get('UPLOAD_FOLDER', 'uploads')
        os.makedirs(uploads_dir, exist_ok=True)
        print(f"uploads 目录已确认：{uploads_dir}")

        # ------------------------------------------------------------------ #
        # 5. Encrypt demo file and create KMSKey + EncryptedFile records
        # ------------------------------------------------------------------ #
        print("\n正在创建演示加密文件...")

        # Ensure CMK is active
        kms.get_or_create_cmk()

        # Create a DEK
        encrypted_dek_str, raw_dek_bytes = kms.create_dek_raw()

        # Encrypt the demo content
        content_bytes = DEMO_CONTENT.encode('utf-8')
        ciphertext = crypto.encrypt_file(content_bytes, raw_dek_bytes)

        # Write ciphertext to uploads/<uuid>.enc
        file_uuid = str(uuid.uuid4())
        enc_filename = f"{file_uuid}.enc"
        enc_path = os.path.join(uploads_dir, enc_filename)
        with open(enc_path, 'wb') as f:
            f.write(ciphertext)

        # Insert KMSKey record
        kms_key = KMSKey(
            key_alias=f'demo-file-key-{file_uuid[:8]}',
            encrypted_dek=encrypted_dek_str,
            key_status='active',
        )
        db.session.add(kms_key)
        db.session.flush()

        # Insert EncryptedFile record (uploaded by admin)
        admin_user = user_objects['admin']
        enc_file = EncryptedFile(
            filename='演示报告.txt',
            stored_path=enc_path,
            file_size=len(content_bytes),
            uploader_id=admin_user.id,
            dek_id=kms_key.id,
        )
        db.session.add(enc_file)
        db.session.commit()

        print(f"演示文件已加密并存储：{enc_path}")

        # ------------------------------------------------------------------ #
        # 6. Print success summary
        # ------------------------------------------------------------------ #
        print("\n" + "=" * 60)
        print("数据库初始化完成！")
        print("=" * 60)
        print("\n预设账户列表（密码均为 demo123）：")
        print(f"{'用户名':<20} {'角色':<16} {'姓名'}")
        print("-" * 50)
        for acct in PRESET_ACCOUNTS:
            print(f"{acct['username']:<20} {acct['role']:<16} {acct['real_name']}")

        print("\n系统配置：")
        print("  ddm_enabled = true")
        print("  naked_mode  = false")

        print("\n演示加密文件：")
        print(f"  原始文件名：演示报告.txt")
        print(f"  存储路径：{enc_path}")
        print(f"  文件大小：{len(ciphertext)} 字节（加密后）")

        print("\n启动应用：")
        print("  source .venv/bin/activate && python app.py")
        print("\n或以调试模式：")
        print("  source .venv/bin/activate && flask run --debug")
        print("=" * 60)


if __name__ == '__main__':
    main()
