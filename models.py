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
