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
