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
