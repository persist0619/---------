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
