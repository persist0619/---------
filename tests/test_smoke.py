"""
Smoke tests for Flask privacy demo app — authentication and RBAC access control.
"""
import os
import pytest
import bcrypt
from flask import Flask
from flask_login import LoginManager

from models import db, User, UserProfile

# Absolute path to the project root (one level up from this tests/ directory)
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _build_test_app():
    """Build a minimal Flask app wired to an in-memory SQLite DB.

    We cannot call create_app() and then change SQLALCHEMY_DATABASE_URI because
    Flask-SQLAlchemy caches the engine after the first db.init_app() call.
    Instead we replicate the minimal wiring here, setting the URI *before*
    db.init_app() runs.  We also point the template and static folders at the
    project root so Jinja2 can find the real templates.
    """
    app = Flask(
        __name__,
        template_folder=os.path.join(_PROJECT_ROOT, 'templates'),
        static_folder=os.path.join(_PROJECT_ROOT, 'static'),
    )
    app.config.update({
        'TESTING': True,
        'WTF_CSRF_ENABLED': False,
        'SECRET_KEY': 'test-secret-key',
        'SQLALCHEMY_DATABASE_URI': 'sqlite:///:memory:',
        'SQLALCHEMY_TRACK_MODIFICATIONS': False,
        'UPLOAD_FOLDER': os.path.join(_PROJECT_ROOT, 'uploads'),
        'MAX_CONTENT_LENGTH': 16 * 1024 * 1024,
    })

    db.init_app(app)

    login_manager = LoginManager()
    login_manager.login_view = 'main.login'
    login_manager.login_message = '请先登录后访问该页面'
    login_manager.login_message_category = 'warning'
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    @app.context_processor
    def inject_helpers():
        from routes import get_config_bool
        return dict(get_config_bool=get_config_bool)

    from routes import main as main_blueprint
    # Blueprint may already be registered on a previous app in this process;
    # guard against duplicate registration errors.
    if 'main' not in app.blueprints:
        app.register_blueprint(main_blueprint)

    return app


# ---------------------------------------------------------------------------
# Fixture
# ---------------------------------------------------------------------------

@pytest.fixture(scope='module')
def client():
    """Provide a test client backed by a fresh in-memory SQLite DB.

    scope='module' means one app + DB for the whole module.  Individual tests
    that care about authentication state must call logout() themselves before
    asserting unauthenticated behaviour.
    """
    app = _build_test_app()

    with app.app_context():
        db.create_all()

        # Insert only the accounts needed for smoke tests
        password_hash = bcrypt.hashpw(b'demo123', bcrypt.gensalt()).decode()

        accounts = [
            dict(username='sec_admin',      role='security_admin'),
            dict(username='admin',          role='admin'),
            dict(username='normal_user_01', role='user'),
        ]
        for acct in accounts:
            user = User(
                username=acct['username'],
                password_hash=password_hash,
                role=acct['role'],
            )
            db.session.add(user)
            db.session.flush()
            profile = UserProfile(
                user_id=user.id,
                real_name=acct['username'],
                phone='13800000000',
                id_card='110101199001010001',
                email=f"{acct['username']}@example.com",
            )
            db.session.add(profile)

        db.session.commit()

        with app.test_client() as test_client:
            yield test_client

        db.drop_all()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def login(client, username, password):
    """POST /login without following redirects."""
    return client.post(
        '/login',
        data={'username': username, 'password': password},
        follow_redirects=False,
    )


def logout(client):
    """GET /logout and follow the redirect so the session is cleared."""
    client.get('/logout', follow_redirects=True)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_login_success(client):
    """Successful login redirects to dashboard (302)."""
    logout(client)
    resp = login(client, 'sec_admin', 'demo123')
    assert resp.status_code == 302
    assert '/' in resp.headers['Location']


def test_login_fail(client):
    """Wrong password stays on /login (200) and shows error."""
    logout(client)
    resp = login(client, 'sec_admin', 'wrongpass')
    assert resp.status_code == 200
    # Error message should appear in the response body
    assert '错误' in resp.data.decode('utf-8') or 'danger' in resp.data.decode('utf-8')


def test_dashboard_requires_login(client):
    """GET / without login redirects to /login (302)."""
    logout(client)
    resp = client.get('/', follow_redirects=False)
    assert resp.status_code == 302
    assert 'login' in resp.headers['Location']


def test_users_page_accessible_by_user(client):
    """normal_user_01 can access /users (200)."""
    logout(client)
    login(client, 'normal_user_01', 'demo123')
    resp = client.get('/users', follow_redirects=False)
    assert resp.status_code == 200


def test_audit_blocked_for_user(client):
    """normal_user_01 is denied /audit — RBAC redirects (302)."""
    logout(client)
    login(client, 'normal_user_01', 'demo123')
    resp = client.get('/audit', follow_redirects=False)
    assert resp.status_code == 302


def test_audit_blocked_for_admin(client):
    """admin role is denied /audit — RBAC redirects (302)."""
    logout(client)
    login(client, 'admin', 'demo123')
    resp = client.get('/audit', follow_redirects=False)
    assert resp.status_code == 302


def test_audit_accessible_by_security_admin(client):
    """sec_admin can access /audit (200)."""
    logout(client)
    login(client, 'sec_admin', 'demo123')
    resp = client.get('/audit', follow_redirects=False)
    assert resp.status_code == 200


def test_config_blocked_for_admin(client):
    """admin role is denied /config — RBAC redirects (302)."""
    logout(client)
    login(client, 'admin', 'demo123')
    resp = client.get('/config', follow_redirects=False)
    assert resp.status_code == 302


def test_config_accessible_for_security_admin(client):
    """sec_admin can access /config (200)."""
    logout(client)
    login(client, 'sec_admin', 'demo123')
    resp = client.get('/config', follow_redirects=False)
    assert resp.status_code == 200
