import pytest
from flask import g
from app import create_app, db
from app.models import User, Incident, Alerte


class TestConfig:
    TESTING = True
    SECRET_KEY = "test"
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    WAZUH_API_URL = WAZUH_INDEXER_URL = ""
    WAZUH_API_USER = WAZUH_INDEXER_USER = "x"
    WAZUH_API_PASSWORD = WAZUH_INDEXER_PASSWORD = ""
    WAZUH_VERIFY_TLS = False
    WAZUH_ALERT_MIN_LEVEL = 3


@pytest.fixture
def app():
    app = create_app(TestConfig)

    @app.before_request
    def _isoler_utilisateur():
        # Le fixture garde un app_context ouvert ; Flask-Login met current_user en cache
        # dans g, ce qui ferait partager l'identité entre clients de test. On force le
        # rechargement depuis la session à chaque requête.
        g.pop("_login_user", None)

    with app.app_context():
        for uname, role in [("l1", "analyste_l1"), ("l2", "analyste_l2"),
                            ("mgr", "responsable_soc"), ("adm", "admin")]:
            u = User(username=uname, nom_complet=uname.upper(), email=f"{uname}@x.t", role=role)
            u.set_password("pw")
            db.session.add(u)
        db.session.add(Incident(titre="Brute force SSH", priorite="elevee"))
        db.session.commit()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def connecte(app):
    def _login(username):
        c = app.test_client()
        r = c.post("/login", data={"username": username, "password": "pw"})
        assert r.status_code == 302
        return c
    return _login
