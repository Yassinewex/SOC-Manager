from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from config import Config

db = SQLAlchemy()
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Veuillez vous connecter pour accéder à cette page."

def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)
    db.init_app(app)
    login_manager.init_app(app)

    from .models import User
    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    from .auth import bp as auth_bp
    from .main import bp as main_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    from .alertes import bp as alertes_bp
    from .incidents import bp as incidents_bp
    from .tickets import bp as tickets_bp
    from .nist import bp as nist_bp
    from .rapports import bp as rapports_bp
    app.register_blueprint(alertes_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(tickets_bp)
    app.register_blueprint(nist_bp)
    app.register_blueprint(rapports_bp)
    from .equipements import bp as equipements_bp
    from .logs import bp as logs_bp
    app.register_blueprint(equipements_bp)
    app.register_blueprint(logs_bp)

    from .security import init_security
    init_security(app)
    from . import mitre
    app.add_template_filter(mitre.libelle, "mitre_libelle")
    app.add_template_filter(mitre.nom, "mitre_nom")
    app.jinja_env.globals["mitre_techniques"] = mitre.liste

    with app.app_context():
        db.create_all()
        _migrer()
    from .pcap import bp as pcap_bp
    app.register_blueprint(pcap_bp)
    from .threat_intel import bp as threat_bp
    app.register_blueprint(threat_bp)
    from .triage import bp as triage_bp
    from .scenarios import bp as scenarios_bp
    from .api import bp as api_bp
    app.register_blueprint(triage_bp)
    app.register_blueprint(scenarios_bp)
    app.register_blueprint(api_bp)
    return app


def _migrer():
    """Ajoute les colonnes apparues après la première version (create_all ne modifie pas les tables existantes)."""
    from sqlalchemy import inspect, text
    colonnes = {c["name"] for c in inspect(db.engine).get_columns("flux_reseau")}
    if "capture_id" not in colonnes:
        db.session.execute(text("ALTER TABLE flux_reseau ADD COLUMN capture_id INTEGER"))
        db.session.commit()
