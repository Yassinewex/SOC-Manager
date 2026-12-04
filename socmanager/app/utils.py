from functools import wraps
from flask import abort
from flask_login import current_user
from . import db
from .models import Historique

def roles_requis(*roles):
    """Restreint l'accès à une route aux rôles indiqués."""
    def decorateur(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated or current_user.role not in roles:
                abort(403)
            return f(*args, **kwargs)
        return wrapper
    return decorateur

def journaliser(action, objet=None, objet_id=None, details=None, user_id=None):
    uid = user_id if user_id is not None else (
        current_user.id if current_user.is_authenticated else None)
    db.session.add(Historique(utilisateur_id=uid, action=action, objet=objet,
                              objet_id=objet_id, details=details))
    db.session.commit()

def utilisateurs_assignables():
    from .models import User
    return User.query.filter(User.actif.is_(True), User.role != "admin").order_by(User.nom_complet).all()
