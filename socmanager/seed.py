"""Crée les comptes de démonstration. Usage : python seed.py"""
from app import create_app, db
from app.models import User

COMPTES = [
    ("admin", "Admin Système", "admin@soc.local", "admin"),
    ("manager", "Sara Responsable", "manager@soc.local", "responsable_soc"),
    ("l1", "Youssef Analyste L1", "l1@soc.local", "analyste_l1"),
    ("l2", "Salma Analyste L2", "l2@soc.local", "analyste_l2"),
]

app = create_app()
with app.app_context():
    for username, nom, email, role in COMPTES:
        if not User.query.filter_by(username=username).first():
            u = User(username=username, nom_complet=nom, email=email, role=role)
            u.set_password("Soc@2026")
            db.session.add(u)
    db.session.commit()
    print("Comptes créés (mot de passe : Soc@2026) :", ", ".join(c[0] for c in COMPTES))
