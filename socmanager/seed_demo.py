"""Données de démonstration (équipements, événements, alertes). Usage : python seed_demo.py"""
from app import create_app
from app.demo import charger_demo

app = create_app()
with app.app_context():
    eq, al, ev = charger_demo()
    print(f"{eq} équipements, {al} alertes, {ev} événements créés." if al else "Données de démonstration déjà présentes.")
