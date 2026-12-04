"""Sécurité applicative : protection CSRF, en-têtes HTTP, politique de mot de passe, limitation des tentatives."""
import os
import re
import secrets
import time
from flask import session, request, abort

SECRETS_PAR_DEFAUT = {"changez-moi-en-production", "socmanager-prod-secret-change-me"}
_ECHECS = {}  # (ip, username) -> [horodatages d'échecs]


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


def mot_de_passe_valide(pwd):
    """Retourne un message d'erreur, ou None si le mot de passe respecte la politique."""
    if len(pwd or "") < 10:
        return "Le mot de passe doit contenir au moins 10 caractères."
    if not re.search(r"[A-Za-z]", pwd) or not re.search(r"\d", pwd):
        return "Le mot de passe doit contenir des lettres et des chiffres."
    return None


def tentatives_restantes(cle, cfg):
    fenetre, maxi = cfg.get("LOGIN_WINDOW_SECONDS", 600), cfg.get("LOGIN_MAX_ATTEMPTS", 5)
    maintenant = time.time()
    liste = [t for t in _ECHECS.get(cle, []) if maintenant - t < fenetre]
    _ECHECS[cle] = liste
    return maxi - len(liste)


def noter_echec(cle):
    _ECHECS.setdefault(cle, []).append(time.time())


def effacer_echecs(cle):
    _ECHECS.pop(cle, None)


def reinitialiser_limites():
    _ECHECS.clear()


def init_security(app):
    activer = os.environ.get("CSRF_ENABLED", "1") == "1" and not app.config.get("TESTING", False)
    app.config.setdefault("CSRF_ENABLED", activer)
    if not app.config.get("TESTING") and app.config.get("SECRET_KEY") in SECRETS_PAR_DEFAUT:
        app.logger.warning("SECRET_KEY par défaut : définissez la variable d'environnement SECRET_KEY en production.")

    @app.context_processor
    def _contexte():
        return {"csrf_token": csrf_token}

    @app.before_request
    def _verifier_csrf():
        if not app.config["CSRF_ENABLED"] or request.method in ("GET", "HEAD", "OPTIONS"):
            return
        attendu = session.get("_csrf")
        recu = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not attendu or not recu or not secrets.compare_digest(attendu, recu):
            abort(400, "Jeton CSRF invalide ou expiré : rechargez la page puis recommencez.")

    @app.after_request
    def _entetes(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        return resp
