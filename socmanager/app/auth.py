from flask import Blueprint, render_template, redirect, url_for, request, flash, current_app
from flask_login import login_user, logout_user, login_required, current_user
from urllib.parse import urlparse
from .models import User
from . import db
from .utils import journaliser
from .security import (tentatives_restantes, noter_echec, effacer_echecs, mot_de_passe_valide)

bp = Blueprint("auth", __name__)


def _suite_sure(cible):
    """N'accepte que les redirections internes (évite l'open redirect via ?next=)."""
    if cible and cible.startswith("/") and not cible.startswith("//") and not urlparse(cible).netloc:
        return cible
    return url_for("main.tableau_de_bord")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        nom = request.form.get("username", "").strip()
        cle = (request.remote_addr or "?", nom.lower())
        if tentatives_restantes(cle, current_app.config) <= 0:
            flash("Trop de tentatives échouées : réessayez dans quelques minutes.", "danger")
            return render_template("login.html"), 429
        user = User.query.filter_by(username=nom).first()
        if user and user.actif and user.check_password(request.form.get("password", "")):
            effacer_echecs(cle)
            login_user(user)
            journaliser("connexion", "user", user.id, user_id=user.id)
            return redirect(_suite_sure(request.args.get("next")))
        noter_echec(cle)
        journaliser("echec_connexion", "user", user.id if user else None, nom[:60], user_id=user.id if user else None)
        flash("Identifiants invalides ou compte désactivé.", "danger")
    return render_template("login.html")


@bp.route("/logout")
@login_required
def logout():
    journaliser("deconnexion", "user")
    logout_user()
    return redirect(url_for("auth.login"))


@bp.route("/profil/mot-de-passe", methods=["GET", "POST"])
@login_required
def mot_de_passe():
    if request.method == "POST":
        f = request.form
        if not current_user.check_password(f.get("actuel", "")):
            flash("Mot de passe actuel incorrect.", "danger")
        elif f.get("nouveau") != f.get("confirmation"):
            flash("La confirmation ne correspond pas.", "danger")
        elif mot_de_passe_valide(f.get("nouveau")):
            flash(mot_de_passe_valide(f.get("nouveau")), "danger")
        else:
            current_user.set_password(f["nouveau"])
            db.session.commit()
            journaliser("changement_mot_de_passe", "user", current_user.id)
            flash("Mot de passe modifié.", "success")
            return redirect(url_for("main.tableau_de_bord"))
    return render_template("mot_de_passe.html")
