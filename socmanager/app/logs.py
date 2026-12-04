import json
from bisect import bisect_left
from collections import defaultdict
from datetime import datetime, timedelta
from flask import Blueprint, render_template, redirect, url_for, request, flash, current_app
from flask_login import login_required
from sqlalchemy import func, distinct
from . import db
from .models import Evenement, Equipement
from .utils import roles_requis, journaliser
from .collecte import TYPES_ECHEC, importer_auth_log, importer_alertes_wazuh, importer_windows

bp = Blueprint("logs", __name__, url_prefix="/logs")
SOURCES = ["windows", "auth.log", "ssh", "syslog", "suricata", "wazuh"]
INGESTION = ("admin", "analyste_l2", "responsable_soc")


def _jour(valeur, fin=False):
    try:
        d = datetime.strptime(valeur, "%Y-%m-%d")
    except ValueError:
        return None
    return d + timedelta(days=1) if fin else d


@bp.route("/")
@login_required
def liste():
    a = request.args
    f = {k: a.get(k, "").strip() for k in
         ("utilisateur", "ip", "debut", "fin", "type", "source", "equipement")}
    f["echecs"] = a.get("echecs") == "1"
    q = Evenement.query
    if f["utilisateur"]:
        q = q.filter(Evenement.utilisateur.like(f"%{f['utilisateur']}%"))
    if f["ip"]:
        q = q.filter(Evenement.ip_source.like(f"%{f['ip']}%"))
    if f["debut"] and _jour(f["debut"]):
        q = q.filter(Evenement.horodatage >= _jour(f["debut"]))
    if f["fin"] and _jour(f["fin"]):
        q = q.filter(Evenement.horodatage < _jour(f["fin"], fin=True))
    if f["echecs"]:
        q = q.filter(Evenement.type_evenement.in_(TYPES_ECHEC))
    elif f["type"]:
        q = q.filter(Evenement.type_evenement == f["type"])
    if f["source"]:
        q = q.filter(Evenement.source == f["source"])
    if f["equipement"].isdigit():
        q = q.filter(Evenement.equipement_id == int(f["equipement"]))
    page = request.args.get("page", 1, type=int)
    pag = q.order_by(Evenement.horodatage.desc()).paginate(page=page, per_page=50, error_out=False)

    types = [t for (t,) in db.session.query(Evenement.type_evenement).distinct().order_by(Evenement.type_evenement)
             if t]
    top = (db.session.query(Evenement.ip_source, func.count(Evenement.id),
                            func.count(distinct(Evenement.utilisateur)))
           .filter(Evenement.type_evenement.in_(TYPES_ECHEC), Evenement.ip_source.isnot(None),
                   Evenement.horodatage >= datetime.utcnow() - timedelta(days=7))
           .group_by(Evenement.ip_source).order_by(func.count(Evenement.id).desc()).limit(5).all())
    args = {k: v for k, v in request.args.items() if k != "page" and v}
    return render_template("logs.html", pag=pag, f=f, types=types, sources=SOURCES,
                           equipements=Equipement.query.order_by(Equipement.nom).all(),
                           top=top, args=args)


def connexions_inhabituelles(jours=30, limite=200):
    """Heuristiques simples, explicables, sur les connexions réussies :
       1. réussite précédée d'au moins 3 échecs depuis la même IP dans l'heure ;
       2. connexion en dehors des heures ouvrées (22h-6h) ;
       3. IP jamais vue auparavant pour cet utilisateur (qui s'était déjà connecté ailleurs)."""
    debut = datetime.utcnow() - timedelta(days=jours)
    echecs = defaultdict(list)
    for h, ip in (db.session.query(Evenement.horodatage, Evenement.ip_source)
                  .filter(Evenement.type_evenement.in_(TYPES_ECHEC), Evenement.ip_source.isnot(None),
                          Evenement.horodatage >= debut - timedelta(hours=1))
                  .order_by(Evenement.horodatage)):
        echecs[ip].append(h)
    deja_vues = defaultdict(set)
    resultats = []
    succes = (Evenement.query.filter(Evenement.type_evenement == "connexion_reussie")
              .order_by(Evenement.horodatage).all())
    for e in succes:
        motifs = []
        if e.horodatage >= debut:
            liste_ip = echecs.get(e.ip_source, [])
            n = bisect_left(liste_ip, e.horodatage) - bisect_left(liste_ip, e.horodatage - timedelta(hours=1))
            if n >= 3:
                motifs.append(f"Réussite après {n} échecs (1 h)")
            if e.horodatage.hour >= 22 or e.horodatage.hour < 6:
                motifs.append("Heure inhabituelle")
            vues = deja_vues[e.utilisateur]
            if vues and e.ip_source not in vues:
                motifs.append("Nouvelle IP pour cet utilisateur")
            if motifs:
                resultats.append((e, motifs))
        deja_vues[e.utilisateur].add(e.ip_source)
    return sorted(resultats, key=lambda r: r[0].horodatage, reverse=True)[:limite]


@bp.route("/inhabituelles")
@login_required
def inhabituelles():
    return render_template("logs_inhabituelles.html", resultats=connexions_inhabituelles())


@bp.route("/importer", methods=["POST"])
@login_required
@roles_requis(*INGESTION)
def importer():
    fichier = request.files.get("fichier")
    genre = request.form.get("genre")
    if not fichier or not fichier.filename or genre not in ("auth_log", "wazuh_alerts", "windows"):
        flash("Choisissez un type de journal et un fichier.", "warning")
        return redirect(url_for("logs.liste"))
    texte = fichier.read().decode("utf-8", errors="replace")
    if genre == "windows":
        defaut = int(request.form["equipement_id"]) if request.form.get("equipement_id", "").isdigit() else None
        stats = importer_windows(texte, defaut)
        flash(f"Windows Security : {stats['importees']} événement(s) importé(s), {stats['doublons']} doublon(s), "
              f"{stats['ignorees']} ignoré(s) sur {stats['lues']}.", "success")
    elif genre == "auth_log":
        defaut = int(request.form["equipement_id"]) if request.form.get("equipement_id", "").isdigit() else None
        stats = importer_auth_log(texte, defaut)
        flash(f"auth.log : {stats['importees']} événement(s) importé(s), {stats['doublons']} doublon(s), "
              f"{stats['ignorees']} ligne(s) ignorée(s) sur {stats['lues']}.", "success")
    else:
        stats = importer_alertes_wazuh(texte)
        flash(f"alerts.json : {stats['alertes']} alerte(s) importée(s), {stats['doublons']} doublon(s), "
              f"{stats['invalides']} ligne(s) invalide(s), {stats['equipements_crees']} équipement(s) créé(s).",
              "success")
    journaliser("import_journaux", "evenement", None, f"{genre} {json.dumps(stats)}")
    return redirect(url_for("logs.liste"))


@bp.route("/synchroniser-wazuh", methods=["POST"])
@login_required
@roles_requis(*INGESTION)
def synchroniser_wazuh():
    from .wazuh_sync import synchroniser
    heures = request.form.get("heures", 24, type=int)
    res, erreurs = synchroniser(current_app.config, max(1, min(heures, 24 * 30)))
    for e in erreurs:
        flash(e, "danger")
    if "agents" in res:
        a = res["agents"]
        flash(f"Wazuh — agents : {a['crees']} créé(s), {a['mis_a_jour']} mis à jour.", "success")
    if "alertes" in res:
        a = res["alertes"]
        flash(f"Wazuh — alertes : {a['alertes']} importée(s), {a['doublons']} doublon(s).", "success")
    journaliser("synchronisation_wazuh", "evenement", None, json.dumps(res, default=str))
    return redirect(request.referrer or url_for("logs.liste"))
