"""Module 9 — Réponse aux incidents selon le référentiel NIST.

Fonctions : plan de réponse, affectation des actions, preuves, validation par le
Responsable SOC, progression de phase contrôlée et rapport final.
Aucune colonne ajoutée au modèle : la validation est tracée dans Historique.
"""
from datetime import datetime
from flask import Blueprint, render_template, redirect, url_for, request, flash
from flask_login import login_required, current_user
from . import db
from .models import Incident, ActionNIST, Historique, User, PHASES_NIST
from .utils import roles_requis, journaliser

bp = Blueprint("nist", __name__, url_prefix="/incidents/<int:iid>/nist")

EDITEURS = ("analyste_l1", "analyste_l2", "responsable_soc")
PHASES_LIBELLES = {
    "preparation": "Préparation",
    "detection_analyse": "Détection et analyse",
    "confinement": "Confinement",
    "eradication_recuperation": "Éradication et récupération",
    "retour_experience": "Retour d'expérience",
}
STATUTS_ACTION = {"a_faire": "À faire", "en_cours": "En cours",
                  "realisee": "Réalisée", "validee": "Validée"}
MAX_TEXTE = 4000


# ---------------------------------------------------------------- utilitaires
def _entier(valeur):
    """Convertit en int sans lever d'exception ; None si vide ou invalide."""
    try:
        return int(valeur)
    except (TypeError, ValueError):
        return None


def _utilisateur_assignable(uid):
    u = db.session.get(User, uid) if uid else None
    return u if (u and u.actif and u.role != "admin") else None


def _lecture_seule(inc):
    return inc.statut == "cloture"


def bloquants_phase(inc, phase):
    """Raisons pour lesquelles une phase ne peut pas être considérée comme terminée."""
    actions = [a for a in inc.actions_nist if a.phase == phase]
    if not actions:
        return ["aucune action documentée"]
    non_validees = [a for a in actions if a.statut != "validee"]
    if non_validees:
        return [f"{len(non_validees)} action(s) non validée(s)"]
    return []


def verification_cloture(inc):
    """Message d'erreur si le dossier NIST ne permet pas la clôture, sinon None."""
    if inc.phase_nist != "retour_experience":
        return "Le plan NIST doit avoir atteint la phase « Retour d'expérience »."
    non_validees = [a for a in inc.actions_nist if a.statut != "validee"]
    if non_validees:
        return f"{len(non_validees)} action(s) NIST ne sont pas encore validées."
    if not any(a.phase == "retour_experience" for a in inc.actions_nist):
        return "Documentez au moins une action de retour d'expérience."
    return None


def synthese(inc):
    """Vue par phase pour l'interface : actions, avancement, état, blocages."""
    courante = inc.phase_nist if inc.phase_nist in PHASES_NIST else PHASES_NIST[0]
    idx_courante = PHASES_NIST.index(courante)
    resultat = []
    for i, cle in enumerate(PHASES_NIST):
        actions = sorted((a for a in inc.actions_nist if a.phase == cle), key=lambda a: a.id)
        validees = sum(1 for a in actions if a.statut == "validee")
        resultat.append({
            "cle": cle, "libelle": PHASES_LIBELLES[cle], "actions": actions,
            "total": len(actions), "validees": validees,
            "etat": "courante" if i == idx_courante else ("passee" if i < idx_courante else "a_venir"),
            "bloquants": bloquants_phase(inc, cle),
        })
    return resultat


def _retour(iid):
    return redirect(url_for("incidents.detail", iid=iid) + "#nist")


def _verrou(inc):
    if _lecture_seule(inc):
        flash("Incident clôturé : le dossier NIST est en lecture seule.", "warning")
        return True
    return False


# --------------------------------------------------------------------- routes
@bp.route("", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def ajouter_action(iid):
    inc = db.get_or_404(Incident, iid)
    if _verrou(inc):
        return _retour(iid)
    phase = request.form.get("phase")
    desc = request.form.get("description", "").strip()[:MAX_TEXTE]
    if phase not in PHASES_NIST or not desc:
        flash("Phase et description sont obligatoires.", "warning")
        return _retour(iid)
    brut = request.form.get("responsable_id", "").strip()
    # champ vide -> l'auteur ; valeur fournie mais invalide -> refus (pas de repli silencieux)
    responsable = _utilisateur_assignable(_entier(brut)) if brut else current_user
    if not responsable:
        flash("Responsable invalide (compte inexistant, désactivé ou administrateur).", "warning")
        return _retour(iid)
    db.session.add(ActionNIST(incident_id=iid, phase=phase, description=desc,
                              responsable_id=responsable.id))
    db.session.commit()
    journaliser("ajout_action_nist", "incident", iid, f"{phase}: {desc[:60]}")
    flash("Action NIST ajoutée.", "success")
    return _retour(iid)


@bp.route("/action/<int:aid>", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def modifier_action(iid, aid):
    inc = db.get_or_404(Incident, iid)
    action = db.get_or_404(ActionNIST, aid)
    if action.incident_id != iid:
        flash("Action introuvable pour cet incident.", "danger")
        return _retour(iid)
    if _verrou(inc):
        return _retour(iid)

    est_resp = current_user.role == "responsable_soc"
    if action.statut == "validee" and not est_resp:
        flash("Une action validée ne peut être modifiée que par le Responsable SOC.", "danger")
        return _retour(iid)

    f = request.form
    preuve = f.get("preuve", "").strip()[:MAX_TEXTE]
    nouveau = f.get("statut", action.statut)
    if nouveau not in STATUTS_ACTION:
        flash("Statut invalide.", "warning")
        return _retour(iid)
    if nouveau == "validee" and not est_resp:
        flash("Seul le Responsable SOC peut valider une action.", "danger")
        return _retour(iid)
    if nouveau in ("realisee", "validee") and not preuve:
        flash("Une preuve (résultat, commande, capture, référence) est requise "
              "pour marquer l'action comme réalisée ou validée.", "warning")
        return _retour(iid)

    if f.get("responsable_id") not in (None, ""):
        resp = _utilisateur_assignable(_entier(f.get("responsable_id")))
        if not resp:
            flash("Responsable invalide.", "warning")
            return _retour(iid)
        if resp.id != action.responsable_id:
            action.responsable_id = resp.id
            journaliser("affectation_action_nist", "incident", iid,
                        f"action #{aid} → {resp.username}")

    if nouveau != action.statut:
        ancien = action.statut
        action.statut = nouveau
        code = "validation_action_nist" if nouveau == "validee" else "statut_action_nist"
        journaliser(code, "incident", iid, f"action #{aid}: {ancien} → {nouveau}")
    if preuve != (action.preuve or ""):
        action.preuve = preuve
        journaliser("preuve_action_nist", "incident", iid, f"action #{aid} documentée")
    db.session.commit()
    flash("Action mise à jour.", "success")
    return _retour(iid)


@bp.route("/supprimer/<int:aid>", methods=["POST"])
@login_required
@roles_requis("responsable_soc")
def supprimer_action(iid, aid):
    inc = db.get_or_404(Incident, iid)
    action = db.get_or_404(ActionNIST, aid)
    if action.incident_id != iid or _verrou(inc):
        return _retour(iid)
    journaliser("suppression_action_nist", "incident", iid,
                f"action #{aid} ({action.phase}): {action.description[:60]}")
    db.session.delete(action)
    db.session.commit()
    flash("Action supprimée.", "success")
    return _retour(iid)


@bp.route("/phase", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def changer_phase(iid):
    inc = db.get_or_404(Incident, iid)
    if _verrou(inc):
        return _retour(iid)
    cible = request.form.get("phase")
    if cible not in PHASES_NIST:
        flash("Phase invalide.", "warning")
        return _retour(iid)
    actuelle = inc.phase_nist if inc.phase_nist in PHASES_NIST else PHASES_NIST[0]
    i_act, i_cible = PHASES_NIST.index(actuelle), PHASES_NIST.index(cible)
    if i_cible == i_act:
        return _retour(iid)
    if i_cible > i_act:  # on ne saute pas d'étape : chaque phase quittée doit être complète
        for phase in PHASES_NIST[i_act:i_cible]:
            raisons = bloquants_phase(inc, phase)
            if raisons:
                flash(f"Impossible de quitter « {PHASES_LIBELLES[phase]} » : {', '.join(raisons)}.",
                      "warning")
                return _retour(iid)
    inc.phase_nist = cible
    db.session.commit()
    journaliser("changement_phase_nist", "incident", iid, f"{actuelle} → {cible}")
    flash(f"Phase NIST : {PHASES_LIBELLES[cible]}.", "success")
    return _retour(iid)


def _donnees_rapport(inc):
    iid = inc.id
    validations = (Historique.query
                   .filter_by(objet="incident", objet_id=iid, action="validation_action_nist")
                   .order_by(Historique.horodatage).all())
    historique = (Historique.query.filter_by(objet="incident", objet_id=iid)
                  .order_by(Historique.horodatage).all())
    fin = inc.cloture_le or datetime.utcnow()
    heures = round((fin - inc.cree_le).total_seconds() / 3600, 1)
    return dict(phases=synthese(inc), validations=validations, historique=historique,
                duree_heures=heures, complet=verification_cloture(inc) is None)


@bp.route("/rapport")
@login_required
def rapport(iid):
    inc = db.get_or_404(Incident, iid)
    return render_template("rapport_nist.html", inc=inc, genere_le=datetime.utcnow(),
                           statuts_action=STATUTS_ACTION, phases_nist=PHASES_LIBELLES,
                           **_donnees_rapport(inc))


@bp.route("/rapport.pdf")
@login_required
def rapport_pdf(iid):
    import io
    from flask import send_file
    from .pdf_report import rapport_incident
    inc = db.get_or_404(Incident, iid)
    d = _donnees_rapport(inc)
    contenu = rapport_incident(inc, d["phases"], d["validations"], d["historique"],
                               d["duree_heures"], d["complet"], STATUTS_ACTION)
    journaliser("generation_rapport", "incident", iid, "pdf")
    return send_file(io.BytesIO(contenu), mimetype="application/pdf", as_attachment=True,
                     download_name=f"rapport_incident_{iid}.pdf")
