"""Génération des rapports PDF (reportlab). Les textes passent par _t() : Helvetica ne
couvre que le Latin-1, donc les symboles hors jeu (→, guillemets typographiques...) sont
remplacés et les caractères XML échappés pour Paragraph."""
import io
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether)

REMPLACEMENTS = {"→": "->", "←": "<-", "’": "'", "‘": "'", "“": '"', "”": '"',
                 "–": "-", "—": "-", "…": "...", "\u00a0": " ", "≥": ">=", "≤": "<="}
SOMBRE = colors.HexColor("#212529")
GRIS = colors.HexColor("#f1f3f5")


def _t(valeur):
    s = "—" if valeur is None or valeur == "" else str(valeur)
    for k, v in REMPLACEMENTS.items():
        s = s.replace(k, v)
    return escape(s.encode("latin-1", "replace").decode("latin-1"))


def _styles():
    base = getSampleStyleSheet()
    return dict(
        titre=ParagraphStyle("t", parent=base["Title"], fontSize=20, textColor=SOMBRE, spaceAfter=4),
        sous=ParagraphStyle("s", parent=base["Normal"], fontSize=10, textColor=colors.grey, spaceAfter=10),
        h2=ParagraphStyle("h2", parent=base["Heading2"], fontSize=13, textColor=SOMBRE,
                          spaceBefore=12, spaceAfter=6, keepWithNext=1),
        h3=ParagraphStyle("h3", parent=base["Heading3"], fontSize=11, textColor=SOMBRE,
                          spaceBefore=8, spaceAfter=4, keepWithNext=1),
        txt=ParagraphStyle("p", parent=base["Normal"], fontSize=9.5, leading=13),
        cell=ParagraphStyle("c", parent=base["Normal"], fontSize=8.5, leading=10.5),
        cellb=ParagraphStyle("cb", parent=base["Normal"], fontSize=8.5, leading=10.5,
                             fontName="Helvetica-Bold", textColor=colors.white),
        note=ParagraphStyle("n", parent=base["Normal"], fontSize=8, textColor=colors.grey, leading=10),
    )


def _tableau(entetes, lignes, largeurs, st):
    """Tableau avec retour à la ligne dans les cellules ; ligne vide si aucune donnée."""
    data = [[Paragraph(_t(e), st["cellb"]) for e in entetes]]
    for l in lignes:
        data.append([Paragraph(_t(c), st["cell"]) for c in l])
    if not lignes:
        data.append([Paragraph("Aucune donnée.", st["cell"])] + [""] * (len(entetes) - 1))
    t = Table(data, colWidths=largeurs, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), SOMBRE),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, GRIS]),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def _pied(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.grey)
    canvas.drawString(2 * cm, 1.2 * cm, "SOCManager - document confidentiel")
    canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Page {doc.page}")
    canvas.restoreState()


def _construire(elements, titre):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
                            topMargin=1.8 * cm, bottomMargin=2 * cm, title=_t(titre), author="SOCManager")
    doc.build(elements, onFirstPage=_pied, onLaterPages=_pied)
    return buf.getvalue()


from .nist import PHASES_LIBELLES


def _heures(h):
    from .rapports import fmt_duree
    return fmt_duree(h)


def _pct(v):
    return "—" if v is None else f"{v:.0f} %"


# ------------------------------------------------------------- rapport global
def rapport_global(d):
    st = _styles()
    W = A4[0] - 4 * cm
    e = [Paragraph("Rapport d'activité du SOC", st["titre"]),
         Paragraph(_t(f"Période : {d['debut']:%d/%m/%Y} au {d['genere_le']:%d/%m/%Y} ({d['jours']} jours) - "
                      f"généré le {d['genere_le']:%d/%m/%Y %H:%M} UTC"), st["sous"])]

    e.append(Paragraph("Synthèse", st["h2"]))
    e.append(_tableau(["Indicateur", "Valeur"], [
        ["Alertes détectées", d["nb_alertes"]],
        ["Alertes qualifiées (traitées + faux positifs)", d["nb_qualifiees"]],
        ["Faux positifs", f"{d['faux_positifs']} ({_pct(d['taux_fp'])} des alertes qualifiées)"],
        ["Incidents créés", d["nb_incidents_crees"]],
        ["Incidents traités (clôturés)", d["nb_clotures"]],
        ["Incidents actuellement ouverts", d["nb_ouverts"]],
        ["Temps moyen de traitement (MTTR)", _heures(d["mttr_h"])],
    ], [W * 0.62, W * 0.38], st))
    e.append(Spacer(1, 4))
    e.append(Paragraph("MTTR = moyenne (clôture - création) des incidents clôturés sur la période.", st["note"]))

    e.append(Paragraph("Alertes par gravité", st["h2"]))
    e.append(_tableau(["Gravité", "Alertes"],
                      [[g, n] for g, n in zip(d["gravites"], d["par_gravite"])],
                      [W * 0.62, W * 0.38], st))

    e.append(Paragraph("Statistiques par analyste", st["h2"]))
    e.append(_tableau(
        ["Analyste", "Rôle", "Qualifiées", "Faux positifs", "Délai qualif.",
         "En cours", "Clôturés", "MTTR", "Escal."],
        [[l["nom"], l["role"], l["alertes_qualifiees"], f"{l['faux_positifs']} ({_pct(l['taux_fp'])})",
          _heures(l["delai_qualif_h"]), l["incidents_en_cours"], l["incidents_clotures"],
          _heures(l["mttr_h"]), l["escalades"]] for l in d["analystes"]],
        [W * 0.15, W * 0.12, W * 0.11, W * 0.12, W * 0.11, W * 0.09, W * 0.11, W * 0.11, W * 0.08], st))

    e.append(Paragraph("Types d'incidents rencontrés", st["h2"]))
    e.append(_tableau(["Technique MITRE ATT&CK", "Intitulé", "Incidents"],
                      [[t["code"], t["nom"], t["nb"]] for t in d["types"]],
                      [W * 0.25, W * 0.55, W * 0.20], st))
    if d["par_priorite"]:
        e.append(Paragraph("MTTR par priorité", st["h3"]))
        e.append(_tableau(["Priorité", "Incidents clôturés", "MTTR"],
                          [[p["libelle"], p["nb"], _heures(p["mttr_h"])]
                           for p in d["par_priorite"]], [W * 0.34, W * 0.33, W * 0.33], st))

    if d["top_regles_fp"]:
        e.append(Paragraph("Règles générant le plus de faux positifs", st["h3"]))
        e.append(_tableau(["Règle", "Description", "Occurrences"],
                          [[r["regle"], r["description"], r["nb"]] for r in d["top_regles_fp"]],
                          [W * 0.15, W * 0.67, W * 0.18], st))

    e.append(Paragraph("Mesures correctives mises en oeuvre (actions NIST validées)", st["h2"]))
    e.append(_tableau(["Incident", "Phase", "Mesure", "Preuve"],
                      [[f"#{m['incident']}", m["phase"], m["description"], m["preuve"]]
                       for m in d["mesures"]],
                      [W * 0.10, W * 0.20, W * 0.40, W * 0.30], st))

    reco = [Paragraph("Recommandations de sécurité", st["h2"])]
    reco += [Paragraph("• " + _t(r), st["txt"]) for r in d["recommandations"]]
    reco.append(Spacer(1, 4))
    reco.append(Paragraph("Suggestions générées automatiquement à partir des indicateurs de la période ; "
                          "elles doivent être validées par le Responsable SOC.", st["note"]))
    e.append(KeepTogether(reco))
    return _construire(e, "Rapport d'activité du SOC")


# ----------------------------------------------------------- rapport d'incident
def rapport_incident(inc, phases, validations, historique, duree_h, complet, libelles_statut):
    st = _styles()
    W = A4[0] - 4 * cm
    e = [Paragraph(_t(f"Rapport de réponse à incident #{inc.id}"), st["titre"]),
         Paragraph(_t(inc.titre), st["sous"])]
    if not complet:
        e.append(Paragraph("<b>Dossier NIST incomplet : état intermédiaire.</b>", st["txt"]))
    e.append(Spacer(1, 6))
    e.append(_tableau(["Champ", "Valeur"], [
        ["Statut", inc.statut], ["Priorité", inc.priorite], ["Phase NIST", PHASES_LIBELLES.get(inc.phase_nist, inc.phase_nist)],
        ["Créé le", f"{inc.cree_le:%d/%m/%Y %H:%M} par {inc.createur.nom_complet if inc.createur else '—'}"],
        ["Clôturé le", f"{inc.cloture_le:%d/%m/%Y %H:%M}" if inc.cloture_le else "—"],
        ["Durée de traitement", f"{_heures(duree_h)}{'' if inc.cloture_le else ' (en cours)'}"],
        ["Analyste / Responsable", f"{inc.assignee.nom_complet if inc.assignee else '—'} / "
                                   f"{inc.responsable.nom_complet if inc.responsable else '—'}"],
    ], [W * 0.30, W * 0.70], st))

    e.append(Paragraph("Description", st["h2"]))
    e.append(Paragraph(_t(inc.description), st["txt"]))

    e.append(Paragraph(f"Alertes associées ({len(inc.alertes)})", st["h2"]))
    e.append(_tableau(["#", "Date", "Source", "Description", "IP", "Gravité", "MITRE"],
                      [[a.id, f"{a.horodatage:%d/%m %H:%M}", a.source_detection, a.description,
                        a.ip_concernee, a.gravite, a.technique_mitre] for a in inc.alertes],
                      [W * 0.06, W * 0.12, W * 0.10, W * 0.36, W * 0.14, W * 0.11, W * 0.11], st))

    e.append(Paragraph("Réponse selon le cycle NIST", st["h2"]))
    for i, p in enumerate(phases, 1):
        bloc = [Paragraph(_t(f"{i}. {p['libelle']} ({p['validees']}/{p['total']} validées)"), st["h3"]),
                _tableau(["Action", "Responsable", "Statut", "Preuve / résultat"],
                         [[a.description, a.responsable.nom_complet if a.responsable else "—",
                           libelles_statut.get(a.statut, a.statut), a.preuve] for a in p["actions"]],
                         [W * 0.38, W * 0.17, W * 0.12, W * 0.33], st)]
        e.append(KeepTogether(bloc))

    e.append(Paragraph("Validations", st["h2"]))
    e.append(_tableau(["Date", "Validé par", "Détail"],
                      [[f"{v.horodatage:%d/%m/%Y %H:%M}", v.utilisateur.nom_complet if v.utilisateur else "—",
                        v.details] for v in validations], [W * 0.22, W * 0.25, W * 0.53], st))
    e.append(Paragraph("Preuves jointes", st["h2"]))
    e.append(_tableau(["Fichier", "Ajouté le"],
                      [[p.nom_fichier, f"{p.ajoute_le:%d/%m/%Y %H:%M}"] for p in inc.pieces],
                      [W * 0.7, W * 0.3], st))
    e.append(Paragraph("Journal des actions", st["h2"]))
    e.append(_tableau(["Date", "Utilisateur", "Action", "Détail"],
                      [[f"{h.horodatage:%d/%m %H:%M}", h.utilisateur.username if h.utilisateur else "—",
                        h.action, h.details] for h in historique],
                      [W * 0.15, W * 0.15, W * 0.25, W * 0.45], st))
    return _construire(e, f"Rapport incident #{inc.id}")
