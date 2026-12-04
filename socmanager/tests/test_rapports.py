import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta
import pytest
from app import db
from app.models import User, Incident, Alerte, ActionNIST, Historique
from app.rapports import calculer, fmt_duree, _periode

NOW = datetime.utcnow()


def uid(nom):
    return User.query.filter_by(username=nom).one().id


@pytest.fixture
def donnees(app):
    """Jeu de données dont les résultats sont calculés à la main dans les tests."""
    l1, l2 = uid("l1"), uid("l2")
    ip = "10.0.0.9"

    def inc(titre, assignee, il_y_a_j, duree_h, prio="elevee"):
        d = NOW - timedelta(days=il_y_a_j)
        i = Incident(titre=titre, priorite=prio, statut="cloture", assignee_id=assignee,
                     cree_le=d, cloture_le=d + timedelta(hours=duree_h))
        db.session.add(i)
        return i

    a_, b_, c_ = inc("A", l1, 10, 4), inc("B", l1, 5, 8), inc("C", l2, 3, 2, prio="moyenne")
    db.session.add(Incident(titre="D ouvert", statut="en_investigation", assignee_id=l2,
                            cree_le=NOW - timedelta(days=1)))

    def alerte(statut, assignee, il_y_a_j, tech=None, regle="5763"):
        a = Alerte(description=f"ssh brute force {statut}", statut=statut, assignee_id=assignee,
                   horodatage=NOW - timedelta(days=il_y_a_j), ip_concernee=ip,
                   technique_mitre=tech, regle_id=regle)
        db.session.add(a)
        return a

    fp1, fp2 = alerte("faux_positif", l1, 2, "T1110"), alerte("faux_positif", l1, 2, "T1110")
    tr = alerte("traitee", l2, 2)
    alerte("nouvelle", None, 1)
    alerte("faux_positif", l1, 60)            # hors période de 30 jours
    db.session.flush()
    a_.alertes, b_.alertes = [fp1], [fp2]
    db.session.add(Historique(action="qualification_alerte", objet="alerte", objet_id=fp1.id,
                              utilisateur_id=l1, details="statut=faux_positif, gravité=moyenne",
                              horodatage=fp1.horodatage + timedelta(minutes=30)))
    db.session.add(Historique(action="escalade", objet="incident", objet_id=a_.id,
                              utilisateur_id=l1, horodatage=NOW - timedelta(days=9)))
    db.session.add(ActionNIST(incident_id=a_.id, phase="confinement", description="Bloquer 10.0.0.9",
                              statut="validee", preuve="regle iptables"))
    db.session.commit()


def test_indicateurs_globaux(app, donnees):
    d = calculer(30)
    assert d["nb_alertes"] == 4                       # l'alerte de 60 jours est exclue
    assert d["nb_qualifiees"] == 3 and d["faux_positifs"] == 2
    assert round(d["taux_fp"], 1) == 66.7
    # + l'incident #1 du fixture commun (ouvert, créé maintenant)
    assert d["nb_clotures"] == 3 and d["nb_ouverts"] == 2 and d["nb_incidents_crees"] == 5
    assert round(d["mttr_h"], 2) == round((4 + 8 + 2) / 3, 2)
    assert fmt_duree(d["mttr_h"]) == "4 h 40 min"


def test_statistiques_par_analyste(app, donnees):
    par_nom = {l["nom"]: l for l in calculer(30)["analystes"]}
    l1, l2 = par_nom["L1"], par_nom["L2"]
    assert l1["incidents_clotures"] == 2 and round(l1["mttr_h"], 2) == 6.0
    assert l1["alertes_qualifiees"] == 2 and l1["faux_positifs"] == 2 and l1["taux_fp"] == 100
    assert round(l1["delai_qualif_h"], 2) == 0.5       # une seule qualification journalisée : 30 min
    assert l1["escalades"] == 1
    assert l2["incidents_clotures"] == 1 and round(l2["mttr_h"], 2) == 2.0
    assert l2["incidents_en_cours"] == 1 and l2["alertes_qualifiees"] == 1 and l2["faux_positifs"] == 0


def test_types_mesures_et_recommandations(app, donnees):
    d = calculer(30)
    t1110 = next(t for t in d["types"] if t["code"] == "T1110")
    assert t1110["nom"] == "Brute Force" and t1110["nb"] == 2
    assert any(t["code"] == "—" for t in d["types"])              # incidents sans technique
    assert [m["description"] for m in d["mesures"]] == ["Bloquer 10.0.0.9"]
    assert d["top_ips"][0] == dict(ip="10.0.0.9", nb=4)
    texte = " ".join(d["recommandations"])
    assert "Brute Force" in texte and "10.0.0.9" in texte
    assert "faux positifs" not in texte               # échantillon < 5 alertes qualifiées : pas de conclusion
    for _ in range(3):                                # 6 qualifiées dont 5 faux positifs -> seuil franchi
        db.session.add(Alerte(description="bruit", statut="faux_positif", regle_id="5710",
                              horodatage=NOW - timedelta(days=1)))
    db.session.commit()
    texte = " ".join(calculer(30)["recommandations"])
    assert "faux positifs" in texte and "5710" in texte
    assert {p["priorite"]: p["nb"] for p in d["par_priorite"]} == {"elevee": 2, "moyenne": 1}


def test_periode_courte_exclut_les_anciens(app, donnees):
    d = calculer(7)
    assert d["nb_clotures"] == 2                      # seuls B (5 j) et C (3 j)
    assert round(d["mttr_h"], 2) == round((8 + 2) / 2, 2)


def test_parametres_et_formats():
    assert _periode("abc") == 30 and _periode("5") == 30 and _periode(None) == 30
    assert _periode("7") == 7 and _periode("365") == 365
    assert fmt_duree(None) == "—" and fmt_duree(0.25) == "15 min"
    assert fmt_duree(5) == "5 h 00 min" and fmt_duree(60) == "2 j 12 h"


def test_controle_d_acces(app, connecte):
    for url in ("/rapports/", "/rapports/pdf"):
        assert connecte("l1").get(url).status_code == 403
        assert connecte("l2").get(url).status_code == 403
    assert connecte("mgr").get("/rapports/").status_code == 200
    assert connecte("adm").get("/rapports/").status_code == 200
    assert app.test_client().get("/rapports/").status_code == 302      # non connecté -> login


def test_tableau_affiche_les_chiffres(app, donnees, connecte):
    r = connecte("mgr").get("/rapports/?jours=30")
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and "4 h 40 min" in html and "Brute Force" in html
    assert connecte("mgr").get("/rapports/?jours=abc").status_code == 200   # repli sur 30 j


def _texte_pdf(octets):
    if not shutil.which("pdftotext"):
        return None
    with tempfile.NamedTemporaryFile(suffix=".pdf") as f:
        f.write(octets); f.flush()
        return subprocess.run(["pdftotext", "-layout", f.name, "-"], capture_output=True,
                              text=True).stdout


def test_pdf_global(app, donnees, connecte):
    r = connecte("mgr").get("/rapports/pdf?jours=30")
    assert r.status_code == 200 and r.mimetype == "application/pdf"
    assert r.data.startswith(b"%PDF") and len(r.data) > 2000
    assert "attachment" in r.headers["Content-Disposition"]
    texte = _texte_pdf(r.data)
    if texte is not None:
        assert "Rapport d'activit" in texte and "4 h 40 min" in texte and "Bloquer 10.0.0.9" in texte
    assert Historique.query.filter_by(action="generation_rapport").count() == 1


def test_base_vide_sans_division_par_zero(app, connecte):
    d = calculer(30)
    assert d["mttr_h"] is None and d["taux_fp"] is None and d["nb_alertes"] == 0
    assert connecte("mgr").get("/rapports/").status_code == 200
    assert connecte("mgr").get("/rapports/pdf").data.startswith(b"%PDF")


def test_pdf_incident_avec_caracteres_speciaux(app, connecte):
    inc = db.session.get(Incident, 1)
    inc.titre = "Brute force <script> & « SSH » → srv"
    inc.description = "Café 日本語 <b>gras</b> & co ’ – …"
    db.session.add(ActionNIST(incident_id=1, phase="confinement", description="Isoler -> réseau <x>",
                              preuve="log « ok »"))
    db.session.commit()
    r = connecte("l1").get("/incidents/1/nist/rapport.pdf")
    assert r.status_code == 200 and r.data.startswith(b"%PDF")
    assert connecte("l1").get("/incidents/999/nist/rapport.pdf").status_code == 404
    assert app.test_client().get("/incidents/1/nist/rapport.pdf").status_code == 302
