"""Tests des fonctions ajoutées : persistance PCAP, réinitialisation des scénarios, MISP, Windows, triage, API, sécurité."""
import io
import json
import os
import re

ICI = os.path.dirname(os.path.abspath(__file__))
ECH = os.path.join(os.path.dirname(ICI), "samples")


def _fichier(nom):
    return open(os.path.join(ECH, nom), "rb").read()


def _generer():
    import subprocess, sys
    subprocess.run([sys.executable, os.path.join(ECH, "generer_labo.py")], check=True, capture_output=True)


# ------------------------------------------------------------------ parsers purs
def test_mitre():
    from app import mitre
    assert mitre.normaliser(" t1110 ") == "T1110"
    assert mitre.nom("T1110") == "Brute Force"
    assert mitre.suggerer("sshd: brute force") == "T1110"
    import pytest
    with pytest.raises(ValueError):
        mitre.normaliser("1110")


def test_windows_json_csv_et_wazuh():
    from app.winlogs import analyser_texte
    ev, st = analyser_texte(_fichier("windows_security.json").decode())
    assert st["invalides"] == 0 and sum(e["type_evenement"] == "echec_authentification" for e in ev) == 9
    csv = "EventID,TimeCreated,Computer,TargetUserName,IpAddress,LogonType\n4625,2026-01-02 10:00:00,srv,bob,10.0.0.1,3\n"
    assert analyser_texte(csv)[0][0]["utilisateur"] == "bob"
    wz = '{"data":{"win":{"system":{"eventID":"4625","computer":"W1","systemTime":"2026-01-02T09:00:00.000Z"},"eventdata":{"targetUserName":"eve","ipAddress":"1.2.3.4"}}}}'
    assert analyser_texte(wz)[0][0]["ip_source"] == "1.2.3.4"


def test_misp_demo():
    from app.misp_client import rechercher, mode
    assert mode({}) == "demo"
    r = rechercher("203.0.113.45", {})
    assert r and r[0]["techniques"] == ["T1071"]
    assert rechercher("introuvable.invalid", {}) == []


# ------------------------------------------------------------------ PCAP persistant
def test_pcap_persistant_et_sans_doublon(app, connecte):
    from app.models import Capture, FluxReseau
    _generer()
    c = connecte("l2")
    donnees = _fichier("lab.pcap")
    r = c.post("/pcap/", data={"pcap_file": (io.BytesIO(donnees), "lab.pcap")}, follow_redirects=True)
    assert r.status_code == 200 and Capture.query.count() == 1
    nb = FluxReseau.query.count()
    assert nb > 0
    # deuxième capture différente : la première reste en base
    autre = donnees[:24] + donnees[24:24 + 16 + 54]
    c.post("/pcap/", data={"pcap_file": (io.BytesIO(autre), "autre.pcap")}, follow_redirects=True)
    assert Capture.query.count() == 2 and FluxReseau.query.count() > nb
    # même fichier : pas de doublon
    c.post("/pcap/", data={"pcap_file": (io.BytesIO(donnees), "lab.pcap")}, follow_redirects=True)
    assert Capture.query.count() == 2
    cap = Capture.query.first()
    assert c.get(f"/pcap/captures/{cap.id}").status_code == 200


# ------------------------------------------------------------------ réinitialisation des scénarios
def test_reset_scenario_reseau(app, connecte):
    from app.models import Capture, FluxReseau, Alerte
    _generer()
    c = connecte("l2")
    c.post("/pcap/", data={"pcap_file": (io.BytesIO(_fichier("lab.pcap")), "lab.pcap")})
    c.post("/pcap/importer-suricata", data={"eve_file": (io.BytesIO(_fichier("eve.json")), "eve.json")})
    assert Alerte.query.filter_by(source_detection="suricata").count() == 4
    flux = FluxReseau.query.filter_by(suspect=True).first()
    c.post(f"/pcap/flux/{flux.id}/creer-incident")
    m = connecte("mgr")
    assert connecte("l1").post("/scenarios/reseau/reinitialiser").status_code == 403  # rôle insuffisant
    r = m.post("/scenarios/reseau/reinitialiser", follow_redirects=True)
    assert r.status_code == 200
    assert Capture.query.count() == FluxReseau.query.count() == 0
    assert Alerte.query.filter_by(source_detection="suricata").count() == 0
    # on peut rejouer le scénario
    c.post("/pcap/", data={"pcap_file": (io.BytesIO(_fichier("lab.pcap")), "lab.pcap")})
    assert Capture.query.count() == 1


def test_reset_scenario_ssh_et_incident(app, connecte):
    from app.models import Evenement, Alerte, Incident
    c = connecte("l2")
    _generer()
    texte = open(os.path.join(ECH, "auth.log"), "rb").read()
    c.post("/logs/importer", data={"genre": "auth_log", "fichier": (io.BytesIO(texte), "auth.log")})
    c.post("/logs/importer", data={"genre": "windows", "fichier": (io.BytesIO(_fichier("windows_security.json")), "w.json")})
    assert Evenement.query.filter_by(source="windows").count() == 13
    m = connecte("mgr")
    m.post("/scenarios/ssh/reinitialiser")
    assert Evenement.query.count() == 0
    m.post("/scenarios/incident/reinitialiser")
    assert Incident.query.count() == 0


# ------------------------------------------------------------------ MISP + incident
def test_misp_import_correlation_et_incident(app, connecte):
    from app import db
    from app.models import Alerte, IOC, Incident
    a = Alerte(source_detection="suricata", description="C2 vers 203.0.113.45", ip_concernee="203.0.113.45")
    db.session.add(a)
    db.session.commit()
    c = connecte("l2")
    r = c.post("/iocs/misp", data={"valeur": "203.0.113.45"})
    assert r.status_code == 200 and b"203.0.113.45" in r.data
    c.post("/iocs/misp/importer", data={"type": "ip", "valeur": "203.0.113.45", "evenement_id": "101",
                                         "evenement_info": "TEST", "technique": "T1071", "confiance": "90"})
    ioc = IOC.query.filter_by(valeur="203.0.113.45").first()
    assert ioc and ioc.source == "misp" and ioc in a.iocs
    inc = Incident.query.first()
    c.post(f"/incidents/{inc.id}/ioc/lier", data={"ioc_id": ioc.id, "conclusion": "C2 confirmé"})
    assert ioc in inc.iocs_associes and "C2 confirmé" in inc.commentaires[0].texte
    page = c.get(f"/incidents/{inc.id}")
    assert b"203.0.113.45" in page.data and b"Application Layer Protocol" in page.data


def test_mitre_invalide_refuse(app, connecte):
    from app import db
    from app.models import Alerte
    a = Alerte(description="x")
    db.session.add(a)
    db.session.commit()
    connecte("l2").post(f"/alertes/{a.id}/qualifier", data={"gravite": "faible", "statut": "nouvelle",
                                                             "technique_mitre": "XYZ"})
    assert db.session.get(Alerte, a.id).technique_mitre is None


# ------------------------------------------------------------------ triage
def test_triage(app, connecte):
    from app import db
    from app.models import Alerte, User
    a1, a2 = Alerte(description="a1", gravite="critique"), Alerte(description="a2")
    db.session.add_all([a1, a2])
    db.session.commit()
    c = connecte("l1")
    assert c.get("/triage/").status_code == 200
    c.post(f"/triage/{a1.id}/action", data={"action": "faux_positif", "analyse": ""})
    assert db.session.get(Alerte, a1.id).statut == "nouvelle"          # justification obligatoire
    c.post(f"/triage/{a1.id}/action", data={"action": "faux_positif", "analyse": "scan interne autorisé"})
    assert db.session.get(Alerte, a1.id).statut == "faux_positif"
    l2 = User.query.filter_by(username="l2").first()
    c.post(f"/triage/{a2.id}/action", data={"action": "transferer", "assignee_id": l2.id})
    assert db.session.get(Alerte, a2.id).assignee_id == l2.id


# ------------------------------------------------------------------ API REST
def test_api(app, connecte):
    anonyme = app.test_client()
    assert anonyme.get("/api/stats").status_code == 401
    c = connecte("l2")
    s = c.get("/api/stats").get_json()
    assert "alertes_par_gravite" in s and s["incidents_ouverts"] == 1
    assert c.get("/api/alertes").get_json()["total"] == 0
    assert c.get("/api/incidents").get_json()["resultats"][0]["titre"] == "Brute force SSH"


# ------------------------------------------------------------------ sécurité
def test_csrf_actif(app):
    app.config["CSRF_ENABLED"] = True
    c = app.test_client()
    assert c.post("/login", data={"username": "l1", "password": "pw"}).status_code == 400
    page = c.get("/login").data.decode()
    token = re.search(r'name="csrf-token" content="(\w+)"', page).group(1)
    assert c.post("/login", data={"username": "l1", "password": "pw", "csrf_token": token}).status_code == 302


def test_limitation_tentatives_login(app):
    from app.security import reinitialiser_limites
    reinitialiser_limites()
    c = app.test_client()
    for _ in range(5):
        assert c.post("/login", data={"username": "l1", "password": "mauvais"}).status_code == 200
    assert c.post("/login", data={"username": "l1", "password": "pw"}).status_code == 429
    reinitialiser_limites()


def test_open_redirect_bloque(app):
    c = app.test_client()
    r = c.post("/login?next=https://evil.example", data={"username": "l1", "password": "pw"})
    assert r.status_code == 302 and "evil.example" not in r.headers["Location"]


def test_mot_de_passe_faible_refuse(app, connecte):
    from app.models import User
    c = connecte("adm")
    c.post("/utilisateurs/creer", data={"username": "nv", "nom_complet": "N", "email": "n@x.t",
                                         "role": "analyste_l1", "password": "court1"})
    assert User.query.filter_by(username="nv").first() is None
