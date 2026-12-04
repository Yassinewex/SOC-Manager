import io
import json


def test_health_endpoint(app):
    c = app.test_client()
    r = c.get("/health")
    assert r.status_code == 200
    assert r.get_json()["status"] == "ok"


def test_ioc_enrichi_et_correlation(app, connecte):
    from app import db
    from app.models import Alerte, IOC
    a = Alerte(source_detection="wazuh", description="Connexion suspecte", ip_concernee="203.0.113.99", gravite="elevee")
    db.session.add(a)
    db.session.commit()

    c = connecte("l2")
    r = c.post("/iocs/", data={
        "type": "ip",
        "valeur": "203.0.113.99",
        "menace": "C2 CobaltStrike",
        "technique_mitre": "T1071",
        "confiance": "95",
        "source": "misp",
    }, follow_redirects=True)
    assert r.status_code == 200
    ioc = IOC.query.filter_by(valeur="203.0.113.99").first()
    assert ioc is not None and ioc.confiance == 95

    r2 = c.post(f"/iocs/{ioc.id}/correler", follow_redirects=True)
    assert r2.status_code == 200
    assert ioc in a.iocs


def test_import_suricata_et_creation_incident(app, connecte):
    from app.models import FluxReseau, Incident
    eve_line = json.dumps({
        "event_type": "alert",
        "src_ip": "198.51.100.42",
        "dest_ip": "192.168.56.10",
        "src_port": 54321,
        "dest_port": 22,
        "proto": "TCP",
        "alert": {"signature": "ET SCAN Potential SSH Scan", "signature_id": 2001219, "severity": 2}
    })
    c = connecte("l2")
    r = c.post("/pcap/importer-suricata", data={
        "eve_file": (io.BytesIO(eve_line.encode("utf-8")), "eve.json")
    }, content_type="multipart/form-data", follow_redirects=True)
    assert r.status_code == 200
    flux = FluxReseau.query.filter_by(ip_src="198.51.100.42").first()
    assert flux is not None and flux.suspect is True

    r2 = c.post(f"/pcap/flux/{flux.id}/creer-incident", follow_redirects=True)
    assert r2.status_code == 200
    assert flux.incident_id is not None
    assert Incident.query.get(flux.incident_id) is not None
