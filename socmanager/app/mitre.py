"""Référentiel MITRE ATT&CK (extrait Enterprise) — module pur, sans dépendance base de données."""
import re

TECHNIQUES = {
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1018": ("Remote System Discovery", "Discovery"),
    "T1087": ("Account Discovery", "Discovery"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1566": ("Phishing", "Initial Access"),
    "T1078": ("Valid Accounts", "Initial Access / Persistence"),
    "T1133": ("External Remote Services", "Initial Access"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1003": ("OS Credential Dumping", "Credential Access"),
    "T1555": ("Credentials from Password Stores", "Credential Access"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", "Lateral Movement"),
    "T1021.004": ("Remote Services: SSH", "Lateral Movement"),
    "T1550": ("Use Alternate Authentication Material", "Lateral Movement"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.001": ("PowerShell", "Execution"),
    "T1204": ("User Execution", "Execution"),
    "T1053": ("Scheduled Task/Job", "Execution / Persistence"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1136": ("Create Account", "Persistence"),
    "T1543": ("Create or Modify System Process", "Persistence"),
    "T1547": ("Boot or Logon Autostart Execution", "Persistence"),
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1070": ("Indicator Removal", "Defense Evasion"),
    "T1070.001": ("Clear Windows Event Logs", "Defense Evasion"),
    "T1562": ("Impair Defenses", "Defense Evasion"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1071.004": ("Application Layer Protocol: DNS", "Command and Control"),
    "T1095": ("Non-Application Layer Protocol", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1571": ("Non-Standard Port", "Command and Control"),
    "T1572": ("Protocol Tunneling", "Command and Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1499": ("Endpoint Denial of Service", "Impact"),
    "T1498": ("Network Denial of Service", "Impact"),
}

RE_TECH = re.compile(r"^T\d{4}(\.\d{3})?$")


def normaliser(valeur):
    """'t1110 ' -> 'T1110' ; retourne None si vide, lève ValueError si le format est invalide."""
    v = (valeur or "").strip().upper()
    if not v:
        return None
    if not RE_TECH.match(v):
        raise ValueError(f"Identifiant MITRE invalide : « {valeur} » (attendu : T1110 ou T1110.001)")
    return v


def nom(tid):
    t = TECHNIQUES.get((tid or "").upper())
    return t[0] if t else ""


def tactique(tid):
    t = TECHNIQUES.get((tid or "").upper())
    return t[1] if t else ""


def libelle(tid):
    if not tid:
        return "—"
    n = nom(tid)
    return f"{tid} — {n}" if n else tid


def liste():
    return [dict(id=k, nom=v[0], tactique=v[1]) for k, v in sorted(TECHNIQUES.items())]


# Suggestions automatiques (mots-clés de description d'alerte -> technique)
INDICES = [
    (("brute force", "échecs d'authentification", "failed password", "multiple authentication failures"), "T1110"),
    (("utilisateur inexistant", "invalid user"), "T1110.001"),
    (("balayage de ports", "port scan", "nmap", "et scan"), "T1046"),
    (("domaine suspect", "c2", "command and control", "beacon"), "T1071"),
    (("sql", "injection", "exploit"), "T1190"),
    (("/etc/passwd", "compte créé", "account created"), "T1098"),
    (("journal effacé", "event log cleared", "1102"), "T1070.001"),
    (("rdp", "remote desktop"), "T1021.001"),
    (("telnet", "port 4444", "non-standard"), "T1571"),
]


def suggerer(texte):
    t = (texte or "").lower()
    for mots, tid in INDICES:
        if any(m in t for m in mots):
            return tid
    return None
