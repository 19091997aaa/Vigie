"""Traduire les outils d'audit ACTIF en français de patron.

Ces outils (naabu, nuclei, sslscan) touchent la machine visée : Vigie ne les lance
JAMAIS tout seul ni dans le diagnostic gratuit. Ils ne partent que par les « outils
manuels » (manuel.py), après autorisation signée. Ce fichier ne lance rien : il lit
seulement le fichier de sortie déjà produit et le réécrit en clair, comme ports.py
le fait pour Nmap.

    python3 -m vigie.audit_actif naabu  sortie.json
    python3 -m vigie.audit_actif nuclei sortie.jsonl
    python3 -m vigie.audit_actif sslscan sortie.xml
    python3 -m vigie.audit_actif nikto  sortie.txt
    python3 -m vigie.audit_actif katana sortie.jsonl
    python3 -m vigie.audit_actif tlsx   sortie.jsonl
"""
import json
import re
import sys
import xml.etree.ElementTree as ET

from .modeles import CRITIQUE, IMPORTANT, INFO, OK
from .ports import INCONNU, PORTS

ORDRE = {CRITIQUE: 0, IMPORTANT: 1, INFO: 2, OK: 3}


def _lignes_triees(lignes):
    """lignes : [(niveau, texte)]. Trié du plus grave au moins grave, doublons ôtés."""
    vus, propres = set(), []
    for niveau, texte in lignes:
        if texte not in vus:
            vus.add(texte)
            propres.append((niveau, texte))
    return sorted(propres, key=lambda l: ORDRE[l[0]])


# --- naabu : des portes ouvertes sur la cible -------------------------------
def traduire_naabu(chemin):
    """Sortie naabu (-json : un objet par ligne {ip, host, port}) -> français.

    naabu dit seulement QUELLES portes sont ouvertes (pas le service). On réutilise
    le dictionnaire de ports de ports.py pour expliquer chaque porte au dirigeant.
    """
    lignes = []
    with open(chemin, encoding="utf-8") as fichier:
        for brute in fichier:
            brute = brute.strip()
            if not brute:
                continue
            try:
                enregistrement = json.loads(brute)
            except json.JSONDecodeError:
                continue
            port = enregistrement.get("port")
            if isinstance(port, dict):            # certaines versions : {"port": {"Port": 443}}
                port = port.get("Port") or port.get("port")
            if not isinstance(port, int):
                continue
            qui = enregistrement.get("host") or enregistrement.get("ip") or "la cible"
            niveau, quoi, pourquoi = PORTS.get(port, INCONNU)
            lignes.append((niveau, f"{qui} : porte {port}, {quoi}. {pourquoi}"))
    return _lignes_triees(lignes)


# --- nuclei : des failles connues -------------------------------------------
# Gravité nuclei -> niveau Vigie. « info » reste INFO (utile, pas une faille).
GRAVITE = {"critical": CRITIQUE, "high": CRITIQUE, "medium": IMPORTANT,
           "low": INFO, "info": INFO, "unknown": INFO}


def traduire_nuclei(chemin):
    """Sortie nuclei (-jsonl : un résultat par ligne) -> français.

    Chaque ligne est une faille ou un point relevé sur la cible. On garde le nom du
    modèle (ce qui a été trouvé) et l'endroit, en français simple.
    """
    lignes = []
    with open(chemin, encoding="utf-8") as fichier:
        for brute in fichier:
            brute = brute.strip()
            if not brute:
                continue
            try:
                res = json.loads(brute)
            except json.JSONDecodeError:
                continue
            info = res.get("info") or {}
            gravite = (info.get("severity") or "unknown").lower()
            niveau = GRAVITE.get(gravite, INFO)
            nom = info.get("name") or res.get("template-id") or "point relevé"
            ou = res.get("matched-at") or res.get("host") or ""
            detail = f" ({ou})" if ou else ""
            lignes.append((niveau, f"{nom}{detail}"))
    return _lignes_triees(lignes)


# --- sslscan : les versions du chiffrement acceptées ------------------------
FAIBLES = ("RC4", "3DES", "DES", "NULL", "EXP", "ANON", "MD5")
# Protocoles trop vieux : les accepter est un défaut.
VIEUX = {"SSLv2": CRITIQUE, "SSLv3": CRITIQUE, "TLSv1.0": IMPORTANT, "TLSv1.1": IMPORTANT}


def traduire_sslscan(chemin):
    """Sortie sslscan (--xml=-) -> français : vieux protocoles et chiffrements faibles.

    Comme sslyze mais en version active. On signale les protocoles périmés encore
    acceptés et les chiffrements faibles. Rien d'offensif : on lit ce que le serveur
    propose à un visiteur.
    """
    lignes = []
    try:
        racine = ET.parse(chemin).getroot()  # nosemgrep : fichier produit localement
    except ET.ParseError:
        return []
    acceptes_vieux, faibles = [], set()
    for test in racine.iter("protocol"):
        version = f"{test.get('type', '').upper().replace('TLS', 'TLSv').replace('SSL', 'SSLv')}{test.get('version', '')}"
        # Normalise « tls 1.0 » / « ssl 3 » en TLSv1.0 / SSLv3.
        brut = (test.get("type", "") + test.get("version", "")).lower()
        cle = {"tls1.0": "TLSv1.0", "tls1.1": "TLSv1.1", "tls1.2": "TLSv1.2",
               "tls1.3": "TLSv1.3", "ssl2": "SSLv2", "ssl3": "SSLv3"}.get(brut)
        if test.get("enabled") == "1" and cle in VIEUX:
            acceptes_vieux.append(cle)
    for cipher in racine.iter("cipher"):
        if cipher.get("status") in ("accepted", "preferred"):
            nom = (cipher.get("cipher") or "").upper()
            if any(f in nom for f in FAIBLES):
                faibles.add(cipher.get("cipher"))
    for version in sorted(set(acceptes_vieux), key=lambda v: ORDRE[VIEUX[v]]):
        lignes.append((VIEUX[version],
                        f"Le site accepte encore {version}, une version du chiffrement périmée. "
                        "À désactiver : un visiteur peut être forcé de l'utiliser."))
    for nom in sorted(faibles):
        lignes.append((IMPORTANT, f"Chiffrement faible accepté : {nom}. À retirer."))
    if not lignes:
        lignes.append((OK, "Aucune version périmée ni chiffrement faible détecté."))
    return _lignes_triees(lignes)


# --- nikto : ce qu'un scanner de serveur web trouve --------------------------
# Nikto affiche ses constats en lignes « + ... » (sa sortie texte par défaut).
# On ne garde que ces lignes, on les classe et on les dit en français.
# Nikto DÉTECTE, il n'exploite pas.
_NIKTO_GRAVE = ("outdated", "obsolete", "vulnerable", "vulnerability", "cve-", "osvdb",
                "remote file", "sql", "default file", "backup", "exposed", "directory indexing")
_NIKTO_INFO = ("server:", "retrieved", "allowed http methods", "uncommon header",
               "cookie", "ip address", "the site uses")
# Lignes de déroulement (pas des constats) : en-tête, bilan, messages de Nikto lui-même.
_NIKTO_BRUIT = ("target ", "start time", "end time", "0 host", "1 host", "ssl info",
                "root page", "platform:", "error:", "[fail]", "no cgi directories",
                "scan terminated", "host maximum execution time")
_NIKTO_BILAN = re.compile(r"^\d+ (?:requests|items checked)\b", re.I)

# En-têtes de protection : le nom technique et ce qu'il fait, en clair.
_ENTETES_FR = {
    "content-security-policy": "CSP (bloque les scripts piégés)",
    "strict-transport-security": "HSTS (force la connexion chiffrée)",
    "x-content-type-options": "X-Content-Type-Options (empêche de déguiser un fichier)",
    "x-frame-options": "X-Frame-Options (empêche d'afficher le site dans une page piège)",
    "referrer-policy": "Referrer-Policy (ne dit pas aux autres sites d'où vient le visiteur)",
    "permissions-policy": "Permissions-Policy (limite caméra, micro, position)",
}
_NIKTO_FR = [
    (re.compile(r"suggested security header missing:\s*([\w-]+)", re.I),
     lambda m: "Protection absente : "
               + _ENTETES_FR.get(m.group(1).lower(), m.group(1)) + "."),
    (re.compile(r"(?:anti-clickjacking )?x-frame-options header is not present", re.I),
     lambda m: "Protection absente : " + _ENTETES_FR["x-frame-options"] + "."),
    (re.compile(r"x-content-type-options header is not set", re.I),
     lambda m: "Protection absente : " + _ENTETES_FR["x-content-type-options"] + "."),
    (re.compile(r"strict-transport-security http header is not defined", re.I),
     lambda m: "Protection absente : " + _ENTETES_FR["strict-transport-security"] + "."),
    (re.compile(r"x-frame-options header is deprecated", re.I),
     lambda m: "Le site utilise X-Frame-Options, une protection ancienne : la remplacer "
               "par CSP (« frame-ancestors »). Pas urgent."),
    (re.compile(r"^([^:]+?) appears to be outdated \(current is at least ([^)]+)\)", re.I),
     lambda m: f"Logiciel périmé : {m.group(1)} (la version actuelle est au moins "
               f"{m.group(2)}). À mettre à jour."),
    (re.compile(r"^server:\s*(.+)", re.I),
     lambda m: f"Le serveur se présente : {m.group(1)}."
     if "no banner" not in m.group(1).lower() else
     "Le serveur ne dit pas son nom ni sa version : bien."),
    (re.compile(r"retrieved x-powered-by header:\s*(.+)", re.I),
     lambda m: f"Le site affiche la technologie qu'il utilise : {m.group(1)}."),
    (re.compile(r"uncommon header '?([^' ]+)'? found(?:, with contents:\s*(.+))?", re.I),
     lambda m: f"En-tête inhabituel « {m.group(1)} »"
               + (f" : {m.group(2)}" if m.group(2) else "") + "."),
    (re.compile(r"allowed http methods:\s*(.+)", re.I),
     lambda m: f"Actions acceptées par le serveur : {m.group(1)}."),
    (re.compile(r"cookie (\S+) created without the httponly flag", re.I),
     lambda m: f"Le cookie {m.group(1)} peut être lu par un script piégé (option "
               "« httponly » absente)."),
    (re.compile(r"cookie (\S+) created without the secure flag", re.I),
     lambda m: f"Le cookie {m.group(1)} peut passer sans chiffrement (option « secure » "
               "absente)."),
    (re.compile(r"^(/\S*):\s*wordpress login found", re.I),
     lambda m: f"Page de connexion WordPress visible : {m.group(1)}."),
    (re.compile(r"^(/\S*):\s*(?:a )?wordpress (?:was )?found", re.I),
     lambda m: f"Site WordPress repéré ({m.group(1)})."),
    (re.compile(r"^(/\S*):.*(?:may allow directory listing|reveals (?:the root )?directory "
                r"listing|allows indexing)", re.I),
     lambda m: f"Peut-être une liste de fichiers visible ({_court(m.group(1))}) : vieux test "
               "de Nikto, souvent une fausse alerte. À vérifier en ouvrant l'adresse."),
    (re.compile(r"^(/\S*):\s*directory indexing found", re.I),
     lambda m: f"Liste de fichiers visible par tous : {m.group(1)}."),
    (re.compile(r"^(/\S*):\s*(?:this might be interesting|interesting)", re.I),
     lambda m: f"Adresse à regarder de près : {m.group(1)}."),
    (re.compile(r"^(/\S*):\s*(?:admin|administration) (?:login )?(?:page|section)", re.I),
     lambda m: f"Page d'administration visible : {m.group(1)}."),
    (re.compile(r"^(/\S*):\s*xmlrpc", re.I),
     lambda m: f"Porte « XML-RPC » de WordPress ouverte ({m.group(1)}) : souvent visée "
               "pour deviner les mots de passe."),
    (re.compile(r"^(/\S*):\s*.*\b(?:backup|database|db) file", re.I),
     lambda m: f"Fichier de sauvegarde ou de base de données accessible : {m.group(1)}."),
]


def _court(chemin, taille=60):
    return chemin if len(chemin) <= taille else chemin[:taille] + "…"


def _nikto_propre(texte):
    texte = re.sub(r"^\[\d+\]\s*", "", texte.strip())    # « [013587] » (Nikto 2.5+)
    return re.sub(r"\s*See: https?://\S+\s*$", "", texte)  # lien de référence


def nikto_fr(texte):
    """Un constat Nikto (anglais) -> une phrase en français. Un constat non reconnu est
    gardé tel quel, annoncé comme « remarque de Nikto (en anglais) »."""
    texte = _nikto_propre(texte)
    for motif, phrase in _NIKTO_FR:
        trouve = motif.search(texte)
        if trouve:
            return phrase(trouve)
    return f"Remarque de Nikto (en anglais) : {texte}"


def nikto_panne(texte):
    """Nikto répond « tout va bien » (code 0) même quand il n'a rien pu tester (VM,
    30/11/2026 : « a bien tourné » en 0 s). La raison en français, ou ""."""
    texte = texte or ""
    module = re.search(r"Required module not found:\s*(\S+)", texte)
    if module:
        return (f"Il manque à Nikto un morceau dont il a besoin (module Perl « "
                f"{module.group(1)} »). Relance l'installeur de Vigie : il le pose.")
    if re.search(r"Cannot resolve hostname", texte, re.I):
        return ("Nikto ne trouve pas l'adresse du site : le nom est mal écrit, ou la "
                "machine n'a pas Internet à ce moment-là.")
    if re.search(r"No web server found|Unable to connect|Connection refused", texte, re.I) \
            and not re.search(r"Start Time", texte):
        return ("Nikto n'arrive pas à se connecter au site : rien ne répond, ou la "
                "connexion chiffrée échoue. Avec le vieux Nikto d'Ubuntu (2012), c'est "
                "fréquent sur les sites modernes : relance l'installeur de Vigie, il pose "
                "la version officielle à jour.")
    if re.search(r"^\+\s*0 host\(s\) tested", texte, re.M) or \
            ("Nikto v" in texte and not re.search(r"Start Time", texte)):
        return ("Nikto s'est arrêté avant de commencer : il n'a testé aucun site. Le "
                "détail technique dit pourquoi (en anglais).")
    return ""


def traduire_nikto(chemin):
    """Sortie texte de nikto -> français. Chaque constat est une ligne « + ... »."""
    lignes = []
    with open(chemin, encoding="utf-8", errors="replace") as fichier:
        for brute in fichier:
            texte = brute.strip()
            if not texte.startswith("+ "):
                continue
            texte = _nikto_propre(texte[2:])
            bas = texte.lower()
            if not texte or bas.startswith(_NIKTO_BRUIT) or _NIKTO_BILAN.match(texte):
                continue
            if re.search(r"\bmay\b|\bmight\b|reveals .*directory listing|allows indexing",
                         bas):
                niveau = IMPORTANT    # test ancien et incertain : « à vérifier »
            elif any(mot in bas for mot in _NIKTO_GRAVE):
                niveau = CRITIQUE
            elif any(bas.startswith(mot) for mot in _NIKTO_INFO) or "x-frame-options " \
                    "header is deprecated" in bas:
                niveau = INFO
            else:
                niveau = IMPORTANT
            phrase = nikto_fr(texte)
            if all(phrase != deja for _, deja in lignes):   # même constat dit deux fois
                lignes.append((niveau, phrase))
    if not lignes:
        lignes.append((OK, "Nikto n'a rien relevé de notable sur le serveur web."))
    return _lignes_triees(lignes)


# --- katana : la carte du site (pages et points d'entrée) --------------------
def traduire_katana(chemin):
    """Sortie katana (-jsonl) -> français : combien de pages, combien avec formulaire/paramètre."""
    pages, avec_parametre = set(), set()
    with open(chemin, encoding="utf-8") as fichier:
        for brute in fichier:
            brute = brute.strip()
            if not brute:
                continue
            try:
                enr = json.loads(brute)
            except json.JSONDecodeError:
                continue
            demande = enr.get("request") or {}
            url = enr.get("endpoint") or demande.get("endpoint") or enr.get("url") or ""
            if not url:
                continue
            pages.add(url)
            if "?" in url or (demande.get("method") or "GET").upper() == "POST":
                avec_parametre.add(url)
    if not pages:
        return [(OK, "Katana n'a trouvé aucune page accessible à cartographier.")]
    lignes = [(INFO, f"Katana a cartographié {len(pages)} page(s) du site.")]
    if avec_parametre:
        lignes.append((INFO, f"Dont {len(avec_parametre)} avec un formulaire ou un paramètre "
                             "(les endroits à tester en priorité lors d'un audit)."))
    for url in sorted(pages)[:40]:
        lignes.append((INFO, url))
    return lignes


# --- tlsx : l'état du certificat du site ------------------------------------
def traduire_tlsx(chemin):
    """Sortie tlsx (-json) -> français : certificat expiré, auto-signé, mauvais nom, révoqué."""
    lignes = []
    with open(chemin, encoding="utf-8") as fichier:
        for brute in fichier:
            brute = brute.strip()
            if not brute:
                continue
            try:
                enr = json.loads(brute)
            except json.JSONDecodeError:
                continue
            hote = enr.get("host") or enr.get("cn") or "le site"
            if enr.get("expired"):
                fin = enr.get("not_after") or ""
                lignes.append((CRITIQUE, f"{hote} : le certificat est expiré{(' depuis ' + fin) if fin else ''}. "
                                         "Les visiteurs voient une alerte de sécurité."))
            if enr.get("self_signed"):
                lignes.append((IMPORTANT, f"{hote} : certificat auto-signé (non reconnu par les navigateurs)."))
            if enr.get("mismatched"):
                lignes.append((IMPORTANT, f"{hote} : le certificat ne correspond pas au nom du site."))
            if enr.get("revoked"):
                lignes.append((CRITIQUE, f"{hote} : le certificat a été révoqué. À remplacer tout de suite."))
    if not lignes:
        lignes.append((OK, "Le certificat du site est valide (non expiré, bon nom, de confiance)."))
    return _lignes_triees(lignes)


TRADUCTEURS = {"naabu": traduire_naabu, "nuclei": traduire_nuclei, "sslscan": traduire_sslscan,
               "nikto": traduire_nikto, "katana": traduire_katana, "tlsx": traduire_tlsx}


def _principal(argv):
    if len(argv) != 2 or argv[0] not in TRADUCTEURS:
        print("usage : python3 -m vigie.audit_actif {naabu|nuclei|sslscan|nikto|katana|tlsx} <fichier>")
        return 1
    for niveau, texte in TRADUCTEURS[argv[0]](argv[1]):
        print(f"[{niveau}] {texte}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_principal(sys.argv[1:]))
