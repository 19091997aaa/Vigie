"""Les contrôles de messagerie que Vigie fait lui-même, en complément de checkdmarc.

Demande d'Anass (01/12/2026) : le combo « Protection des e-mails d'un domaine » était trop
léger (checkdmarc + dnstwist). checkdmarc, lancé avec --check-mx-tls, couvre déjà SPF (et
son nombre de recherches DNS), DMARC, MTA-STS, TLS-RPT, BIMI, DNSSEC et le chiffrement des
serveurs de réception (STARTTLS + certificat). Il manque deux choses qu'aucun outil
installé ne fait proprement :

1. **DKIM** (la signature des e-mails) : son nom (« sélecteur ») n'est pas publié, il
   faut le deviner. Vigie essaie les noms des grands services (Google, Microsoft 365,
   OVH, Brevo, Mailchimp, Proton…) et regarde la force de la clé trouvée.
2. **Listes noires** (DNSBL) : les adresses des serveurs mail du domaine sont-elles
   signalées comme envoyeuses de spam ? (Spamhaus, SpamCop, PSBL, Mailspike, Barracuda.)

Tout est **passif** : de simples questions DNS publiques, rien n'est envoyé au domaine
testé, aucun e-mail. Pas de test de « relais ouvert » : il enverrait des commandes au
serveur mail, qui appartient presque toujours à un hébergeur (OVH, Google…) et pas au
client, même quand le domaine est le sien.

Chaque liste noire est d'abord vérifiée avec son adresse de test (127.0.0.2, toujours
« listée ») : une liste qui ne répond pas, ou qui refuse les questions venant de résolveurs
publics (Spamhaus répond alors 127.255.255.254), est dite « pas pu vérifier », jamais
« propre ». Une réponse hors de 127.x (box qui redirige les noms inconnus) est ignorée.

    python3 -m vigie messagerie pavillon-noir.tech      # JSON (lu par lectures._vigie_mail)
"""
import base64
import concurrent.futures
import ipaddress
import json
import socket
import sys

from . import reseau

NOM_OUTIL = "Vigie e-mails"

# Sélecteurs DKIM courants. Le nom est choisi par le service d'envoi : on ne peut que
# deviner. Ceux des services les plus utilisés par les TPE françaises d'abord.
SELECTEURS_DKIM = [
    "google",                                  # Google Workspace
    "selector1", "selector2",                  # Microsoft 365
    "default", "dkim", "mail", "email", "smtp", "key1", "key2", "dkim1", "dkim2",
    "k1", "k2", "k3",                          # Mailchimp / Mandrill
    "s1", "s2", "s1024", "s2048",              # SendGrid et autres
    "mandrill", "mailjet", "sib", "brevo", "mailo", "zoho", "zmail",
    "protonmail", "protonmail2", "protonmail3",  # Proton Mail
    "fm1", "fm2", "fm3",                       # Fastmail
    "ovh", "ovhmo", "gm1", "gm2",              # OVH, Gandi
    "s1-ionos", "s2-ionos",                    # IONOS
    "mxvault", "everlytickey1", "everlytickey2", "cm", "hs1", "hs2", "x",
]

# Les listes noires interrogées : (zone, nom lisible). Gratuites pour un usage modéré.
LISTES_NOIRES = [
    ("zen.spamhaus.org", "Spamhaus"),
    ("bl.spamcop.net", "SpamCop"),
    ("psbl.surriel.com", "PSBL"),
    ("bl.mailspike.net", "Mailspike"),
    ("b.barracudacentral.org", "Barracuda"),
]
# Réponses de Spamhaus qui veulent dire « je refuse de répondre » (résolveur public,
# trop de questions…), pas « listé ».
_REFUS = {"127.255.255.252", "127.255.255.254", "127.255.255.255"}


def _txt(nom):
    try:
        return reseau.dns(nom, "TXT")
    except reseau.ErreurReseau:
        return None


def _bits_cle(p):
    """Taille approximative d'une clé RSA publiée (p=...), ou None si illisible."""
    try:
        brut = base64.b64decode(p + "=" * (-len(p) % 4))
    except (ValueError, TypeError):
        return None
    # SubjectPublicKeyInfo : ~162 octets pour 1024 bits, ~294 pour 2048, ~550 pour 4096.
    n = len(brut)
    if n < 100:
        return 512
    if n < 200:
        return 1024
    if n < 400:
        return 2048
    return 4096


def _lire_dkim(selecteur, enregistrements):
    for valeur in enregistrements or []:
        if "p=" not in valeur and "v=DKIM1" not in valeur:
            continue
        tags = {}
        for morceau in valeur.replace(" ", "").split(";"):
            if "=" in morceau:
                cle, _, val = morceau.partition("=")
                tags[cle.strip().lower()] = val.strip()
        p = tags.get("p", "")
        algo = tags.get("k", "rsa").lower()
        cle = {"selecteur": selecteur, "algorithme": algo, "revoquee": not p}
        if p and algo == "rsa":
            cle["bits"] = _bits_cle(p)
        return cle
    return None


def dkim(domaine):
    """{"trouves": [{"selecteur", "algorithme", "bits", "revoquee"}], "essayes", "erreur"}."""
    trouves, erreurs = [], 0

    def un(selecteur):
        return selecteur, _txt(f"{selecteur}._domainkey.{domaine}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for selecteur, reponse in pool.map(un, SELECTEURS_DKIM):
            if reponse is None:
                erreurs += 1
                continue
            cle = _lire_dkim(selecteur, reponse)
            if cle:
                trouves.append(cle)
    resultat = {"trouves": trouves, "essayes": len(SELECTEURS_DKIM)}
    if erreurs == len(SELECTEURS_DKIM):
        resultat["erreur"] = "DNS injoignable"
    return resultat


def _adresses_mx(domaine):
    """{nom du serveur mail : [adresses IPv4]} (IPv6 : les listes noires IPv4 seulement)."""
    try:
        mx = reseau.dns(domaine, "MX")
    except reseau.ErreurReseau:
        return None
    serveurs = {}
    for ligne in mx:
        nom = ligne.split()[-1].rstrip(".").lower()
        if not nom:                    # « 0 . » : le domaine refuse tout e-mail
            continue
        try:
            adresses = [a for a in reseau.dns(nom, "A") if _ipv4(a)]
        except reseau.ErreurReseau:
            adresses = []
        serveurs[nom] = adresses
    return serveurs


def _ipv4(texte):
    try:
        return ipaddress.ip_address(texte).version == 4
    except ValueError:
        return False


def _question_liste(nom):
    """Les réponses 127.x à un nom de liste noire, par le DNS de la machine (Spamhaus
    refuse les résolveurs publics), puis par les résolveurs publics en secours."""
    try:
        _, _, adresses = socket.gethostbyname_ex(nom)
    except (socket.gaierror, socket.herror, UnicodeError, OSError):
        adresses = None
    if adresses is None:
        try:
            adresses = reseau.dns(nom, "A")
        except reseau.ErreurReseau:
            return None
    return [a for a in adresses if a.startswith("127.")]


def _inverse(ip):
    return ".".join(reversed(ip.split(".")))


def listes_noires(domaine, serveurs=None):
    """{"serveurs": {nom: [ip]}, "listes": [{"nom", "zone", "etat", "listees": [ip]}]}.
    etat : "ok" (vérifiée, rien), "listee", "inconnu" (pas pu vérifier)."""
    serveurs = _adresses_mx(domaine) if serveurs is None else serveurs
    if serveurs is None:
        return {"erreur": "DNS injoignable", "serveurs": {}, "listes": []}
    ips = sorted({ip for adresses in serveurs.values() for ip in adresses})
    listes = []
    if not ips:
        return {"serveurs": serveurs, "listes": listes}

    def une(liste):
        zone, nom = liste
        test = _question_liste(f"2.0.0.127.{zone}")
        if not test or set(test) <= _REFUS:
            return {"nom": nom, "zone": zone, "etat": "inconnu", "listees": [],
                    "raison": "la liste ne répond pas depuis cette machine"
                              if not test else "la liste refuse de répondre (résolveur public)"}
        listees, doute = [], False
        for ip in ips:
            reponse = _question_liste(f"{_inverse(ip)}.{zone}")
            if reponse is None:
                doute = True
            elif reponse and not set(reponse) <= _REFUS:
                listees.append(ip)
            elif reponse:
                doute = True
        etat = "listee" if listees else ("inconnu" if doute else "ok")
        return {"nom": nom, "zone": zone, "etat": etat, "listees": listees}

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(LISTES_NOIRES)) as pool:
        listes = list(pool.map(une, LISTES_NOIRES))
    return {"serveurs": serveurs, "listes": listes}


def verifier(domaine):
    """Le résultat complet, tel qu'écrit en JSON par la commande."""
    domaine = (domaine or "").strip().lower().strip(".")
    serveurs = _adresses_mx(domaine)
    return {"outil": NOM_OUTIL, "domaine": domaine, "dkim": dkim(domaine),
            "listes_noires": listes_noires(domaine, serveurs)}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("Indique un nom de domaine, par exemple : pavillon-noir.tech", file=sys.stderr)
        return 2
    print(json.dumps(verifier(argv[0]), ensure_ascii=False, indent=2))
    return 0
