"""Le bilan d'une cible : tous les outils lancés dessus, regroupés en un seul bilan.

Demande d'Anass (28/11/2026) : lancer plusieurs outils sur une cible (un par un, en
combo, à la main, ou dans leur propre interface comme ZAP) puis que Vigie RÉUNISSE tout
en un seul bilan en français, recoupé et sans doublons.

1. **Ranger** : chaque lancement est gardé dans `resultats/<cible>/<date>_<outil>.json`
   (Lancer un outil, Combos, Outils manuels, import d'un rapport ZAP). Avant, le
   résultat d'un outil était perdu à la fermeture de Vigie.
2. **Traduire** : chaque sortie devient des « trouvailles » au même format
   {genre, cle, niveau, texte} (sous-domaine, page, porte ouverte, faille, technologie,
   compte, domaine imitateur). Les traducteurs existants sont réutilisés (audit_actif,
   ports, spiderfoot, combos).
3. **Regrouper** : une trouvaille vue par plusieurs outils n'apparaît qu'une fois, avec
   « vu par » (le recoupement) et le niveau le plus grave.
4. **Rapport** : les points à corriger deviennent des constats du rapport habituel
   (rapport.py), avec la note et l'onglet Conséquences quand la clé existe.

Rien n'est lancé ici : ce module ne fait que lire ce que les garde-fous ont déjà laissé
passer. Le rapport dit si des résultats viennent d'outils actifs (autorisation ou propre
cible) ; il est toujours relu par Anass avant envoi.
"""
import datetime
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import xml.etree.ElementTree as ET

from . import audit_actif, combos, lancer_seul, ports, spiderfoot
from .modeles import CRITIQUE, IMPORTANT, INFO, OK, ORDRE, Constat

DOSSIER = "resultats"
_NOM_SUR = re.compile(r"[^a-z0-9@._-]+")


# --- 1. Ranger ------------------------------------------------------------------------

def cle_cible(cible):
    """Le nom du dossier d'une cible : « https://www.a.fr/x » -> « www.a.fr »."""
    texte = (cible or "").strip().lower()
    if "@" not in texte:
        texte = lancer_seul.hote(texte) or texte
    texte = _NOM_SUR.sub("_", texte).strip("._")
    return texte[:120] or "sans-cible"


def enregistrer(dossier, outil, cible, sortie, erreurs="", depuis="", garde="passif",
                commande="", reussi=True, en_plus=None):
    """Garde un lancement pour le bilan. Renvoie le chemin du fichier écrit.
    `en_plus` : champs gardés avec (titre et capture d'un bloc de la collecte manuelle)."""
    if not dossier:
        return ""
    quand = datetime.datetime.now()
    rep = os.path.join(dossier, cle_cible(cible))
    os.makedirs(rep, exist_ok=True)
    nom = f"{quand:%Y%m%d-%H%M%S}_{_NOM_SUR.sub('-', outil.lower())}"
    chemin = os.path.join(rep, nom + ".json")
    n = 1
    while os.path.exists(chemin):
        n += 1
        chemin = os.path.join(rep, f"{nom}-{n}.json")
    donnees = {"outil": outil, "cible": cible, "quand": quand.isoformat(timespec="seconds"),
               "depuis": depuis, "garde": garde or "passif", "commande": commande,
               "reussi": bool(reussi), "sortie": sortie or "", "erreurs": erreurs or ""}
    for cle, valeur in (en_plus or {}).items():
        donnees.setdefault(cle, valeur)
    with open(chemin, "w", encoding="utf-8") as fichier:
        json.dump(donnees, fichier, ensure_ascii=False)
    return chemin


def cibles(dossier):
    """[(cible, nombre de lancements, dernier)] des cibles qui ont des résultats."""
    if not dossier or not os.path.isdir(dossier):
        return []
    sortie = []
    for nom in sorted(os.listdir(dossier)):
        rep = os.path.join(dossier, nom)
        if not os.path.isdir(rep):
            continue
        fichiers = sorted(f for f in os.listdir(rep) if f.endswith(".json"))
        if fichiers:
            sortie.append((nom, len(fichiers), fichiers[-1][:15]))
    return sortie


def lancements(dossier, cible):
    """Les lancements gardés pour une cible ET ses sous-domaines, du plus récent au plus
    ancien. Chacun a en plus « id » (son nom de fichier, pour le décocher)."""
    cle = cle_cible(cible)
    trouves = []
    for nom, _, _ in cibles(dossier):
        if nom != cle and not nom.endswith("." + cle):
            continue
        rep = os.path.join(dossier, nom)
        for fichier in os.listdir(rep):
            if not fichier.endswith(".json"):
                continue
            try:
                with open(os.path.join(rep, fichier), encoding="utf-8") as f:
                    donnees = json.load(f)
            except (OSError, ValueError):
                continue
            donnees["id"] = f"{nom}/{fichier}"
            trouves.append(donnees)
    return sorted(trouves, key=lambda d: d.get("quand", ""), reverse=True)


# --- 2. Traduire chaque sortie en trouvailles ----------------------------------------
# Trouvaille = (genre, cle, niveau, texte). Deux trouvailles de même (genre, cle) sont la
# même chose vue par deux outils.

GENRES = {
    "faille": "Points relevés par les outils",
    "porte": "Portes ouvertes sur Internet",
    "imitation": "Domaines qui imitent le vôtre",
    "techno": "Technologies repérées",
    "adresse": "Adresses IP de la cible",
    "sous-domaine": "Sous-domaines",
    "page": "Pages du site",
    "compte": "Comptes trouvés",
}
ORDRE_GENRES = list(GENRES)


def _par_fichier(traducteur, texte, suffixe=".txt"):
    """Les traducteurs existants lisent un fichier : on leur en donne un, temporaire."""
    with tempfile.NamedTemporaryFile("w", suffix=suffixe, delete=False,
                                     encoding="utf-8") as tmp:
        tmp.write(texte or "")
    try:
        return traducteur(tmp.name)
    except Exception:
        return []
    finally:
        os.unlink(tmp.name)


def _jsonl(texte):
    for ligne in (texte or "").splitlines():
        ligne = ligne.strip()
        if ligne.startswith("{"):
            try:
                yield json.loads(ligne)
            except ValueError:
                continue


def _nuclei(sortie, cible):
    for res in _jsonl(sortie):
        info = res.get("info") or {}
        niveau = audit_actif.GRAVITE.get((info.get("severity") or "unknown").lower(), INFO)
        nom = info.get("name") or res.get("template-id") or "point relevé"
        ou = res.get("matched-at") or res.get("host") or ""
        debut = "Nuclei a relevé" if niveau == INFO else "Faille connue détectée"
        yield ("faille", f"nuclei:{res.get('template-id', nom)}:{ou}", niveau,
               f"{debut} : {nom}" + (f" ({ou})" if ou else ""))


def _lignes_traduites(nom_traducteur, suffixe=".txt"):
    def lire(sortie, cible):
        for niveau, texte in _par_fichier(audit_actif.TRADUCTEURS[nom_traducteur], sortie,
                                          suffixe):
            if niveau != OK:
                yield ("faille", f"{nom_traducteur}:{texte.lower()}", niveau, texte)
    return lire


# Une porte vue DEPUIS INTERNET ne se lit pas comme sur le Wi-Fi de la maison
# (ports.PORTS) : 80/443 sont le site lui-même, une base de données ouverte est grave.
PORTS_INTERNET = {
    21: (IMPORTANT, "partage de fichiers à l'ancienne (FTP)",
         "Les mots de passe y circulent en clair : à remplacer par SFTP."),
    22: (INFO, "accès à distance du serveur (SSH)",
         "Normal sur un serveur, à protéger par clé plutôt que par mot de passe."),
    23: (CRITIQUE, "accès à distance sans chiffrement (Telnet)",
         "Tout passe en clair, mot de passe compris : à fermer immédiatement."),
    25: (OK, "réception des e-mails (SMTP)", "Normal pour un serveur de messagerie."),
    53: (INFO, "annuaire DNS", "Normal pour un serveur DNS ; sinon, à fermer."),
    80: (OK, "le site web (sans chiffrement)",
         "Normal s'il renvoie vers la version chiffrée (https)."),
    110: (IMPORTANT, "relève des e-mails sans chiffrement (POP3)",
          "Les mots de passe de messagerie circulent en clair."),
    143: (IMPORTANT, "relève des e-mails sans chiffrement (IMAP)",
          "Les mots de passe de messagerie circulent en clair."),
    443: (OK, "le site web chiffré (https)", "Normal."),
    465: (OK, "envoi d'e-mails chiffré", "Normal pour un serveur de messagerie."),
    587: (OK, "envoi d'e-mails", "Normal pour un serveur de messagerie."),
    993: (OK, "relève des e-mails chiffrée (IMAP)", "Normal."),
    995: (OK, "relève des e-mails chiffrée (POP3)", "Normal."),
    1433: (CRITIQUE, "base de données (SQL Server) ouverte sur Internet",
           "Une base de données ne doit jamais répondre à tout Internet."),
    2082: (IMPORTANT, "administration de l'hébergement (cPanel)",
           "La page d'administration est visible de tous : cible des essais de mots de "
           "passe."),
    2083: (IMPORTANT, "administration de l'hébergement (cPanel)",
           "La page d'administration est visible de tous : cible des essais de mots de "
           "passe."),
    2086: (IMPORTANT, "administration du serveur (WHM)",
           "La page d'administration est visible de tous."),
    2087: (IMPORTANT, "administration du serveur (WHM)",
           "La page d'administration est visible de tous."),
    3306: (CRITIQUE, "base de données (MySQL) ouverte sur Internet",
           "Une base de données ne doit jamais répondre à tout Internet."),
    5432: (CRITIQUE, "base de données (PostgreSQL) ouverte sur Internet",
           "Une base de données ne doit jamais répondre à tout Internet."),
    6379: (CRITIQUE, "base de données (Redis) ouverte sur Internet",
           "Souvent sans mot de passe : n'importe qui peut lire ou effacer."),
    8080: (INFO, "deuxième site web ou page d'administration",
           "À vérifier : souvent une page oubliée."),
    8443: (INFO, "page d'administration chiffrée",
           "À vérifier : elle ne doit pas être ouverte à tout Internet."),
    27017: (CRITIQUE, "base de données (MongoDB) ouverte sur Internet",
            "Souvent sans mot de passe : n'importe qui peut lire ou effacer."),
}
# Les portes où un logiciel web répond : sa version visible = « versions_visibles ».
_PORTS_WEB = {80, 443, 8000, 8080, 8443, 8888}


def _sur_internet(qui):
    """True sauf pour une adresse privée (VM de labo, réseau de la maison)."""
    try:
        return not ipaddress.ip_address(qui).is_private
    except ValueError:
        return True


def _porte(qui, port, cible, detail=""):
    """La trouvaille « porte ouverte », lue comme vue d'Internet si la cible y est."""
    table = ports.PORTS
    if _sur_internet(qui) and _sur_internet(cible):
        table = {**ports.PORTS, **PORTS_INTERNET}
    niveau, quoi, pourquoi = table.get(port, ports.INCONNU)
    detail = f" ({detail})" if detail else ""
    return ("porte", f"{qui}:{port}", niveau,
            f"{qui} : porte {port} ouverte, {quoi}{detail}. {pourquoi}")


# --- Une porte = une ligne, toutes machines réunies (Anass, 13/12/2026) ----------------
# Sur pavillon-noir.tech, le résumé disait « 2 portes ouvertes » (Nmap) et la liste en
# montrait 10 (Naabu, 5 portes × 2 machines). Désormais : une ligne par porte, qui nomme
# ses machines, et chaque porte dit si Nmap (qui la reteste et parle au service) la
# confirme. Une porte vue par Naabu seul, que Nmap a retestée sans la voir ouverte, reste
# affichée avec sa gravité mais « à vérifier » (jamais un point grave sur l'avis d'un
# seul outil réseau).
_CLE_PORTE = re.compile(r"^(?P<qui>.+):(?P<port>\d+)$")


def nmap_vu(liste):
    """Ce que Nmap a vu dans ces lancements ({"outil", "sortie"}) :
    {"lu": bool, "machines": {machine ou IP testée}, "ouvertes": {(machine, porte)},
     "produits": {(machine, porte): logiciel}}. Machine = nom ET adresse IP."""
    vu = {"lu": False, "machines": set(), "ouvertes": set(), "produits": {}}
    for lancement in liste:
        sortie = lancement.get("sortie") or ""
        if (lancement.get("outil") or "").strip().lower() != "nmap" or "<nmaprun" not in sortie:
            continue
        try:
            appareils = _par_fichier(ports.lire_nmap, sortie, ".xml")
        except Exception:  # noqa: BLE001 : une sortie coupée ne casse rien
            continue
        for a in appareils:
            noms = {n.lower() for n in (a["nom"], a["ip"]) if n}
            if not noms:
                continue
            vu["lu"] = True
            vu["machines"] |= noms
            for p in a["ports"]:
                for n in noms:
                    vu["ouvertes"].add((n, p["port"]))
                    if p.get("produit"):
                        vu["produits"][(n, p["port"])] = p["produit"]
    return vu


def liste_machines(machines, cible=""):
    """« a.fr et www.a.fr », « 3 machines (a, b, c) » : la cible d'abord."""
    machines = sorted(dict.fromkeys(machines), key=lambda m: (m != cible, m.count("."), m))
    if len(machines) == 1:
        return machines[0]
    if len(machines) == 2:
        return f"{machines[0]} et {machines[1]}"
    return (f"{len(machines)} machines (" + ", ".join(machines[:4])
            + (" …" if len(machines) > 4 else "") + ")")


def grouper_portes(portes, cible, nmap):
    """Les trouvailles « porte » ({"cle": "machine:porte", "niveau", "texte", "outils"})
    réunies en une ligne par numéro de porte. Chaque ligne garde sa gravité et dit :
    "machines", "port", "confirmee" (Nmap la voit ouverte sur au moins une machine),
    "a_verifier" (Naabu seul, Nmap l'a retestée sans la voir, ou aucun Nmap lisible)."""
    par_port = {}
    autres = []
    for t in portes:
        m = _CLE_PORTE.match(t.get("cle") or "")
        if not m:
            autres.append(t)
            continue
        port = int(m["port"])
        g = par_port.setdefault(port, {"machines": [], "outils": [], "niveau": t["niveau"]})
        if m["qui"] not in g["machines"]:
            g["machines"].append(m["qui"])
        for o in t["outils"]:
            if o not in g["outils"]:
                g["outils"].append(o)
        if ORDRE[t["niveau"]] < ORDRE[g["niveau"]]:
            g["niveau"] = t["niveau"]
    sortie = []
    for port, g in par_port.items():
        machines = g["machines"]
        _, _, niveau, _ = _porte(machines[0], port, cible)
        table = {**ports.PORTS, **PORTS_INTERNET} if (_sur_internet(machines[0])
                                                      and _sur_internet(cible)) else ports.PORTS
        _, quoi, pourquoi = table.get(port, ports.INCONNU)
        confirmees = [q for q in machines if (q.lower(), port) in nmap["ouvertes"]]
        produit = next((nmap["produits"][(q.lower(), port)] for q in machines
                        if (q.lower(), port) in nmap["produits"]), "")
        detail = f" ({produit})" if produit else ""
        par_nmap = any(o.lower() == "nmap" for o in g["outils"])
        testees = [q for q in machines if q.lower() in nmap["machines"]]
        texte = (f"Porte {port} ouverte sur {liste_machines(machines, cible)} : "
                 f"{quoi}{detail}. {pourquoi}")
        a_verifier = False
        if not confirmees and not par_nmap:
            a_verifier = True
            seuls = " et ".join(g["outils"]) or "un seul outil"
            if testees:
                texte += (f" À vérifier : vue par {seuls} seulement ; Nmap l'a retestée et "
                          "ne la voit pas ouverte.")
            else:
                texte += f" À vérifier : vue par {seuls} seulement."
        elif confirmees and len(confirmees) < len(machines) and testees:
            texte += f" Nmap la confirme sur {liste_machines(confirmees, cible)}."
        sortie.append({"genre": "porte", "cle": f"porte:{port}", "niveau": g["niveau"],
                       "texte": texte, "outils": g["outils"], "machines": machines,
                       "port": port, "confirmee": bool(confirmees or par_nmap),
                       "a_verifier": a_verifier})
    return sortie + autres


# Quoi faire pour une porte, en clair. {machines} = les machines concernées.
ACTIONS_PORTES = {
    23: "Faire fermer la porte 23 (Telnet) sur {machines} : demander à l'hébergeur de "
        "couper Telnet. Pour administrer le serveur, utiliser SSH à la place.",
    21: "Remplacer le FTP par SFTP (transfert chiffré) et faire fermer la porte 21 sur "
        "{machines}.",
    110: "Ne garder que la relève d'e-mails chiffrée (IMAPS 993, POP3S 995) et faire fermer "
         "{portes} sur {machines} : à régler chez l'hébergeur de la messagerie, puis "
         "vérifier que les téléphones et ordinateurs utilisent bien la version chiffrée.",
    3389: "Fermer le bureau à distance (porte 3389) sur {machines} et passer par un VPN.",
}
ACTIONS_PORTES[143] = ACTIONS_PORTES[110]
_PAR_DEFAUT_PORTE = ("Faire fermer {portes} sur {machines} si personne ne s'en sert, sinon "
                     "la réserver aux adresses de l'entreprise.")


def action_porte(groupes, cible=""):
    """L'action pour une ou plusieurs portes de même genre (110 + 143 = une seule action)."""
    portes = sorted({g["port"] for g in groupes})
    machines = liste_machines(sorted({m for g in groupes for m in g["machines"]}), cible)
    nom = (f"la porte {portes[0]}" if len(portes) == 1 else
           "les portes " + ", ".join(map(str, portes[:-1])) + f" et {portes[-1]}")
    modele = ACTIONS_PORTES.get(portes[0], _PAR_DEFAUT_PORTE)
    texte = modele.format(machines=machines, portes=nom)
    if all(g.get("a_verifier") for g in groupes):
        texte = (f"Vérifier si {nom} est vraiment ouverte (Nmap ne l'a pas confirmée), et si "
                 "oui : " + texte[0].lower() + texte[1:])
        if len(portes) > 1:
            texte = texte.replace("est vraiment ouverte", "sont vraiment ouvertes").replace(
                "ne l'a pas confirmée", "ne les a pas confirmées")
    return texte


def resume_portes(groupes, cible, nmap):
    """La phrase qui compte comme la liste : « Nmap confirme 1 porte ouverte (80) sur
    a.fr et www.a.fr. Naabu en voit 4 autres que Nmap ne confirme pas (21, 23, 110, 143) :
    à vérifier. » Vide s'il n'y a aucune porte."""
    groupes = [g for g in groupes if g.get("port") is not None]
    if not groupes:
        return ""
    sures = sorted((g for g in groupes if not g["a_verifier"]), key=lambda g: g["port"])
    doutes = sorted((g for g in groupes if g["a_verifier"]), key=lambda g: g["port"])
    machines = sorted({m for g in groupes for m in g["machines"]})

    def n_portes(n):
        return f"{n} porte{'s' if n > 1 else ''} ouverte{'s' if n > 1 else ''}"

    def numeros(liste):
        return ", ".join(str(g["port"]) for g in liste)

    phrases = []
    if sures:
        qui = "Nmap confirme" if nmap["lu"] else "Vigie voit"
        phrases.append(f"{qui} {n_portes(len(sures))} ({numeros(sures)}) sur "
                       f"{liste_machines(sorted({m for g in sures for m in g['machines']}), cible)}.")
    if doutes:
        outils = sorted({o for g in doutes for o in g["outils"]})
        debut = (f"{' et '.join(outils)} en voi{'ent' if len(outils) > 1 else 't'} "
                 f"{len(doutes)} autre{'s' if len(doutes) > 1 else ''}" if sures else
                 f"{' et '.join(outils)} voi{'ent' if len(outils) > 1 else 't'} "
                 f"{n_portes(len(doutes))}")
        m_doutes = sorted({m for g in doutes for m in g["machines"]})
        m_sures = sorted({m for g in sures for m in g["machines"]})
        ou = ("sur les mêmes machines" if sures and m_doutes == m_sures
              else f"sur {liste_machines(m_doutes, cible)}")
        phrases.append(f"{debut} ({numeros(doutes)}) {ou}"
                       + (", que Nmap ne confirme pas" if nmap["lu"] else "")
                       + " : à vérifier.")
    if len(machines) > 1 and not phrases:
        return ""
    return " ".join(phrases)


def nom_logiciel(texte):
    """« Apache httpd 2.4.58 », « Apache/2.4.58 (Ubuntu) » -> « apache » : la même clé
    de technologie quel que soit l'outil qui l'a vue (Nmap, SpiderFoot, ZAP, WhatWeb)."""
    premier = re.split(r"[/\s(]", (texte or "").strip(), maxsplit=1)[0]
    return premier.lower().strip(" ,;:")


def _version_visible(texte):
    return bool(re.search(r"\d+\.\d+", texte or ""))


def _versions_visibles(logiciel):
    return ("faille", "versions_visibles", INFO,
            f"Le serveur affiche le nom et la version de son logiciel ({logiciel}) : un "
            "attaquant sait quelles failles connues essayer.")


def _nmap(sortie, cible):
    if "<nmaprun" not in (sortie or ""):
        return
    for appareil in _par_fichier(ports.lire_nmap, sortie, ".xml"):
        qui = appareil["nom"] or appareil["ip"]
        if appareil["ip"]:
            yield ("adresse", appareil["ip"], INFO,
                   appareil["ip"] + (f" ({appareil['nom']})" if appareil["nom"] else ""))
        for p in appareil["ports"]:
            yield _porte(qui, p["port"], cible, p["produit"])
            if p["produit"]:
                yield ("techno", nom_logiciel(p["produit"]), INFO,
                       f"Logiciel sur la porte {p['port']} : {p['produit']}")
                if p["port"] in _PORTS_WEB and _version_visible(p["produit"]):
                    yield _versions_visibles(p["produit"])


def _naabu(sortie, cible):
    for enr in _jsonl(sortie):
        port = enr.get("port")
        if isinstance(port, dict):
            port = port.get("Port") or port.get("port")
        if not isinstance(port, int):
            continue
        qui = enr.get("host") or enr.get("ip") or cible
        yield _porte(qui, port, cible)


# Les événements SpiderFoot qui sont des problèmes, en français.
_SF_PROBLEMES = {
    "AFFILIATE_INTERNET_NAME_HIJACKABLE": (CRITIQUE, "sous_domaines",
                                           "Sous-domaine qui peut être repris par un pirate"),
    "SSL_CERTIFICATE_EXPIRED": (CRITIQUE, "certificat", "Certificat expiré"),
    "SSL_CERTIFICATE_EXPIRING": (IMPORTANT, "certificat", "Certificat bientôt expiré"),
    "SSL_CERTIFICATE_MISMATCH": (IMPORTANT, "certificat",
                                 "Certificat qui ne correspond pas au nom du site"),
}
# Le certificat est une seule chose : un problème de certificat = une seule ligne (la
# plus grave), quel que soit l'outil (SpiderFoot, tlsx…). Clé = celle des Conséquences.
_UNE_SEULE_LIGNE = {"certificat"}


def _spiderfoot(sortie, cible):
    for ev in spiderfoot.evenements(sortie):
        code, donnee = ev["code"], ev["data"]
        if code in _SF_PROBLEMES:
            niveau, cle, texte = _SF_PROBLEMES[code]
            if cle not in _UNE_SEULE_LIGNE:
                cle = f"{cle}:{donnee.lower()}"
            yield ("faille", cle, niveau, f"{texte} : {donnee}")
        elif code in ("IP_ADDRESS", "IPV6_ADDRESS"):
            yield ("adresse", donnee.lower(), INFO, donnee.lower())
        elif code.startswith(("BLACKLISTED_", "MALICIOUS_")) and "AFFILIATE" not in code \
                and "COHOST" not in code:
            yield ("faille", f"liste_noire:{donnee.lower()}", IMPORTANT,
                   f"Sur une liste noire (spam, virus ou hameçonnage) : {donnee}")
        elif code == "SIMILARDOMAIN":
            yield ("imitation", donnee.lower(), INFO, donnee.lower())
        elif code == "TCP_PORT_OPEN" and ":" in donnee:
            qui, port = donnee.rsplit(":", 1)
            if port.isdigit():
                yield _porte(qui, int(port), cible)
        elif code == "WEBSERVER_BANNER":
            yield ("techno", nom_logiciel(donnee), INFO, f"Serveur web : {donnee}")
            if _version_visible(donnee):
                yield _versions_visibles(donnee)


def _dnstwist(sortie, cible):
    try:
        lignes = json.loads(sortie or "[]")
    except ValueError:
        return
    for enr in lignes if isinstance(lignes, list) else []:
        domaine = (enr.get("domain") or enr.get("domain-name") or "").lower()
        if domaine and enr.get("fuzzer") != "*original" and domaine != cible:
            yield ("imitation", domaine, INFO, domaine)


# WhatWeb : « Apache[2.4.58], WordPress[6.4], Country[FR] ». On garde les technologies.
_WHATWEB = re.compile(r"([A-Za-z][\w .-]{1,40})\[([^\]]{0,80})\]")
_PAS_TECHNO = {"country", "ip", "title", "redirectlocation", "uncommonheaders", "cookies",
               "httponly", "email", "html5", "script", "strict-transport-security",
               "x-frame-options", "x-xss-protection", "meta-author", "open-graph-protocol",
               "frame", "object", "passwordfield", "x-ua-compatible", "via-proxy", "meta-refresh"}


def _whatweb(sortie, cible):
    for nom, valeur in _WHATWEB.findall(lancer_seul.outils.sans_couleurs(sortie or "")):
        nom = nom.strip().split(" ")[-1]
        if nom.lower() in _PAS_TECHNO or nom.isdigit() or "." in nom or "/" in nom:
            continue
        if nom.lower() == "httpserver":
            yield ("techno", nom_logiciel(valeur), INFO, f"Serveur web : {valeur}")
        else:
            texte = f"{nom} {valeur}".strip() if re.match(r"^[\d.]+$", valeur) else nom
            yield ("techno", nom.lower(), INFO, texte)


# Une faille connue citée par un outil que Vigie ne sait pas encore lire (sortie collée à
# la main : ARTEX, Unlighthouse…) : gardée « pour info », à vérifier à la relecture.
_CVE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.I)


def _cves(sortie, cible):
    vus = []
    for annee, numero in _CVE.findall(sortie or ""):
        code = f"CVE-{annee}-{numero}"
        if code not in vus:
            vus.append(code)
    for code in vus[:30]:
        yield ("faille", code.lower(), INFO,
               f"Faille connue citée : {code} (à vérifier : Vigie ne lit pas encore cet "
               "outil en détail)")


def _pseudos(sortie, cible):
    for site, url in combos.profils(sortie).items():
        yield ("compte", site, INFO, f"{site} : {url}")


def _trufflehog(sortie, cible):
    """TruffleHog sur les fichiers publics du site : UNE ligne pour tous les secrets
    (clé « secret_expose », même fiche de Conséquences), jamais leur valeur."""
    from . import secrets_site
    donnees = secrets_site.lire(sortie) or {}
    secrets = donnees.get("secrets") or []
    if not secrets:
        return
    genres = ", ".join(sorted({s["genre"] for s in secrets})[:6])
    ou = ", ".join(dict.fromkeys(s["url"] for s in secrets))
    yield ("faille", "secret_expose", CRITIQUE,
           f"{len(secrets)} clé{'s' if len(secrets) > 1 else ''} secrète"
           f"{'s' if len(secrets) > 1 else ''} ou mot{'s' if len(secrets) > 1 else ''} de "
           f"passe lisible{'s' if len(secrets) > 1 else ''} dans les fichiers publics du "
           f"site ({genres}) : {ou[:300]}")


LECTEURS = {
    "trufflehog": _trufflehog,
    "nuclei": _nuclei, "nikto": _lignes_traduites("nikto"),
    "tlsx": _lignes_traduites("tlsx"), "sslscan": _lignes_traduites("sslscan", ".xml"),
    "nmap": _nmap, "naabu": _naabu, "spiderfoot": _spiderfoot, "dnstwist": _dnstwist,
    "whatweb": _whatweb, "consensus": _pseudos, "sherlock": _pseudos, "maigret": _pseudos,
    "social analyzer": _pseudos,
}
# Ces outils listent des noms et des adresses : sous-domaines et pages en sont tirés.
_SANS_ADRESSES = {"consensus", "sherlock", "maigret", "social analyzer", "holehe", "dnstwist", "zap",
                  "owasp zap"}
# ZAP lancé par Vigie s'appelle « OWASP ZAP » (registre) ; importé à la main, « ZAP ».
_NOMS_ZAP = {"zap", "owasp zap"}


def trouvailles(lancement, cible):
    """Les trouvailles d'un lancement gardé (liste de tuples, doublons possibles)."""
    outil = (lancement.get("outil") or "").lower()
    sortie = lancement.get("sortie") or ""
    if outil in _NOMS_ZAP:
        # Un ZAP lancé sans rapport (ancien lancement « Lancer un outil », ZAP arrêté…)
        # a gardé son texte d'écran : rien à lire, mais ça ne doit pas casser le bilan.
        try:
            return list(lire_zap(sortie, cible))
        except (ImportImpossible, ET.ParseError):
            return []
    sortie_propre = lancer_seul.outils.sans_couleurs(sortie)
    resultat = []
    lecteur = LECTEURS.get(outil)
    if lecteur:
        resultat += list(lecteur(sortie_propre, cible))
    else:
        resultat += list(_cves(sortie_propre, cible))
    if outil not in _SANS_ADRESSES and "@" not in cible:
        domaine = cle_cible(cible)
        for nom in combos.sous_domaines(domaine, sortie_propre) - {domaine}:
            resultat.append(("sous-domaine", nom, INFO, nom))
        for url in combos.adresses_web(sortie_propre):
            if lancer_seul.hote(url).endswith(domaine):
                resultat.append(("page", url, INFO, url))
    return resultat


# --- Import d'un rapport ZAP (JSON ou XML « traditionnel ») ---------------------------
# Les alertes ZAP les plus courantes, en français. La clé de conséquences (quand Vigie
# en a une) relie l'alerte à l'onglet Conséquences du rapport.
ZAP_FR = {
    "10020": ("cadre", "Le site peut être affiché dans un autre site (piège au clic)",
              "Ajouter l'en-tête X-Frame-Options ou la règle frame-ancestors."),
    "10021": ("nosniff", "Le navigateur peut mal deviner le type des fichiers",
              "Ajouter l'en-tête X-Content-Type-Options: nosniff."),
    "10038": ("csp", "Aucune politique de contenu (CSP) : les scripts injectés passent",
              "Ajouter l'en-tête Content-Security-Policy."),
    "10035": ("hsts", "Le site n'impose pas le chiffrement (HSTS absent)",
              "Ajouter l'en-tête Strict-Transport-Security."),
    "10036": ("versions_visibles", "Le serveur affiche sa version",
              "Masquer la version dans l'en-tête Server."),
    "10037": ("versions_visibles", "Le site affiche sa technologie (X-Powered-By)",
              "Retirer l'en-tête X-Powered-By."),
    "10010": ("", "Cookie lisible par un script (HttpOnly absent)",
              "Ajouter l'option HttpOnly aux cookies."),
    "10011": ("", "Cookie envoyé sans chiffrement (Secure absent)",
              "Ajouter l'option Secure aux cookies."),
    "10054": ("", "Cookie sans protection SameSite",
              "Ajouter l'option SameSite=Lax aux cookies."),
    "10202": ("", "Formulaire sans jeton anti-falsification (CSRF)",
              "Ajouter un jeton anti-CSRF aux formulaires."),
    "10098": ("", "Le site autorise d'autres sites à lire ses données (CORS trop large)",
              "Restreindre l'en-tête Access-Control-Allow-Origin."),
    "10063": ("", "Pas de politique de permissions (caméra, micro, position…)",
              "Ajouter l'en-tête Permissions-Policy."),
    "10017": ("", "Le site charge des scripts depuis d'autres sites",
              "Héberger les scripts soi-même ou ajouter un contrôle d'intégrité (SRI)."),
    "10027": ("", "Commentaires suspects dans le code des pages",
              "Retirer les commentaires techniques des pages publiées."),
    "10096": ("", "Dates techniques visibles dans les pages", ""),
    "10015": ("", "Pages sensibles gardées en cache par le navigateur",
              "Ajouter Cache-Control: no-store aux pages privées."),
    "40012": ("", "Faille XSS (injection de script) réfléchie", "Filtrer les entrées."),
    "40014": ("", "Faille XSS (injection de script) persistante", "Filtrer les entrées."),
    "40018": ("", "Faille d'injection SQL (accès à la base de données)",
              "Utiliser des requêtes préparées."),
    "90033": ("", "Cookie valable sur trop de sous-domaines", "Restreindre le domaine du cookie."),
}
_ZAP_NIVEAU = {"3": CRITIQUE, "2": IMPORTANT, "1": INFO, "0": INFO}


class ImportImpossible(ValueError):
    """Le fichier donné n'est pas un rapport ZAP lisible (raison en français)."""


def _alertes_zap(texte):
    """[(pluginid, nom, riskcode, [adresses], [preuves])] d'un rapport ZAP JSON ou XML.
    La preuve (« evidence ») est le morceau de page lu par ZAP, ex. « Apache/2.4.58 »."""
    texte = (texte or "").strip()
    alertes = []
    if texte.startswith("{"):
        try:
            donnees = json.loads(texte)
        except ValueError:
            raise ImportImpossible("Le fichier ressemble à du JSON mais il est abîmé.")
        sites = donnees.get("site") or []
        for site in sites if isinstance(sites, list) else [sites]:
            if not isinstance(site, dict):
                continue
            for a in site.get("alerts") or []:
                if not isinstance(a, dict):
                    continue
                instances = [i for i in a.get("instances") or [] if isinstance(i, dict)]
                adresses = [i.get("uri", "") for i in instances]
                preuves = [i.get("evidence", "") for i in instances if i.get("evidence")]
                alertes.append((str(a.get("pluginid", "")), a.get("alert") or a.get("name")
                                or "", str(a.get("riskcode", "1")), adresses, preuves))
    elif "<OWASPZAPReport" in texte[:500]:
        # Fichier enregistré par ZAP sur la machine d'Anass. ElementTree ne charge pas
        # les entités externes (Python 3.7.1+).
        racine = ET.fromstring(texte)  # nosemgrep
        for a in racine.iter("alertitem"):
            adresses = [u.text or "" for u in a.iter("uri")]
            preuves = [p.text for p in a.iter("evidence") if p.text]
            alertes.append(((a.findtext("pluginid") or ""),
                            a.findtext("alert") or a.findtext("name") or "",
                            a.findtext("riskcode") or "1", adresses, preuves))
    else:
        raise ImportImpossible(
            "Ce n'est pas un rapport ZAP. Dans ZAP : menu « Rapport » → « Générer un "
            "rapport », modèle « Traditional JSON Report » (ou XML), puis choisis ce "
            "fichier ici.")
    return alertes


# Alertes dont la preuve est le nom d'un logiciel (en-tête Server, X-Powered-By).
_ZAP_LOGICIEL = {"10036", "10037"}


def lire_zap(texte, cible=""):
    """Les trouvailles d'un rapport ZAP : ses alertes en français, les logiciels qu'il a
    vus dans les en-têtes, et les pages de la cible où il a relevé quelque chose."""
    pages = set()
    for pluginid, nom, risque, adresses, preuves in _alertes_zap(texte):
        cle, francais, _ = ZAP_FR.get(pluginid, ("", "", ""))
        niveau = _ZAP_NIVEAU.get(risque, INFO)
        ou = f" ({len(set(adresses))} page{'s' if len(set(adresses)) > 1 else ''})" \
            if adresses else ""
        texte_fr = francais or f"ZAP a relevé : {nom} (nom anglais de ZAP)"
        yield ("faille", cle or f"zap:{pluginid or nom.lower()}", niveau, texte_fr + ou)
        if pluginid in _ZAP_LOGICIEL:
            for preuve in sorted(set(preuves))[:3]:
                preuve = preuve.split(":", 1)[-1].strip() if ":" in preuve[:20] else preuve
                if nom_logiciel(preuve):
                    yield ("techno", nom_logiciel(preuve), INFO, f"Logiciel annoncé : {preuve}")
        pages.update(a for a in adresses if a.startswith(("http://", "https://")))
    domaine = cle_cible(cible) if cible else ""
    for url in sorted(pages):
        if domaine and lancer_seul.hote(url).endswith(domaine):
            yield ("page", url.split("#")[0], INFO, url.split("#")[0])


def importer_zap(dossier, cible, texte):
    """Garde un rapport ZAP comme un lancement de la cible. Lève ImportImpossible."""
    cible = (cible or "").strip()
    if not cible:
        raise ImportImpossible("Indique la cible que ZAP a analysée (exemple : "
                               "pavillon-noir.tech).")
    nombre = len(_alertes_zap(texte))
    enregistrer(dossier, "ZAP", cible, texte, depuis="Import d'un rapport ZAP",
                garde="rapport ZAP importé (scan fait dans ZAP)")
    return nombre


# --- 3. Regrouper -----------------------------------------------------------------------

def regrouper(liste, cible):
    """Le bilan commun d'une liste de lancements.

    Renvoie {"genres": {genre: [{"texte", "niveau", "outils", "cle"}]}, "phrases": [...],
    "actifs": [gardes des lancements non passifs], "outils": [...]}.
    """
    vus = {}                                    # (genre, cle) -> trouvaille regroupée
    outils_vus = []
    illisibles = []
    for lancement in liste:
        outil = lancement.get("outil") or "?"
        if outil not in outils_vus:
            outils_vus.append(outil)
        # Une sortie qu'un lecteur ne comprend pas ne doit jamais vider tout le bilan
        # (ni le rapport) : on la saute et on le dit.
        try:
            lues = trouvailles(lancement, cible)
        except Exception:  # noqa: BLE001
            illisibles.append(outil)
            continue
        for genre, cle, niveau, texte in lues:
            t = vus.setdefault((genre, cle), {"genre": genre, "cle": cle, "niveau": niveau,
                                              "texte": texte, "outils": []})
            if outil not in t["outils"]:
                t["outils"].append(outil)
            if ORDRE[niveau] < ORDRE[t["niveau"]]:
                t["niveau"], t["texte"] = niveau, texte
    genres = {}
    for t in vus.values():
        genres.setdefault(t["genre"], []).append(t)
    nmap = nmap_vu(liste)
    resume = ""
    if genres.get("porte"):
        # Une porte = une ligne (toutes machines), confirmée ou non par Nmap.
        genres["porte"] = grouper_portes(genres["porte"], cible, nmap)
        resume = resume_portes(genres["porte"], cible, nmap)
    for genre in genres:
        genres[genre].sort(key=lambda t: (ORDRE[t["niveau"]], -len(t["outils"]), t["texte"]))
    phrases = []
    if liste:
        phrases.append(f"{len(liste)} lancement{'s' if len(liste) > 1 else ''} réuni"
                       f"{'s' if len(liste) > 1 else ''}, par {len(outils_vus)} outil"
                       f"{'s' if len(outils_vus) > 1 else ''} : {', '.join(outils_vus)}.")
    if resume:
        phrases.append(resume)
    graves = [t for t in genres.get("faille", []) + genres.get("porte", [])
              if t["niveau"] in (CRITIQUE, IMPORTANT)]
    if graves:
        critiques = sum(1 for t in graves if t["niveau"] == CRITIQUE)
        phrases.append(f"{len(graves)} point{'s' if len(graves) > 1 else ''} à corriger"
                       + (f", dont {critiques} grave{'s' if critiques > 1 else ''}"
                          if critiques else "") + ".")
    elif liste:
        phrases.append("Aucun point grave relevé par ces outils.")
    recoupes = sum(1 for t in vus.values() if len(t["outils"]) > 1)
    if len(outils_vus) > 1:
        phrases.append(f"{recoupes} trouvaille{'s' if recoupes > 1 else ''} vue"
                       f"{'s' if recoupes > 1 else ''} par plusieurs outils (recoupée"
                       f"{'s' if recoupes > 1 else ''}).")
    seuls = sum(1 for t in graves if len(t["outils"]) == 1)
    if seuls and len(outils_vus) > 1:
        phrases.append(f"{seuls} point{'s' if seuls > 1 else ''} à corriger vu"
                       f"{'s' if seuls > 1 else ''} par un seul outil : à confirmer à la "
                       "relecture.")
    if illisibles:
        phrases.append("Sortie illisible, laissée de côté : " + ", ".join(illisibles)
                       + ". Relance cet outil si ses résultats comptent.")
    actifs = sorted({l.get("garde") for l in liste if l.get("garde") not in ("", "passif", None)})
    return {"genres": genres, "phrases": phrases, "actifs": actifs, "outils": outils_vus}


# --- 4. Vers le rapport habituel -------------------------------------------------------

_BLOC = {"faille": "Exposition", "porte": "Réseau et postes"}


def constats(regroupe):
    """Les constats du rapport : les points à corriger, les ports, et une ligne par genre
    utile au dirigeant (sous-domaines, imitations, technologies), hors note."""
    sortie = []
    for genre in ("faille", "porte"):
        for t in regroupe["genres"].get(genre, []):
            if t["niveau"] == OK:
                continue
            cle = t["cle"] if ":" not in t["cle"] else \
                "bilan_" + hashlib.sha1(t["cle"].encode()).hexdigest()[:10]
            correction = ""
            for pluginid, (cle_zap, _, conseil) in ZAP_FR.items():
                if t["cle"] in (cle_zap, f"zap:{pluginid}") and conseil:
                    correction = conseil
                    break
            if genre == "porte" and t.get("port") is not None:
                correction = action_porte([t], cible=t["machines"][0])
            vu = ", ".join(t["outils"])
            explication = f"Vu par : {vu}." + (" Un seul outil l'a vu : à confirmer à la "
                                              "relecture." if len(t["outils"]) == 1
                                              and t["niveau"] != INFO
                                              and not t.get("a_verifier") else "")
            # Une porte que Nmap ne confirme pas : affichée, mais hors note.
            sortie.append(Constat(bloc=_BLOC[genre], niveau=t["niveau"], titre=t["texte"],
                                  explication=explication, correction=correction, cle=cle,
                                  sources=list(t["outils"]),
                                  hors_note=t["niveau"] == INFO or bool(t.get("a_verifier"))))
    resumes = {
        "imitation": ("domaines_imitateurs", "domaine{s} qui imite{nt} le vôtre"),
        "sous-domaine": ("sous_domaines", "sous-domaine{s} visible{s} sur Internet"),
        "techno": ("technos_whatweb", "technologie{s} repérée{s}"),
        "compte": ("comptes_pseudo", "compte{s} trouvé{s}"),
    }
    for genre, (cle, modele) in resumes.items():
        liste = regroupe["genres"].get(genre, [])
        if not liste:
            continue
        n = len(liste)
        titre = f"{n} " + modele.format(s="s" if n > 1 else "", nt="nt" if n > 1 else "")
        exemples = ", ".join(t["texte"] for t in liste[:8]) + (" …" if n > 8 else "")
        outils = sorted({o for t in liste for o in t["outils"]})
        sortie.append(Constat(bloc="Exposition", niveau=INFO, titre=titre,
                              explication=f"{exemples}. Vu par : {', '.join(outils)}.",
                              cle=cle, sources=outils, hors_note=True))
    return sortie


def faire_rapport(regroupe, cible, sortie="rapports", societe=""):
    """Écrit le rapport (technique + dirigeant) du bilan. Renvoie le nom du dossier."""
    from . import rapport
    date = datetime.date.today().isoformat()
    autorisation = None
    if regroupe["actifs"]:
        autorisation = {"bilan": "Résultats d'outils actifs : " + " ; ".join(regroupe["actifs"]),
                        "signee": any("autorisation signée" in g for g in regroupe["actifs"])}
    brut = {"bilan": {"outils": regroupe["outils"], "phrases": regroupe["phrases"]}}
    resultat = rapport.construire(societe or cible, cible, date, constats(regroupe), brut,
                                  [], autorisation)
    nom = re.sub(r"[^a-z0-9_-]", "_", cle_cible(cible)) + f"_bilan_{date}"
    rapport.ecrire(resultat, os.path.join(sortie, nom))
    return nom
