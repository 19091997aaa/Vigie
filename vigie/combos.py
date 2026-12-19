"""Les combos : plusieurs outils enchaînés sur la même cible, en un seul clic.

Demande d'Anass (28/11/2026) : au lieu de lancer chaque outil à la main dans « Lancer un
outil », choisir un combo (« Vue d'ensemble d'un domaine », « Failles connues »…) et
laisser Vigie lancer les outils l'un après l'autre, puis regrouper ce qu'ils ont trouvé.

Règles :
- Les outils tournent **un par un** (pas en parallèle) et en ligne de commande, sans
  fenêtre : ça ménage la mémoire de la machine.
- Chaque outil passe par les mêmes garde-fous que « Lancer un outil »
  (lancer_seul.preparer) : un outil actif ou offensif ne part que sur une propre cible
  prouvée (mes_cibles.py). Dans un combo passif, un outil actif est **sauté** (avec la
  raison) si la cible n'est pas une des tiennes ; un combo actif est refusé en entier.
- Les combos sur des **personnes** (pseudo, e-mail) demandent de cocher l'accord écrit
  de la personne ; c'est noté au journal.
- **Aucun outil GATE (offensif) dans un combo** : un combo est un enchaînement
  automatique, et les règles d'or l'interdisent (sqlmap reste dans « Lancer un outil »).
- Le regroupement retire les doublons (même sous-domaine, même profil vu par plusieurs
  outils) et dit quel outil a vu quoi : c'est le recoupement.
"""
import re
import urllib.parse

from . import fiches_outils, lancer_seul, registre


# Une étape = (nom de l'outil dans le registre, cible à lui donner).
# « cible » = la cible du combo telle quelle ; « domaine_email » = le domaine d'une adresse.
COMBOS = [
    # Deux niveaux de diagnostic (demande d'Anass, 30/11/2026) : SpiderFoot prenait
    # 17 min à lui seul sur la VM et bloquait tout le combo. Désormais il tourne À PART
    # (sa propre page, en même temps que ZAP et Nmap) et il est coupé au bout du temps
    # maximum en gardant ce qu'il a trouvé : version rapide (10 min) dans le standard,
    # version complète (20 min) dans l'approfondi.
    {"id": "rapport", "titre": "Diagnostic standard : ZAP + Nmap + SpiderFoot rapide",
     "genre": "actif", "cible": "domaine", "rapport": True,
     "but": "Le diagnostic de tous les jours, rapide et fiable : les défauts de réglage "
            "du site (ZAP, sans attaque), les portes ouvertes sur Internet (Nmap) et ce "
            "que les sources publiques les plus rapides savent du domaine (SpiderFoot). "
            "Vigie FUSIONNE ensuite tout en un seul rapport en français : une même chose "
            "vue par plusieurs outils n'apparaît qu'une fois, avec « vu par ».",
     "etapes": [("OWASP ZAP", "cible"), ("Nmap", "cible")],
     "a_part": [("SpiderFoot", "cible", "rapide")],
     "note": "Compte 15 à 20 minutes. SpiderFoot tourne à part, en même temps que les "
             "autres, et il est coupé au bout de 10 minutes s'il n'a pas fini : ce qu'il a "
             "déjà trouvé est gardé. Le rapport (technique + dirigeant) est écrit tout seul "
             "à la fin ; relis-le avant de l'envoyer."},
    {"id": "approfondi", "titre": "Diagnostic approfondi (plus long) : ZAP + Nmap + "
                                  "SpiderFoot complet",
     "genre": "actif", "cible": "domaine", "rapport": True,
     "but": "En option, quand tu as le temps : le diagnostic standard, mais SpiderFoot "
            "interroge ses 25 sources publiques au lieu de 11 (en plus : faux domaines "
            "qui imitent le vrai, DNS passif, d'autres listes noires).",
     "etapes": [("OWASP ZAP", "cible"), ("Nmap", "cible")],
     "a_part": [("SpiderFoot", "cible", "approfondi")],
     "note": "Plus long : compte 20 à 30 minutes. SpiderFoot est coupé au bout de 20 "
             "minutes s'il n'a pas fini ; ce qu'il a déjà trouvé est gardé dans le rapport."},
    # Demande d'Anass (30/11/2026) : « votre e-mail est bien protégé parce qu'il y a ci et
    # ça ». Renforcé le 01/12/2026 (« bien trop léger ») : checkdmarc lit TOUT ce qu'il
    # sait (SPF et sa longueur, DMARC et ses rapports, MTA-STS, TLS-RPT, BIMI, DNSSEC,
    # chiffrement et certificat des serveurs de réception), Vigie cherche la signature
    # DKIM et les listes noires (messagerie.py), dnstwist les domaines sosies. Passif,
    # libre : des questions DNS publiques et une connexion normale aux serveurs mail,
    # aucun e-mail envoyé, pas de test de relais ouvert (le serveur mail appartient
    # presque toujours à un hébergeur, pas au client).
    {"id": "messagerie", "titre": "Protection des e-mails d'un domaine", "genre": "passif",
     "cible": "domaine",
     "but": "Savoir si quelqu'un peut envoyer de faux e-mails au nom de l'entreprise, et si "
            "ses e-mails arrivent bien et voyagent chiffrés : SPF, DMARC, signature DKIM, "
            "chiffrement des serveurs mail (STARTTLS, MTA-STS, TLS-RPT), DNSSEC, listes "
            "noires de spam, et les domaines sosies qui peuvent envoyer des e-mails.",
     # Enrichi le 01/12/2026 (demande d'Anass) : Have I Been Pwned sur le DOMAINE (liste
     # publique, sans clé : le site lui-même a-t-il été piraté ?), puis, seulement si une
     # adresse est donnée ET la case d'accord cochée : Blackbird (comptes de l'adresse) et
     # Have I Been Pwned sur l'adresse (clé facultative). Jamais en diag gratuit.
     "etapes": [("checkdmarc", "cible"), ("Vigie e-mails", "cible"),
                ("dnstwist", "cible"), ("Have I Been Pwned", "cible"),
                ("Blackbird", "adresse"), ("Have I Been Pwned (adresse)", "adresse")],
     "adresse": True,
     "note": "Compte 2 à 5 minutes (jusqu'à 10 avec une adresse). Si ta box bloque la porte "
             "25 (fréquent), le chiffrement des serveurs mail est noté « pas pu vérifier » : "
             "ce n'est pas un défaut. L'adresse est facultative : sans elle, Blackbird et "
             "la recherche de fuites de l'adresse ne tournent pas."},
    # Demande d'Anass (07/12/2026). Passif par défaut : Have I Been Pwned sur le domaine
    # (liste publique, sans clé) et theHarvester (adresses publiques, comptées). Une adresse
    # tapée comme cible : HIBP adresse seulement avec la case d'accord (CNIL). En option
    # avancée, une recherche dark web LIMITÉE (Robin, Darkdump) : case dark web cochée ET
    # (propre cible OU accord écrit) ET Tor lancé ; sinon ils ne partent pas. Jamais dans
    # le diagnostic gratuit. Aucune donnée volée n'est gardée (darkweb.py).
    {"id": "fuites", "titre": "Fuites de données", "genre": "passif",
     "cible": "domaine_ou_email",
     "but": "Savoir si un domaine ou une adresse e-mail apparaît dans des fuites de données "
            "connues (Have I Been Pwned), et combien d'adresses de la société traînent en "
            "ligne (theHarvester). En option avancée : une recherche limitée sur le dark "
            "web (Robin, Darkdump), par Tor.",
     "etapes": [("Have I Been Pwned", "domaine"), ("Have I Been Pwned (adresse)", "email"),
                ("theHarvester", "domaine"), ("Robin (dark web)", "darkweb"),
                ("Darkdump (dark web)", "darkweb")],
     "darkweb": True,
     "note": "Compte 1 à 3 minutes, jusqu'à 30 avec le dark web (Tor est lent). La "
             "recherche dark web ne part que sur tes propres cibles ou avec un accord "
             "écrit, et si Tor tourne sur cet ordinateur. Vigie ne garde aucune donnée "
             "volée : seulement le genre de page et le nombre d'indices."},
    {"id": "domaine", "titre": "Vue d'ensemble d'un domaine", "genre": "passif",
     "cible": "domaine",
     "but": "Trouver tous les sous-domaines (les « adresses » rattachées au site) et les "
            "vérifier, puis la vue d'ensemble de SpiderFoot (DNS, certificats, listes "
            "noires, sous-domaines piratables).",
     "etapes": [("Subfinder", "cible"), ("dnsx", "cible"), ("SpiderFoot", "cible")],
     "note": "SpiderFoot ne part que sur tes propres cibles : sinon il est sauté et les "
             "deux autres tournent quand même. Il est coupé au bout de 10 minutes."},
    {"id": "web", "titre": "Site web et technologies", "genre": "passif",
     "cible": "domaine",
     "but": "Voir si le site répond, avec quoi il est fait (CMS, serveur, extensions), et "
            "ses anciennes pages gardées par les archives d'Internet.",
     "etapes": [("httpx", "cible"), ("WhatWeb", "cible"), ("gau", "cible")]},
    {"id": "exposition", "titre": "Exposition publique", "genre": "passif",
     "cible": "domaine",
     "but": "Les faux sites qui imitent le nom de domaine (typosquatting), puis la vue "
            "d'ensemble de SpiderFoot.",
     "etapes": [("dnstwist", "cible"), ("SpiderFoot", "cible")],
     "note": "uncover (ce que Shodan et Censys ont déjà vu) n'est pas dans ce combo : il "
             "faut des clés payantes de ces services, et Vigie ne sait pas encore le lancer."},
    # Demande d'Anass (07/12/2026) : Consensus devient l'outil principal (il réunit les
    # listes de 19 outils, dont Sherlock, Maigret et user-scanner, sans doublon et avec une
    # note de fiabilité). Osintgram seulement si le pseudo peut être un nom Instagram (il
    # n'est jamais lancé tout seul, voir consensus.OSINTGRAM_PAS_AUTO). Sherlock et Maigret
    # en SECOURS : seulement si Consensus manque, plante ou ne trouve rien, ou si la case
    # « lancer aussi … » est cochée. user-scanner et Social Analyzer quittent ce combo
    # (Consensus contient déjà les vérifications de user-scanner) mais restent dans
    # « Lancer un outil ».
    {"id": "pseudos", "titre": "Comptes d'un pseudo", "genre": "personne",
     "cible": "pseudo",
     "but": "Sur quels sites un pseudo a un compte. Consensus d'abord : il réunit les "
            "listes de 19 outils (Sherlock, Maigret, WhatsMyName…) en une seule recherche, "
            "sans doublon, et dit si chaque compte est sûr ou à vérifier. Sherlock et "
            "Maigret ne tournent qu'en secours, ou si tu coches leur case.",
     "etapes": [("Consensus", "cible"), ("Osintgram", "instagram"),
                ("Sherlock", "secours"), ("Maigret", "secours")],
     "forcer": ("Sherlock", "Maigret"),
     "note": "Compte 5 à 15 minutes. Si Consensus n'est pas installé, Vigie lance "
             "automatiquement Sherlock et Maigret à sa place."},
    {"id": "email", "titre": "Une adresse e-mail", "genre": "personne",
     "cible": "email",
     "but": "Sur quels sites l'adresse est inscrite (Consensus, Holehe, Blackbird), ce que Google "
            "montre publiquement sur elle (GHunt), si elle apparaît dans une fuite de "
            "données connue (Have I Been Pwned, avec une clé), et combien d'adresses "
            "publiques existent sur son domaine (theHarvester, qui compte sans lister).",
     "etapes": [("theHarvester", "domaine_email"), ("Consensus", "cible"),
                ("Holehe", "cible"), ("Blackbird", "cible"), ("GHunt", "cible"),
                ("Have I Been Pwned (adresse)", "cible")],
     "accord": "adresse",
     "note": "La recherche de fuites demande une clé Have I Been Pwned (facultative) : "
             "sans clé, elle est notée « pas vérifiée » et le reste tourne normalement. "
             "GHunt ne part que s'il est relié à un compte Google (page GHunt). "
             "Blackbird ne connaît que ~15 sites pour une adresse (c'est sa liste "
             "complète) ; Holehe en vérifie ~120 et Consensus réunit les listes de "
             "plusieurs outils. "
             "Pour une adresse Gmail, Outlook, Orange… theHarvester n'est pas lancé : "
             "fouiller tout le domaine d'un fournisseur ne dit rien sur la personne."},
    {"id": "failles", "titre": "Failles connues", "genre": "actif",
     "cible": "domaine",
     "but": "Lister les sous-domaines et vérifier que le site répond, puis chercher les "
            "failles connues (Nuclei) et les erreurs de réglage du serveur web (Nikto).",
     "etapes": [("Subfinder", "cible"), ("httpx", "cible"), ("Nuclei", "cible"),
                ("Nikto", "cible")]},
    # Demande d'Anass (07/12/2026) : l'enchaînement classique, où chaque outil reçoit ce
    # que le précédent a trouvé (enchainement.py) : Subfinder -> sous-domaines ; Naabu ->
    # portes ouvertes sur ces noms ; Nmap -> le logiciel derrière CES portes seulement ;
    # Nuclei -> failles connues sur CES services. Actif : propres cibles seulement, et
    # chaque sous-domaine est revérifié un par un avant d'être scanné.
    # Renforcé le 07/12/2026 : Nmap dit le logiciel ET sa version derrière chaque porte,
    # et deux modes au choix sur la carte (MODES_RESEAU, enchainement.regler).
    {"id": "reseau", "titre": "Énumération réseau", "genre": "actif", "cible": "domaine",
     "rapport": True, "modes": "reseau",
     "but": "Faire le tour de ce que le domaine expose sur Internet, en chaîne : Subfinder "
            "trouve les sous-domaines, Naabu cherche leurs portes ouvertes, Nmap dit quel "
            "logiciel répond derrière chaque porte et en quelle version, puis Nuclei "
            "cherche les failles connues sur ces services. Chaque outil travaille sur ce "
            "que le précédent a trouvé.",
     "etapes": [("Subfinder", "cible"), ("Naabu", "sous_domaines"),
                ("Nmap", "portes_ouvertes"), ("Nuclei", "services")],
     "note": "Un sous-domaine qui pointe ailleurs que chez toi (hébergeur, autre service) "
             "est écarté : ce n'est pas ta cible (15 machines au plus). Le rapport est écrit "
             "tout seul à la fin ; relis-le avant de l'envoyer."},
    # Demande d'Anass (07/12/2026) : les secrets laissés en ligne. TruffleHog lit les
    # fichiers PUBLICS du site (pages, scripts : ce que charge un navigateur), Vigie les lui
    # prépare (secrets_site.py) ; theHarvester compte les adresses e-mail publiques ;
    # Nuclei essaie seulement ses modèles « exposures » (.env, .git, sauvegardes, jetons).
    # Actif (Nuclei demande des fichiers qui ne sont pas liés) : propres cibles seulement.
    # Aucun secret n'est essayé (TruffleHog --no-verification) ni gardé en clair.
    {"id": "secrets", "titre": "Secrets exposés", "genre": "actif", "cible": "domaine",
     "but": "Savoir si le site laisse traîner des secrets : clés d'accès ou mots de passe "
            "oubliés dans ses pages et ses scripts (TruffleHog), fichiers sensibles "
            "lisibles par tout le monde (.env, dossier .git, sauvegardes, journaux : "
            "Nuclei), et combien d'adresses e-mail de la société sont publiques "
            "(theHarvester).",
     "etapes": [("TruffleHog", "cible"), ("theHarvester", "cible"), ("Nuclei", "cible")],
     "reglages": {"Nuclei": "secrets"},
     "note": "Compte 5 à 20 minutes. Vigie ne garde jamais un secret trouvé : seulement "
             "son genre (clé AWS, jeton GitHub…) et le fichier où il est. Il n'essaie "
             "jamais de s'en servir."},
    {"id": "endpoints", "titre": "Pages et paramètres cachés", "genre": "actif",
     "cible": "domaine",
     "but": "Parcourir le site pour lister toutes ses pages (Katana), puis chercher les "
            "paramètres cachés qu'elles acceptent (Arjun).",
     "etapes": [("Katana", "cible"), ("Arjun", "cible")],
     "note": "sqlmap (test d'injection) n'est jamais lancé par un combo : c'est un outil "
             "offensif. Si Arjun trouve une page intéressante, lance sqlmap toi-même dans "
             "« Lancer un outil »."},
]

PAR_ID = {c["id"]: c for c in COMBOS}

# Les modes du combo « Énumération réseau » (enchainement.regler les applique).
MODES_RESEAU = {
    "rapide": {"titre": "Rapide",
               "phrase": "Les 1 000 portes les plus courantes. Nmap dit le logiciel et sa "
                         "version derrière chaque porte trouvée. Compte 10 à 40 minutes."},
    "complet": {"titre": "Complet (plus long)",
                "phrase": "Toutes les portes (65 535) de chaque machine. Nmap essaie toutes "
                          "ses façons de reconnaître un logiciel et lance ses vérifications "
                          "sans risque ; Nuclei remonte aussi les failles faibles. Compte 1 "
                          "à 3 heures."},
}
MODES = {"reseau": MODES_RESEAU}

GENRES = {
    "passif": "Passif : libre (informations publiques)",
    "personne": "Sur une personne : avec son accord écrit",
    "actif": "Actif : seulement sur tes propres cibles",
}

ACCORD = ("J'ai l'accord écrit de la personne concernée (ou c'est moi) pour chercher ses "
          "comptes en ligne.")
# Une adresse e-mail : ses comptes ET ses fuites de données. Chercher les adresses d'un
# prospect dans des fuites sans son accord est interdit (CNIL ; recel, art. 321-1).
ACCORD_ADRESSE = ("J'ai l'accord écrit de la personne qui utilise cette adresse (ou c'est "
                  "la mienne) pour chercher ses comptes en ligne et ses fuites de données.")


# Combo « Fuites de données » : l'accord couvre l'adresse (HIBP) ET la recherche dark web
# hors de tes propres cibles.
ACCORD_FUITES = ("J'ai l'accord écrit de l'entreprise ou de la personne concernée (ou c'est "
                 "moi) pour chercher ses fuites de données.")

# Étapes qui reçoivent la sortie des précédentes (voir enchainement.py).
CHAINES = {"sous_domaines", "portes_ouvertes", "services"}
# Étapes « en secours » (combo pseudo) : décidées APRÈS Consensus (consensus.decision_secours).
SECOURS = "secours"


def accord_de(combo):
    """La phrase d'accord à cocher pour ce combo, ou "" s'il n'en faut pas."""
    if combo.get("darkweb"):
        return ACCORD_FUITES
    if combo.get("accord") == "adresse" or combo.get("adresse"):
        return ACCORD_ADRESSE
    return ACCORD if combo["genre"] == "personne" else ""


class Refus(lancer_seul.Refus):
    """Le combo ne peut pas partir : la raison est dite en français."""


def _cible_combo(combo, cible):
    """Vérifie et arrange la cible tapée pour ce combo. Lève Refus sinon."""
    cible = (cible or "").strip()
    if not cible:
        raise Refus("Indique une cible : " + {
            "domaine": "un nom de domaine (exemple : pavillon-noir.tech).",
            "pseudo": "un pseudo (exemple : jean.dupont).",
            "email": "une adresse e-mail (exemple : contact@exemple.fr).",
            "domaine_ou_email": "un nom de domaine ou une adresse e-mail (exemple : "
                                "pavillon-noir.tech)."}[combo["cible"]])
    fiche = {"cible": combo["cible"]}
    if combo["cible"] == "domaine_ou_email":
        fiche = {"cible": "email" if "@" in cible else "domaine"}
    try:
        cible, _ = fiches_outils.adapter_cible(f"Le combo « {combo['titre']} »", cible,
                                               fiche)
    except fiches_outils.CibleInadaptee as erreur:
        raise Refus(str(erreur)) from None
    return cible


def _cible_etape(cible, quoi):
    if quoi in ("domaine_email", "domaine"):
        return cible.split("@", 1)[-1]
    return cible


def _etape_darkweb(nom, cible, accord, darkweb, propre, tor):
    """Une étape dark web (Robin, Darkdump) : ne part que si la case dark web est cochée,
    sur une propre cible ou avec l'accord écrit, et avec Tor. Renvoie l'étape (sautée avec
    sa raison si une condition manque), ou None si la recherche n'est pas demandée."""
    if not darkweb:
        return None
    etape = {"outil": nom, "cible": cible, "propre": False, "saute": False, "raison": "",
             "darkweb": True, "garde": ""}
    raison = ""
    try:
        # La propre cible se juge sur le domaine (une adresse de MON domaine est à moi).
        a_moi = propre(nom, _cible_etape(cible, "domaine")) is True
    except lancer_seul.Refus as erreur:
        a_moi, raison = False, str(erreur)
    if a_moi:
        etape["garde"] = "propre cible"
    elif accord:
        etape["garde"] = "accord écrit"
    else:
        etape.update(saute=True, raison=(
            "Recherche dark web pas lancée : ce n'est pas une de tes propres cibles et la "
            "case d'accord écrit n'est pas cochée." + (" " + raison if raison else "")))
        return etape
    if not tor():
        from . import darkweb as dw
        etape.update(saute=True, raison=dw.SANS_TOR)
        return etape
    try:
        etape["cible"] = lancer_seul.preparer(nom, cible, propre_ok=True)["cible"]
    except lancer_seul.Refus as erreur:
        etape.update(saute=True, raison=str(erreur))
        return etape
    etape["propre"] = True        # autorisation vérifiée ci-dessus (propre ou accord)
    return etape


def mode_de(combo, mode):
    """Le mode choisi pour ce combo (le premier par défaut), ou "" s'il n'a pas de modes."""
    modes = MODES.get(combo.get("modes"), {})
    if not modes:
        return ""
    mode = (mode or "").strip().lower()
    return mode if mode in modes else next(iter(modes))


def preparer(ident, cible, accord=False, propre=None, adresse="", darkweb=False,
             tor=None, forcer=(), mode=""):
    """Tout ce qu'on vérifie AVANT de lancer un combo.

    `propre(nom, cible)` dit si un outil actif peut partir sur cette cible (True), si
    l'outil est passif (False), ou lève lancer_seul.Refus (cible pas à soi).
    `darkweb` : la case « recherche dark web » cochée (combo « fuites ») ; `tor()` dit si
    Tor tourne (par défaut darkweb.tor_disponible). `forcer` : les outils « en secours »
    à lancer quoi qu'il arrive (cases « lancer aussi … », combo pseudo). Renvoie
    {"combo", "cible", "etapes": [{"outil", "cible", "propre", "saute", "raison"}]}.
    Lève Refus si le combo entier ne peut pas partir. `mode` : « rapide » ou « complet »
    pour un combo qui en a (Énumération réseau) ; chaque étape concernée reçoit alors
    « reglage » (enchainement.regler).
    """
    combo = PAR_ID.get(ident)
    if not combo:
        raise Refus("Combo inconnu.")
    from . import enchainement
    mode = mode_de(combo, mode)
    cible = _cible_combo(combo, cible)
    if combo["genre"] == "personne" and not accord:
        raise Refus("Ce combo cherche des informations sur une personne : coche la case "
                    "qui dit que tu as son accord écrit (ou que c'est toi). Sans accord, "
                    "Vigie ne le lance pas.")
    adresse = (adresse or "").strip()
    if adresse and not combo.get("adresse"):
        adresse = ""
    if adresse:
        try:
            adresse, _ = fiches_outils.adapter_cible("L'adresse à vérifier", adresse,
                                                     {"cible": "email"})
        except fiches_outils.CibleInadaptee as erreur:
            raise Refus(str(erreur)) from None
        if not accord:
            raise Refus("Tu as donné une adresse e-mail : Vigie va chercher ses comptes et "
                        "ses fuites de données. Coche la case qui dit que tu as l'accord "
                        "écrit de la personne (ou que c'est ta propre adresse). Sans "
                        "accord, laisse la case de l'adresse vide.")
    propre = propre or (lambda nom, c: False)
    if tor is None:
        from . import darkweb as dw
        tor = dw.tor_disponible
    etapes = []
    for nom, quoi in combo["etapes"]:
        if quoi == "adresse" and not adresse:
            continue                       # adresse facultative : pas donnée, pas lancé
        if quoi == "darkweb":
            etape = _etape_darkweb(nom, cible, accord, darkweb, propre, tor)
            if etape:
                etapes.append(etape)
            continue
        if quoi == "instagram":
            # Osintgram : jamais lancé tout seul (page web, clé payante ou compte Instagram,
            # données des abonnés). L'étape dit seulement pourquoi.
            from . import consensus
            etapes.append({"outil": nom, "cible": cible, "propre": False, "saute": True,
                           "raison": consensus.OSINTGRAM_PAS_AUTO
                           if consensus.ressemble_instagram(cible)
                           else consensus.OSINTGRAM_PAS_INSTAGRAM})
            continue
        if quoi == "email":
            if "@" not in cible:
                continue                   # cible = un domaine : pas d'adresse à vérifier
            if not accord:
                etapes.append({"outil": nom, "cible": cible, "propre": False, "saute": True,
                               "raison": "Fuites de l'adresse pas vérifiées : coche la case "
                                         "d'accord écrit de la personne (ou c'est ta propre "
                                         "adresse). Sans accord, Vigie ne cherche jamais "
                                         "une adresse dans des fuites (CNIL)."})
                continue
        etape = {"outil": nom, "cible": adresse if quoi == "adresse"
                 else _cible_etape(cible, quoi), "propre": False,
                 "saute": False, "raison": ""}
        reglage = combo.get("reglages", {}).get(nom) or mode
        if reglage and enchainement.reglage_connu(nom, reglage):
            etape["reglage"] = reglage
        if quoi == SECOURS:
            etape["secours"] = True
            etape["force"] = nom in set(forcer or ())
        if quoi in CHAINES:
            # Reçoit la sortie des étapes d'avant (enchainement.py) ; vérifié ici sur la
            # cible du combo, puis chaque sous-domaine revérifié au moment du lancement.
            etape["chaine"] = quoi
        fiche = lancer_seul.info(nom)
        try:
            if fiche and fiche.get("famille") == "gate":
                raise lancer_seul.Refus(f"{nom} est offensif : jamais dans un combo.")
            etape["propre"] = propre(nom, etape["cible"])
            prepa = lancer_seul.preparer(nom, etape["cible"], propre_ok=etape["propre"])
            etape["cible"] = prepa["cible"]
        except lancer_seul.Refus as erreur:
            if combo["genre"] == "actif":
                raise Refus(str(erreur)) from None
            etape.update(saute=True, raison=str(erreur))
        etapes.append(etape)
    for nom, quoi, variante in combo.get("a_part", ()):
        # Lancé à part (sa propre page), en même temps que les autres : mêmes garde-fous.
        etape = {"outil": nom, "cible": _cible_etape(cible, quoi), "propre": False,
                 "saute": False, "raison": "", "a_part": True, "variante": variante}
        try:
            etape["propre"] = propre(nom, etape["cible"])
            etape["cible"] = lancer_seul.preparer(nom, etape["cible"],
                                                  propre_ok=etape["propre"])["cible"]
        except lancer_seul.Refus as erreur:
            raise Refus(str(erreur)) from None
        etapes.append(etape)
    if all(e["saute"] for e in etapes):
        raise Refus("Aucun outil de ce combo ne peut partir : "
                    + " ".join(e["raison"] for e in etapes))
    return {"combo": combo, "cible": cible, "etapes": etapes, "adresse": adresse,
            "mode": mode}


def reussi(compte):
    """Même règle que « Lancer un outil » : lancé, sans erreur, et il a écrit quelque chose."""
    return bool(compte.get("lance")) and not compte.get("code") \
        and not compte.get("panne") and bool((compte.get("sortie") or "").strip())


# --- Regroupement des résultats (sans doublons, avec qui a vu quoi) ------------------

_URL = re.compile(r"https?://[^\s\"'<>\]\)]+", re.I)
_HOTE = re.compile(r"(?<![\w.-])((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})"
                   r"(?![\w-])", re.I)
_SANS_COULEUR = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# Adresses qui ne sont pas des profils : sites des outils eux-mêmes, aides…
_PAS_PROFIL = ("github.com/sherlock-project", "github.com/soxoj", "github.com/qeeqbox",
               "github.com/megadose", "maigret", "localhost", "127.0.0.1")


def sous_domaines(domaine, texte):
    """Les noms de machine du domaine (lui compris) cités dans une sortie."""
    domaine = domaine.lower().strip(".")
    trouves = set()
    for nom in _HOTE.findall(_SANS_COULEUR.sub("", texte or "")):
        nom = nom.lower().lstrip("*.").strip(".")
        if nom == domaine or nom.endswith("." + domaine):
            trouves.add(nom)
    return trouves


def adresses_web(texte):
    """Les adresses web (http/https) citées dans une sortie, sans doublon."""
    vues = set()
    for url in _URL.findall(_SANS_COULEUR.sub("", texte or "")):
        vues.add(url.rstrip(".,;:"))
    return vues


def profils(texte):
    """{site : adresse du profil} pour les profils trouvés (une ligne « [+] » ou une URL)."""
    from . import consensus
    if consensus.ressemble(texte):
        # Consensus écrit du JSON plein d'adresses (ses listes d'origine) : on ne garde que
        # ses comptes sûrs, rangés par nom de machine.
        return {(urllib.parse.urlsplit(url).hostname or nom).lower().removeprefix("www."): url
                for nom, url in consensus.comptes_surs(texte).items()}
    trouves = {}
    for ligne in _SANS_COULEUR.sub("", texte or "").splitlines():
        bas = ligne.lower()
        # Sherlock « [-] », user-scanner « [✘] / [!] / [~] » : pas de compte, ou pas de
        # réponse. Seules les lignes « trouvé » donnent un profil.
        if "[-]" in ligne or "not found" in bas or re.match(r"^\s*\[(✘|!|~)\]", ligne) \
                or re.search(r":\s*(error|skipped|not registered|available)\b", bas):
            continue
        for url in _URL.findall(ligne):
            url = url.rstrip(".,;:")
            if any(m in url.lower() for m in _PAS_PROFIL):
                continue
            site = (urllib.parse.urlsplit(url).hostname or "").lower()
            site = site[4:] if site.startswith("www.") else site
            if site:
                trouves.setdefault(site, url)
    return trouves


# --- Fuites de données : une ligne par fuite, avec sa source --------------------------

SOURCE_SURFACE = "surface web"
SOURCE_DARKWEB = "dark web (Robin/Darkdump)"


def _json(texte):
    import json
    texte = (texte or "").strip()
    debut = texte.find("{")
    if debut < 0:
        return None
    try:
        return json.loads(texte[debut:])
    except ValueError:
        return None


def _normal(texte):
    return re.sub(r"[^a-z0-9]", "", (texte or "").lower())


def source_texte(sources):
    """« Source : surface web », « Source : dark web (Robin/Darkdump) » ou les deux."""
    if SOURCE_SURFACE in sources and SOURCE_DARKWEB in sources:
        return f"Source : {SOURCE_SURFACE} et {SOURCE_DARKWEB}"
    return "Source : " + (SOURCE_DARKWEB if SOURCE_DARKWEB in sources else SOURCE_SURFACE)


def fuites_sans_doublon(resultats):
    """Toutes les fuites vues par le combo, UNE ligne par fuite, quel que soit le nombre
    d'outils qui l'ont vue. Une fuite Have I Been Pwned vue aussi sur le dark web (son nom
    est dans le titre d'une page) = la même ligne, avec les deux sources. Deux pages du
    dark web au même titre (Robin et Darkdump) = une seule ligne.

    `resultats` : [{"outil", "reussi", "sortie"}]. Renvoie [{"nom", "detail", "genre"
    ("site", "adresse" ou "dark web"), "sources", "outils", "mots_de_passe", "gravite"}].
    """
    fuites = {}

    def ligne(cle, **valeurs):
        f = fuites.setdefault(cle, {"nom": valeurs["nom"], "detail": valeurs.get("detail", ""),
                                    "genre": valeurs["genre"], "sources": set(),
                                    "outils": set(), "mots_de_passe": False, "gravite": ""})
        f["sources"].add(valeurs["source"])
        f["outils"].add(valeurs["outil"])
        f["mots_de_passe"] |= bool(valeurs.get("mots_de_passe"))
        if valeurs.get("gravite") and not f["gravite"]:
            f["gravite"] = valeurs["gravite"]
        return f

    bons = [r for r in resultats if r.get("reussi")]
    for r in bons:                       # 1. la surface web d'abord (noms de fuites sûrs)
        donnees = _json(r.get("sortie"))
        if not isinstance(donnees, dict) or "genre" not in donnees:
            continue
        for f in donnees.get("fuites") or []:
            detail = ", ".join(f.get("donnees") or [])
            annee = (f.get("date") or "")[:4]
            ligne(_normal(f.get("nom")), nom=f.get("nom") or "?", genre=donnees["genre"],
                  detail=(f"{annee} ({detail})" if annee and detail else annee or detail),
                  source=SOURCE_SURFACE, outil=r["outil"],
                  mots_de_passe=f.get("mots_de_passe"))
            if donnees["genre"] == "adresse":
                fuites[_normal(f.get("nom"))]["genre"] = "adresse"
    connues = [k for k in fuites if len(k) >= 4]
    for r in bons:                       # 2. puis le dark web
        donnees = _json(r.get("sortie"))
        if not isinstance(donnees, dict) or donnees.get("source") != SOURCE_DARKWEB:
            continue
        for m in donnees.get("mentions") or []:
            titre = m.get("titre") or "(sans titre)"
            cle = next((k for k in connues if k in _normal(titre)), None)
            if cle:
                ligne(cle, nom=fuites[cle]["nom"], genre=fuites[cle]["genre"],
                      source=SOURCE_DARKWEB, outil=r["outil"])
                continue
            ligne("dw:" + _normal(titre)[:80], nom=titre, genre="dark web",
                  detail=m.get("genre") or "", source=SOURCE_DARKWEB, outil=r["outil"],
                  gravite=m.get("gravite") or "")
    return sorted(fuites.values(), key=lambda f: (
        {"adresse": 0, "site": 1, "domaine": 1}.get(f["genre"], 2), -len(f["outils"]),
        f["nom"].lower()))


def regrouper(combo, cible, resultats):
    """Le bilan commun d'un combo : ce qui a marché, et les trouvailles sans doublons.

    `resultats` : [{"outil", "reussi", "sortie"}]. Renvoie {"bilan": [phrases],
    "blocs": [{"titre", "lignes": [(chose, [outils qui l'ont vue])], "reste"}]}.
    """
    faits = [r for r in resultats if r.get("lance_par_vigie")]
    bons = [r for r in faits if r.get("reussi")]
    bilan = []
    if faits:
        bilan.append(f"{len(bons)} outil{'s' if len(bons) > 1 else ''} sur {len(faits)} "
                     f"{'ont' if len(bons) > 1 else 'a'} donné un résultat.")
    sautes = [r["outil"] for r in resultats if r.get("saute")]
    if sautes:
        bilan.append("Sautés (voir la raison plus bas) : " + ", ".join(sautes) + ".")
    blocs = []

    def ajouter(titre, trouvailles, unite, max_lignes=60, feminin=False, trier=True):
        # trouvailles : {chose : set(outils)}
        if not trouvailles:
            return
        rangees = (sorted(trouvailles.items(), key=lambda x: (-len(x[1]), x[0])) if trier
                   else list(trouvailles.items()))
        recoupees = sum(1 for _, v in rangees if len(v) > 1)
        e = "e" if feminin else ""
        # « 2 sites différents », « 3 noms de machine différents » (le 1er mot au pluriel).
        mots = unite.split(" ", 1)
        if len(rangees) > 1:
            mots[0] += "s"
        phrase = f"{len(rangees)} {' '.join(mots)} différent{e}{'s' if len(rangees) > 1 else ''}"
        if len(bons) > 1:
            phrase += (f", dont {recoupees} vu{e}{'s' if recoupees > 1 else ''} par "
                       "plusieurs outils (recoupés)" if recoupees else
                       ", chacun vu par un seul outil")
        bilan.append(phrase + ".")
        blocs.append({"titre": titre,
                      "lignes": [(chose, sorted(v)) for chose, v in rangees[:max_lignes]],
                      "reste": max(0, len(rangees) - max_lignes)})

    if combo["cible"] == "domaine":
        hotes, urls = {}, {}
        for r in bons:
            for nom in sous_domaines(cible, r.get("sortie", "")):
                hotes.setdefault(nom, set()).add(r["outil"])
            for url in adresses_web(r.get("sortie", "")):
                if lancer_seul.hote(url).endswith(cible):
                    urls.setdefault(url, set()).add(r["outil"])
        ajouter("Sous-domaines trouvés (sans doublon)", hotes, "nom de machine")
        ajouter("Pages du site trouvées (sans doublon)", urls, "adresse", max_lignes=40)
    elif combo["cible"] == "domaine_ou_email":
        lignes = {}
        for f in fuites_sans_doublon(resultats):
            quoi = {"adresse": "fuite de l'adresse", "domaine": "fuite du site",
                    "site": "fuite du site"}.get(f["genre"], "page du dark web")
            texte = f"{f['nom']} — {quoi}" + (f", {f['detail']}" if f["detail"] else "") \
                + f" — {source_texte(f['sources'])}"
            lignes[texte] = f["outils"]
        ajouter("Fuites trouvées (une ligne par fuite, sans doublon)", lignes, "fuite",
                feminin=True, trier=False)
    elif combo["cible"] in ("pseudo", "email"):
        from . import consensus
        premiere, vus, douteux = {}, {}, {}
        for r in bons:
            if r["outil"] == "theHarvester":
                continue
            # Consensus d'abord, avec sa source dite clairement (demande d'Anass, 07/12).
            qui = consensus.ETIQUETTE if r["outil"] == consensus.NOM else r["outil"]
            for site, url in profils(r.get("sortie", "")).items():
                premiere.setdefault(site, url)
                vus.setdefault(site, set()).add(qui)
            if r["outil"] == consensus.NOM:
                for nom, url in consensus.comptes(r.get("sortie", ""))["a_verifier"].items():
                    douteux[f"{nom} : {url}"] = {consensus.NOM}
        rangees = sorted(vus.items(), key=lambda x: (consensus.ETIQUETTE not in x[1],
                                                     -len(x[1]), x[0]))
        ajouter("Comptes trouvés (un par site, sans doublon ; ceux de Consensus d'abord)",
                {f"{site} : {premiere[site]}": v for site, v in rangees}, "site",
                trier=False)
        if douteux:
            blocs.append({"titre": "Peut-être là, à vérifier à la main (indice faible "
                                   "selon Consensus)",
                          "lignes": [(chose, sorted(v)) for chose, v in douteux.items()][:40],
                          "reste": max(0, len(douteux) - 40)})
    if faits and not bons:
        bilan.append("Aucun outil n'a rien rendu : regarde plus bas ce qui s'est passé "
                     "pour chacun.")
    return {"bilan": bilan, "blocs": blocs}


def resume_combos():
    """Pour la page : chaque combo avec ses outils et ce qui manque au catalogue."""
    noms = {o["nom"] for o in registre.charger()} | {o["nom"] for o in lancer_seul.INTERNES}
    sortie = []
    for combo in COMBOS:
        # Osintgram (« instagram ») n'est jamais lancé par Vigie : pas « absent ».
        manquants = [n for n, *quoi in list(combo["etapes"]) + list(combo.get("a_part", ()))
                     if n not in noms and quoi[:1] != ["instagram"]]
        sortie.append(dict(combo, manquants=manquants))
    return sortie
