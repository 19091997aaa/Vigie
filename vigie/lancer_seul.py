"""Lancer n'importe quel outil du catalogue, UN PAR UN, à la demande.

C'est le « mode lancer par outil » : au lieu d'enchaîner tout un bloc, on choisit un
seul outil et on le lance sur une cible. Vigie :
  1. retrouve l'outil dans le registre (registre.py) ;
  2. refuse tout de suite un outil PAYANT, ou un outil ACTIF/offensif sans autorisation
     signée (les règles d'or : un scan actif n'est jamais lancé sans accord) ;
  3. construit sa ligne de lancement (déclaration vérifiée si on en a une, sinon la
     ligne d'usage du catalogue, à confirmer au premier essai) ;
  4. lance et renvoie la sortie, traduite en français si un traducteur existe.

Rien n'est lancé via un shell : les arguments passent en liste.
"""
import os
import re
import urllib.parse
import shlex
import time

from . import erreurs, fiches_outils, lanceur, manuel, outils, registre

# Index du registre par nom en minuscules, construit une fois.
_PARNOM = None


# Les contrôles que Vigie fait lui-même (pas un outil du catalogue) mais qui passent par
# le même chemin qu'un outil, pour tourner dans un combo avec les mêmes garde-fous et être
# gardés dans le bilan. Passifs : de simples questions DNS publiques.
INTERNES = [
    {"nom": "Vigie e-mails", "lien": "", "categorie": "Contrôle de Vigie",
     "facette": "email", "famille": "diag", "install": "fourni avec Vigie",
     "usage": "python3 -m vigie messagerie {cible}", "cle_api": "non", "payant": False,
     "actif": False, "attaque": False, "autorisation_requise": False,
     "installable": False, "interne": True},
    # Have I Been Pwned (vigie/fuites.py, 01/12/2026) : le domaine = liste publique des
    # fuites dont ce site est la source (sans clé) ; l'adresse = clé HIBP facultative, et
    # seulement dans un combo avec la case « accord écrit » (jamais en diag gratuit).
    {"nom": "Have I Been Pwned", "lien": "https://haveibeenpwned.com",
     "categorie": "Contrôle de Vigie", "facette": "email", "famille": "diag",
     "install": "fourni avec Vigie", "usage": "python3 -m vigie fuites {cible}",
     "cle_api": "non", "payant": False, "actif": False, "attaque": False,
     "autorisation_requise": False, "installable": False, "interne": True},
    {"nom": "Have I Been Pwned (adresse)", "lien": "https://haveibeenpwned.com",
     "categorie": "Contrôle de Vigie", "facette": "email", "famille": "diag",
     "install": "fourni avec Vigie", "usage": "python3 -m vigie fuites {cible}",
     "cle_api": "facultative (HIBP_API_KEY)", "payant": False, "actif": False,
     "attaque": False, "autorisation_requise": False, "installable": False,
     "interne": True},
    # Recherche dark web limitée (vigie/darkweb.py, 07/12/2026) : seulement dans le combo
    # « Fuites de données », case dark web cochée + propre cible ou accord écrit + Tor.
    # « autorisation_requise » : depuis « Lancer un outil », propres cibles seulement.
    # Jamais dans le diagnostic gratuit (ils ne sont pas dans le registre des 41).
    {"nom": "Robin (dark web)", "lien": "https://github.com/apurvsinghgautam/robin",
     "categorie": "Contrôle de Vigie", "facette": "darkweb", "famille": "audit",
     "install": "recette Vigie (dépôt officiel + Python 3.12 à part)",
     "usage": "python3 -m vigie darkweb robin {cible}", "cle_api": "non (IA locale Ollama)",
     "payant": False, "actif": False, "attaque": False, "autorisation_requise": True,
     "installable": False, "interne": True, "darkweb": True},
    {"nom": "Darkdump (dark web)", "lien": "https://github.com/josh0xA/darkdump",
     "categorie": "Contrôle de Vigie", "facette": "darkweb", "famille": "audit",
     "install": "recette Vigie (dépôt officiel)",
     "usage": "python3 -m vigie darkweb darkdump {cible}", "cle_api": "non",
     "payant": False, "actif": False, "attaque": False, "autorisation_requise": True,
     "installable": False, "interne": True, "darkweb": True},
]


def _index():
    global _PARNOM
    if _PARNOM is None:
        _PARNOM = {o["nom"].lower(): o for o in registre.charger()}
        for o in INTERNES:
            _PARNOM.setdefault(o["nom"].lower(), o)
    return _PARNOM


def info(nom):
    """La fiche registre d'un outil (par son nom, insensible à la casse), ou None."""
    return _index().get((nom or "").strip().lower())


def ligne_lancement(nom, cible):
    """(commande, [arguments], vérifiée) pour lancer l'outil sur la cible.

    - vérifiée = True  : déclaration éprouvée (lanceur.LANCEMENTS ou manuel.OUTILS).
    - vérifiée = False : ligne devinée depuis l'usage du catalogue, à confirmer.
    Renvoie None si on ne sait pas construire de ligne (outil interactif / sans cible).
    """
    cle = (nom or "").strip()
    # 1. Déclaration éprouvée côté lancement en série.
    for nom_decl, decl in lanceur.LANCEMENTS.items():
        if nom_decl.lower() == cle.lower():
            return (decl["commande"], lanceur.arguments(decl["arguments"], cible), True)
    # 2. Déclaration côté outils manuels (actifs).
    for nom_decl, decl in manuel.OUTILS.items():
        if nom_decl.lower() == cle.lower():
            # « https://{cible} » (Nikto, Katana) : la case peut déjà contenir une adresse
            # complète -> on ne garde que le nom, sinon « https://https://… ».
            return (decl["outil"],
                    [a.replace("://{cible}", "://" + hote(cible)).replace("{cible}", cible)
                     for a in decl["arguments"]], True)
    # 3. Ligne écrite dans la fiche en clair (fiches_outils.py), quand celle du
    #    catalogue est fausse ou absente.
    ligne_fiche = fiches_outils.fiche(cle).get("ligne")
    if ligne_fiche:
        args = ligne_fiche[1:]
        if "@" in (cible or ""):
            # Consensus sur une adresse : « email:… » au lieu de « username:… » (19/12/2026).
            args = [a.replace("username:{cible}", "email:{cible}") for a in args]
        return (ligne_fiche[0], [a.replace("{cible}", cible) for a in args], True)
    # 4. Ligne devinée depuis l'usage du catalogue.
    fiche = info(nom)
    if fiche:
        devinee = _depuis_usage(fiche.get("usage", ""), cible)
        if devinee:
            return (*devinee, False)
    return None


# Un jeton de la ligne d'usage qui ressemble à un exemple de cible (domaine, e-mail,
# URL, pseudo @, numéro +33…). On le remplace par la vraie cible.
_EXEMPLE_CIBLE = re.compile(
    r"^(?:'|\")?(?:"
    r"https?://\S+"                                   # une URL
    r"|\+?\d[\d ().-]{6,}"                             # un numéro de téléphone
    r"|@[A-Za-z0-9_.]+"                                # un pseudo @handle
    r"|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"  # une adresse e-mail
    r"|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"              # un nom de domaine
    r")(?:'|\")?$")
# Emplacements qu'on NE PEUT PAS fournir depuis la simple case « cible » : un
# dictionnaire, un port, une liste de modules, un identifiant de session… Un usage qui
# en réclame un ne peut pas être deviné (la ligne serait incomplète).
_PH_IMPOSSIBLES = {"{wordlist}", "{port}", "{modules}", "{instagramsessionid}"}
_INTERPRETEURS = {"python", "python3", "ruby", "perl", "php", "node"}
_PLACEHOLDER = re.compile(r"\{[a-z_]+\}")


def _depuis_usage(usage, cible):
    """Devine « commande + arguments » depuis la première ligne d'usage, SEULEMENT si
    elle est nette ET complète.

    On ne propose une ligne que si elle a exactement UN emplacement à remplir — la cible
    — et rien d'autre à fournir. Sont écartés (mieux vaut ne rien proposer qu'une
    commande cassée) :
      - un usage avec deux emplacements différents (ex. une URL ET un dictionnaire) ;
      - un usage qui réclame un dictionnaire, un port, une liste de modules… ;
      - un usage qui lance un script par « python monscript.py » (introuvable sur le PATH) ;
      - une ligne où, après avoir mis la cible, un AUTRE morceau ressemble encore à une
        cible ou à un fichier resté en dur (CeWL, gobuster, ffuf… 26/11/2026).
    Sinon on remplace l'emplacement ({cible}, {url}…) ou l'exemple de cible
    reconnaissable (domaine, e-mail, URL, @pseudo, numéro) par la vraie cible.
    """
    if not usage:
        return None
    premier = usage.split(";")[0].split("(")[0].strip()
    emplacements = set(_PLACEHOLDER.findall(premier))
    if len(emplacements) > 1 or (emplacements & _PH_IMPOSSIBLES):
        return None
    a_placeholder = bool(emplacements)
    if a_placeholder:
        premier = _PLACEHOLDER.sub("\x00", premier)
    try:
        morceaux = shlex.split(premier)
    except ValueError:
        return None
    if len(morceaux) < 2:
        return None
    if (morceaux[0] in _INTERPRETEURS and not morceaux[1].startswith("-")
            and re.search(r"\.(py|rb|pl|js|php)$", morceaux[1])):
        return None
    remplace, pris, sortie = False, set(), []
    for i, jeton in enumerate(morceaux):
        if "\x00" in jeton:
            sortie.append(jeton.replace("\x00", cible)); remplace = True; pris.add(i)
        elif not remplace and not a_placeholder and _EXEMPLE_CIBLE.match(jeton):
            sortie.append(cible); remplace = True; pris.add(i)
        else:
            sortie.append(jeton)
    if not remplace:
        return None
    for i, jeton in enumerate(sortie):
        if i not in pris and not jeton.startswith("-") and _EXEMPLE_CIBLE.match(jeton):
            return None
    return sortie[0], sortie[1:]


def lancable_ici(nom):
    """True si l'outil peut VRAIMENT être lancé sur une cible depuis « Lancer un outil ».
    Sinon, il s'ouvre avec sa propre interface ou s'utilise à la main : on ne le propose
    pas au lancement et on ne le marque pas « lançable ».

    Trois conditions : mode « cible », une ligne de commande connue, et une ligne SÛRE —
    soit une recette vérifiée, soit un outil dont Vigie connaît le type de cible (il peut
    alors valider ce qui est tapé). Un simple « deviné » sur un outil au type de cible
    inconnu part trop souvent de travers (la cible atterrit sur un fichier, un
    dictionnaire ou le nom du programme) : on ne le propose pas (26/11/2026)."""
    fiche_outil = info(nom)
    if not fiche_outil or fiche_outil["payant"] or \
            fiche_outil["nom"].lower() in registre.DARKWEB:
        return False
    f = fiches_outils.fiche(nom, fiche_outil)
    if f.get("mode") != "cible":
        return False
    ligne = ligne_lancement(nom, "exemple.fr")
    if not ligne:
        return False
    return bool(ligne[2]) or f.get("cible") not in ("inconnue", "")


class Refus(outils.ControleImpossible):
    """Le lancement est refusé, avec la raison en clair."""


def verifier_lancable(nom, autorisation_ok=False):
    """Lève Refus si l'outil ne peut pas être lancé seul en l'état. Sinon ne renvoie rien."""
    fiche = info(nom)
    if not fiche:
        raise Refus(f"Outil inconnu du catalogue : {nom}")
    if fiche["nom"].lower() in registre.DARKWEB:
        raise Refus(f"{fiche['nom']} fouille le dark web : il ne part que depuis le combo "
                    "« Fuites de données », avec la case dark web cochée, sur une de tes "
                    "propres cibles ou avec un accord écrit, et Tor lancé.")
    if fiche["payant"]:
        raise Refus(f"{fiche['nom']} est payant : non installé, non lancé par Vigie.")
    if fiche["autorisation_requise"] and not autorisation_ok:
        quoi = "offensif" if fiche["attaque"] else "actif"
        raise Refus(f"{fiche['nom']} est un outil {quoi} : il faut une autorisation signée "
                    "(onglet « Outils manuels »). Il ne part jamais seul sans accord.")


def hote(cible):
    """Le nom de machine visé par une cible (« https://a.fr:8443/x » -> « a.fr »)."""
    texte = (cible or "").strip().lower()
    if "://" in texte:
        texte = urllib.parse.urlsplit(texte).hostname or ""
    else:
        texte = texte.split("/")[0]
        if texte.count(":") == 1:          # « a.fr:8443 » (pas une adresse IPv6)
            texte = texte.split(":")[0]
    return texte.strip(".")


def _traduire(nom, sortie, cible=""):
    """La lecture simple en français (2 lignes + puces) d'une sortie d'outil.

    Les lectures outil par outil sont dans lectures.py ; la sortie brute reste dans
    « Détail technique ». Jamais de lignes de code recopiées ici (Anass, 30/11/2026).
    """
    from . import lectures
    return lectures.resumer(info(nom)["nom"] if info(nom) else nom, sortie, cible)


def fiche_claire(nom):
    """La fiche en clair (rôle, cible attendue, mode) d'un outil du registre."""
    return fiches_outils.fiche(nom, info(nom))


def preparer(nom, cible, propre_ok=False):
    """Tout ce qu'on vérifie AVANT de lancer, avec une explication en français.

    Renvoie {"cible": cible arrangée, "remarques": [...], "ligne": (commande, args,
    vérifiée)}. Lève Refus avec un texte pédagogique si l'outil ne peut pas partir :
    outil actif/payant/inconnu, outil qui ne se lance pas sur une cible (service,
    logiciel à fenêtres, Windows…), cible qui ne correspond pas, ligne inconnue.
    """
    # Passif seulement, sauf sur une propre cible prouvée (vérifiée par l'appelant).
    verifier_lancable(nom, autorisation_ok=propre_ok)
    vrai_nom = info(nom)["nom"]
    fiche = fiche_claire(nom)
    cible = (cible or "").strip()
    explication = fiches_outils.explication_mode(vrai_nom, fiche, cible)
    if explication:
        raise Refus(explication)
    try:
        cible, remarque = fiches_outils.adapter_cible(vrai_nom, cible, fiche)
    except fiches_outils.CibleInadaptee as erreur:
        raise Refus(str(erreur)) from None
    if not cible and fiche.get("cible") != "aucune":
        raise Refus("Indique une cible (domaine, pseudo, e-mail… selon l'outil).")
    # theHarvester sur gmail.com = 570 sous-domaines de Google : du bruit (07/12/2026).
    from . import fournisseurs
    sautee = fournisseurs.raison_sautee(vrai_nom, cible)
    if sautee:
        raise Refus(sautee)
    if vrai_nom.lower() in _AVEC_CHROME:
        environnement_outil(vrai_nom)     # sans Chrome : refus clair AVANT de lancer
    if vrai_nom.lower() == "ghunt":
        _ghunt_pret()
    ligne = ligne_lancement(nom, cible)
    if not ligne:
        role = fiche.get("role")
        raise Refus(f"Vigie ne sait pas encore lancer {vrai_nom} tout seul : sa "
                    "documentation ne donne pas de ligne de commande claire à appliquer "
                    "à une cible." + (f" À quoi ça sert : ça {role}." if role else "")
                    + " Il s'utilise à la main pour l'instant.")
    return {"cible": cible, "remarques": [remarque] if remarque else [], "ligne": ligne}


# Outils qui cherchent des informations sur une PERSONNE précise : ils ne partent
# qu'avec la case « accord écrit de la personne (ou c'est moi) » cochée (interface).
SUR_UNE_PERSONNE = {"ghunt"}


class GHuntPasRelie(Refus):
    """GHunt n'est pas encore relié à un compte Google sur cet ordinateur."""


def _ghunt_pret():
    from . import ghunt
    if ghunt.commande() and not ghunt.connecte():
        raise GHuntPasRelie(
            "GHunt n'est pas encore relié à un compte Google. C'est obligatoire : Google "
            "ne répond qu'à un compte connecté. Ça se fait une seule fois, en 3 minutes, "
            "sur la page « Relier GHunt à un compte Google » (lien juste en dessous). "
            "Utilise un compte Google jetable, créé pour ça.")


# Où les outils posent leurs fichiers (captures, archives, documents téléchargés),
# plutôt que dans le dossier de Vigie.
DOSSIER_TRAVAIL = "~/vigie-travail"


# Temps maximum d'un outil, sauf si sa fiche en donne un autre (fiches_outils, delai=).
DELAI = 300


def _lecteur(nom):
    """Le module de Vigie qui prépare et lit la sortie d'un outil précis, ou None.

    Un lecteur offre : avant_lancement(chemin) -> remarques, panne(sortie, erreurs,
    cible) -> raison ou "", resumer(sortie, erreurs, cible, secondes, partiel) -> texte.
    Et, s'il écrit son résultat dans un fichier (ZAP) : preparer_arguments(arguments,
    cible) -> (arguments, contexte) avant, lire_resultat(compte, contexte) après.
    """
    nom = (nom or "").strip().lower()
    if nom == "spiderfoot":
        from . import spiderfoot
        return spiderfoot
    if nom == "owasp zap":
        from . import zap
        return zap
    if nom == "trufflehog":
        from . import secrets_site
        return secrets_site
    return None


def lancer(nom, cible, delai=None, propre_ok=False, suivi=None, variante=None,
           cibles=None, ports=None, reglage=None):
    """Lance UN outil PASSIF sur la cible et renvoie le compte rendu.

    Le compte rendu contient toujours une explication en français (« explication »,
    une liste de phrases) : ce qui s'est passé, et pourquoi si ça n'a pas marché.
    Refuse (Refus) un outil inconnu, payant, actif/offensif, ou qui ne se lance pas
    sur cette cible : la raison est dite en français.
    `suivi` (avancement.Suivi, facultatif) reçoit la sortie au fil de l'eau, pour
    montrer l'avancement pendant que l'outil tourne.
    `variante` (facultatif) : une autre version de l'outil que son lecteur connaît
    (SpiderFoot « approfondi » : 25 sources, 20 min) ; mêmes garde-fous.
    `cibles` / `ports` (facultatifs, combos enchaînés) : plusieurs machines déjà
    vérifiées par l'appelant à la place de la seule cible, et des portes précises à la
    place des « 1 000 habituelles » (enchainement.arguments).
    `reglage` (facultatif, combos) : « rapide », « complet » (Énumération réseau) ou
    « secrets » (Nuclei du combo « Secrets exposés ») ajuste la ligne
    (enchainement.regler).
    """
    import shutil
    prepa = preparer(nom, cible, propre_ok=propre_ok)
    commande, arguments, verifiee = prepa["ligne"]
    vrai_nom = info(nom)["nom"]
    delai = delai or fiche_claire(nom).get("delai") or DELAI
    remarques = list(prepa["remarques"])
    lecteur = _lecteur(vrai_nom)
    if variante:
        if not (lecteur and variante in getattr(lecteur, "VARIANTES", {})):
            raise Refus(f"{vrai_nom} n'a pas de version « {variante} ».")
        ligne_v, delai_v = lecteur.variante(variante)
        commande = ligne_v[0]
        arguments = [a.replace("{cible}", prepa["cible"]) for a in ligne_v[1:]]
        delai = delai_v
    if cibles or ports or reglage:
        from . import enchainement
        arguments = enchainement.arguments(vrai_nom, arguments, prepa["cible"],
                                           cibles=cibles, ports=ports, reglage=reglage)
    chemin = shutil.which(commande, path=outils.chemin_recherche())
    if lecteur and chemin:
        remarques += lecteur.avant_lancement(chemin)
    contexte = None
    if lecteur and chemin and hasattr(lecteur, "preparer_arguments"):
        arguments, contexte = lecteur.preparer_arguments(arguments, prepa["cible"])
    en_plus = environnement_outil(vrai_nom)
    options = {"en_plus": en_plus} if en_plus else {}
    if suivi is not None:
        suivi.delai = delai
        compte = _lancer_commande(commande, arguments, delai, suivi=suivi, **options)
    else:
        compte = _lancer_commande(commande, arguments, delai, **options)
    if vrai_nom.lower() == "checkdmarc" and "--check-mx-tls" in arguments and \
            "unrecognized arguments" in (compte.get("erreurs") or ""):
        # Un checkdmarc plus ancien ne connaît pas --check-mx-tls : on relance sans (il
        # dira alors peut-être moins de choses sur le chiffrement des serveurs mail).
        arguments = [a for a in arguments if a != "--check-mx-tls"]
        compte = _lancer_commande(commande, arguments, delai, **options)
    if vrai_nom.lower() == "user-scanner" and compte.get("lance") \
            and not compte.get("depasse"):
        _relancer_user_scanner(commande, prepa["cible"], compte, delai, options)
    if vrai_nom.lower() == "holehe" and compte.get("lance") and not compte.get("depasse"):
        _relancer_holehe(commande, arguments, compte, delai, options)
    compte["outil"] = vrai_nom
    compte["cible"] = prepa["cible"]
    compte["verifiee"] = verifiee
    compte["commande"] = " ".join([commande] + arguments)
    if contexte is not None:
        lecteur.lire_resultat(compte, contexte)
    if lecteur and compte.get("lance"):
        # SpiderFoot répond « fini » même quand son scan a planté : son lecteur le voit.
        compte["panne"] = lecteur.panne(compte.get("sortie", ""), compte.get("erreurs", ""),
                                        prepa["cible"])
        compte["traduction"] = lecteur.resumer(compte.get("sortie", ""),
                                               compte.get("erreurs", ""), prepa["cible"],
                                               compte.get("secondes"),
                                               partiel=bool(compte.get("depasse")),
                                               **({"variante": variante} if variante
                                                  else {}))
    else:
        compte["traduction"] = _traduire(nom, compte.get("sortie", ""), prepa["cible"])
        # Certains outils répondent « erreur » alors qu'ils ont un vrai résultat : SSLyze
        # (site pas conforme aux recommandations Mozilla), Instaloader (compte inexistant).
        # Si Vigie comprend la sortie, c'est un résultat, pas une panne (30/11/2026).
        from . import lectures
        if compte.get("code") and not compte.get("depasse") and \
                lectures.comprend(vrai_nom, compte.get("sortie", ""), prepa["cible"]):
            compte["code_outil"], compte["code"] = compte["code"], 0
        # Lu, mais la cible n'a pas laissé l'outil travailler (LinkChecker : le site répond
        # 503 dès la page de départ) : ni une panne, ni « tout va bien » (15/12/2026).
        if compte.get("lance") and not compte.get("depasse"):
            raison = lectures.pas_verifie(vrai_nom, compte.get("sortie", ""))
            if raison:
                compte["pas_verifie"] = raison
        # D'autres répondent « fini » (code 0) sans avoir rien pu tester : Nikto qui ne
        # joint pas le site, en 0 s (VM, 30/11/2026). Ce n'est pas « a bien tourné ».
        if compte.get("lance") and not compte.get("code") and not compte.get("depasse"):
            raison = lectures.panne_silencieuse(vrai_nom, compte.get("sortie", ""),
                                                compte.get("erreurs", ""))
            if raison:
                compte["panne"] = raison
    compte["explication"] = remarques + expliquer(vrai_nom, compte)
    return compte


def _relancer_user_scanner(commande, cible, compte, delai, options):
    """user-scanner interroge ~200 sites en même temps avec 5 s de patience et aucun
    2e essai : sur la VM, ~170 sites finissaient « pas répondu » (Anass, 30/11/2026).
    La ligne lui donne déjà 15 s et 20 sites à la fois ; ici, Vigie relance UNE fois,
    plus doucement (20 s, 5 à la fois), seulement les sites qui n'ont pas répondu, et
    ajoute ce 2e passage à la sortie (la dernière réponse claire l'emporte)."""
    from . import lectures
    modules = lectures.user_scanner_muets(compte.get("sortie", ""))
    if not modules:
        return
    arguments = ["-u", cible, "-m", ",".join(modules), "-v", "--all", "-t", "20", "-C", "5"]
    second = _lancer_commande(commande, arguments, min(delai, 600), **options)
    if second.get("sortie"):
        compte["sortie"] = (compte.get("sortie") or "") + \
            "\n# 2e essai des sites qui n'avaient pas répondu\n" + second["sortie"]
        compte["relance"] = len(modules)


# Holehe : pauses avant chaque nouvel essai des sites qui ont refusé de répondre.
PAUSES_HOLEHE = (45, 90)


def _relancer_holehe(commande, arguments, compte, delai, options, attendre=time.sleep):
    """Holehe interroge ~120 sites d'un coup, sans réglage de vitesse : sur la VM, 77
    sites répondaient « trop de questions d'un coup » (Anass, 19/12/2026). Vigie fait une
    pause puis le relance, 2 fois au plus, tant que des sites n'ont pas répondu, et garde
    pour chaque site la réponse la plus claire (compte trouvé > pas de compte > muet)."""
    from . import lectures
    sorties = [compte.get("sortie") or ""]
    for pause in PAUSES_HOLEHE:
        if not lectures.holehe_muets(lectures.fusionner_holehe(sorties)):
            break
        attendre(pause)
        essai = _lancer_commande(commande, arguments, min(delai, 600), **options)
        if not (essai.get("sortie") or "").strip():
            break
        sorties.append(essai["sortie"])
    if len(sorties) > 1:
        compte["sortie"] = lectures.fusionner_holehe(sorties)
        compte["relance"] = len(sorties) - 1


def duree(secondes):
    """« 45 s », « 3 min 12 s », « 20 min »."""
    from . import spiderfoot
    return spiderfoot.duree(secondes)


def comment_installer(nom):
    """Pour un outil absent : installer LUI seul, et son dépôt officiel (07/12/2026,
    Anass : « Blackbird pas installé, c'est clair, mais comment je l'installe ? »)."""
    fiche = info(nom) or {}
    vrai = fiche.get("nom") or nom
    phrases = []
    if fiche.get("installable", True) and not fiche.get("payant"):
        phrases.append(f"Plus rapide, pour installer seulement {vrai} : dans un terminal "
                       f"ouvert dans le dossier de Vigie, colle cette ligne : "
                       f"python3 -m vigie installer --outil \"{vrai}\"")
    if fiche.get("lien"):
        phrases.append(f"Sa page officielle (mode d'emploi) : {fiche['lien']}")
    return phrases


def expliquer(nom, compte):
    """Les phrases en français qui disent ce qui s'est passé pendant le lancement."""
    phrases = []
    if compte.get("absent"):
        phrases.append(f"{nom} n'est pas installé sur cet ordinateur (Vigie ne trouve pas "
                       f"la commande « {compte.get('commande_absente', '')} »).")
        raison = raison_installation(nom)
        if raison:
            phrases.append("Lors de la dernière installation, ça a raté. Voici pourquoi :")
            phrases += ["• " + texte for texte in
                        erreurs.expliquer_installation(raison)] or \
                ["• raison non reconnue (détail technique ci-dessous)."]
        phrases.append("Prochaine étape : relance l'installeur de Vigie (le fichier "
                       "« installer-… » à double-cliquer) : il ne réessaie que les outils "
                       "ratés.")
        phrases += comment_installer(nom)
        return phrases
    if compte.get("panne"):
        return [f"{nom} s'est arrêté en erreur.", compte["panne"]]
    if compte.get("pas_verifie") and not compte.get("code"):
        return [compte["pas_verifie"]]
    if compte.get("depasse"):
        temps = duree(compte.get("delai")) or "?"
        if (compte.get("sortie") or "").strip():
            return [f"{nom} a dépassé le temps maximum ({temps}) : Vigie l'a arrêté, lui et "
                    "tout ce qu'il avait lancé, et garde ce qu'il avait déjà trouvé. Le "
                    "résumé ci-dessous est donc INCOMPLET."]
        from . import avancement, lectures
        pourcent = avancement.dernier_pourcent(compte.get("erreurs") or "")
        ou = f" Il en était à {round(pourcent)} %." if pourcent is not None else ""
        sens = lectures.SILENCIEUX.get(nom.strip().lower())
        if sens:
            return [f"{nom} a dépassé le temps maximum ({temps}) : Vigie l'a arrêté.{ou}",
                    sens]
        return [f"{nom} a dépassé le temps maximum ({temps}) et a été arrêté sans rien avoir "
                f"écrit.{ou} La cible est peut-être très grosse ou lente, ou Internet est "
                "lent."]
    sortie = (compte.get("sortie") or "") + "\n" + (compte.get("erreurs") or "")
    if compte.get("code"):
        phrases.append(f"{nom} s'est arrêté en erreur.")
        connues = erreurs.expliquer(sortie)
        if connues:
            phrases += connues
        else:
            cle = erreurs.message_cle(sortie)
            phrases.append("Vigie ne connaît pas encore ce message d'erreur, donc il ne peut "
                           "pas te dire la cause à coup sûr."
                           + (f" Le message de l'outil (en anglais) est : « {cle} »." if cle
                              else "")
                           + " Montre-le à Claude pour qu'il l'ajoute à Vigie.")
        if not compte.get("verifiee"):
            phrases.append("Attention : la ligne de lancement de cet outil a été devinée par "
                           "Vigie dans sa documentation. Si l'outil dit qu'il ne comprend "
                           "pas, c'est elle qui est à corriger, pas ta cible.")
        return phrases
    if not (compte.get("sortie") or "").strip():
        from . import lectures
        sens = lectures.rien(nom)
        phrases.append(f"{nom} a tourné jusqu'au bout sans rien trouver. "
                       + (sens or "Souvent, ça veut dire qu'il n'y a rien de public sur "
                          "cette cible."))
        phrases += erreurs.expliquer(sortie)
        return phrases
    phrases.append(f"{nom} a bien tourné ({duree(compte.get('secondes', 0)) or '0 s'}). "
                   "Le résumé est ci-dessous.")
    if not compte.get("verifiee"):
        phrases.append("La ligne de lancement a été devinée par Vigie dans la documentation "
                       "de l'outil : vérifie que le résultat a du sens.")
    return phrases


def raison_installation(nom):
    """La raison d'échec notée par la dernière installation pour cet outil, ou ""."""
    from . import presence
    return presence.echecs_installation().get((nom or "").lower(), "")


# Outils qui pilotent Chrome (Puppeteer) : sans navigateur indiqué, ils cherchent « leur »
# Chrome téléchargé à part et s'arrêtent (« Could not find Chrome », Pa11y sur la VM,
# 30/11/2026). Vigie leur donne le Chrome/Chromium de la machine. Firefox ne convient pas.
_AVEC_CHROME = {"pa11y", "lighthouse", "unlighthouse", "gowitness", "sitespeed.io"}


class SansChrome(Refus):
    """L'outil a besoin de Chrome ou Chromium, absent de la machine."""


def environnement_outil(nom):
    """Les variables à donner à un outil précis pour qu'il démarre. Lève SansChrome
    (en français) si l'outil pilote Chrome et qu'aucun Chrome/Chromium n'est installé."""
    cle = (nom or "").strip().lower()
    en_plus = {}
    if cle in _AVEC_CHROME:
        from . import pdf
        navigateur = pdf.trouver_navigateur()
        if not navigateur:
            raise SansChrome(
                f"{nom} ouvre le site dans Google Chrome (ou Chromium) pour le tester, et "
                "aucun des deux n'est installé sur cette machine. Firefox ne convient pas : "
                "ces outils ne savent piloter que Chrome. Installe Google Chrome sur la "
                "machine (site officiel google.com/chrome), puis relance.")
        en_plus.update(PUPPETEER_EXECUTABLE_PATH=navigateur, CHROME_PATH=navigateur)
    if cle in {o["nom"].lower() for o in INTERNES}:
        # Lancé comme « python3 -m vigie … » depuis le dossier de travail : il faut dire
        # à Python où est Vigie.
        racine = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        en_plus["PYTHONPATH"] = os.pathsep.join(
            [racine] + [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p])
    if cle == "whatweb":
        # Le WhatWeb d'Ubuntu plante avec un Ruby récent (« undefined method exists? ») :
        # même correctif que le diagnostic (modules/complet.CORRECTIF_RUBY).
        from .modules import complet
        dossier = os.path.expanduser(DOSSIER_TRAVAIL)
        os.makedirs(dossier, exist_ok=True)
        correctif = os.path.join(dossier, "correctif_vigie.rb")
        with open(correctif, "w", encoding="utf-8") as fichier:
            fichier.write(complet.CORRECTIF_RUBY)
        en_plus["RUBYOPT"] = (os.environ.get("RUBYOPT", "") + " -r" + correctif).strip()
    return en_plus


def _lancer_commande(commande, arguments, delai, suivi=None, en_plus=None):
    import shutil
    import time
    chemin = shutil.which(commande, path=outils.chemin_recherche())
    if not chemin:
        return {"lance": False, "absent": True, "commande_absente": commande,
                "raison": f"{commande} n'est pas installé", "secondes": 0, "sortie": ""}
    dossier = os.path.expanduser(DOSSIER_TRAVAIL)
    try:
        os.makedirs(dossier, exist_ok=True)
    except OSError:
        dossier = None
    # PYTHONUNBUFFERED : un outil Python écrit au fil de l'eau ; sinon, arrêté au bout
    # du temps maximum, il perd ce qu'il gardait en mémoire avant de l'écrire.
    environnement = {**os.environ, "PATH": outils.chemin_recherche(),
                     "PYTHONUNBUFFERED": "1", **(en_plus or {})}
    depart = time.monotonic()
    code, sortie, erreurs, depasse = _executer([chemin] + arguments, delai, dossier,
                                               environnement, suivi=suivi)
    secondes = round(time.monotonic() - depart, 1)
    # On retire les codes couleur ANSI : sinon l'écran affiche « [92m », « [0m »… au
    # lieu du texte (beaucoup d'outils colorent même sans vrai terminal, ex. Arjun).
    propre = outils.sans_couleurs(sortie)
    erreurs_propres = outils.sans_couleurs(erreurs)
    if depasse:
        return {"lance": True, "depasse": True, "partiel": bool(propre.strip()),
                "delai": delai, "raison": f"dépassement de {delai} s", "code": None,
                "echoue": not propre.strip(), "secondes": secondes, "sortie": propre,
                "erreurs": erreurs_propres}
    sortie = propre + ("\n" + erreurs_propres if code else "")
    return {"lance": True, "echoue": code != 0 or not propre.strip(),
            "raison": "", "secondes": secondes, "code": code, "sortie": sortie,
            "erreurs": erreurs_propres}


# Arrêt d'un outil qui dépasse son temps : d'abord comme un Ctrl+C (beaucoup d'outils
# écrivent alors ce qu'ils ont trouvé, SpiderFoot note son scan « arrêté »), puis de
# plus en plus fort. (signal, secondes laissées pour finir)
_ARRET = (("SIGINT", 5), ("SIGTERM", 3), ("SIGKILL", 3))


def _signaler(processus, nom_signal):
    """Envoie le signal à l'outil ET à tout ce qu'il a lancé (son groupe de processus) :
    SpiderFoot, par exemple, scanne dans un processus à part qui survivrait sinon."""
    import signal
    sig = getattr(signal, nom_signal, None)
    try:
        if sig is not None and hasattr(os, "killpg"):
            os.killpg(processus.pid, sig)
        elif processus.poll() is None:
            processus.kill()
    except OSError:          # déjà fini (ProcessLookupError) ou plus à nous
        pass


def _executer(argv, delai, dossier=None, env=None, suivi=None):
    """Lance argv (sans shell) et attend au plus `delai` secondes.

    Renvoie (code, sortie, erreurs, dépassé). Au-delà du délai, l'outil et tout son
    groupe sont arrêtés, et on garde ce qu'il avait déjà écrit (code None).
    La sortie est lue au fil de l'eau : `suivi` (facultatif) la reçoit en direct.
    """
    import subprocess
    import threading
    processus = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 stdin=subprocess.DEVNULL, cwd=dossier, env=env,
                                 start_new_session=True)
    recu = {"sortie": [], "erreurs": []}

    def lire(tuyau, flux):
        lecture = getattr(tuyau, "read1", tuyau.read)
        try:
            while True:
                bloc = lecture(65536)
                if not bloc:
                    break
                recu[flux].append(bloc)
                if suivi is not None:
                    try:
                        suivi.ajouter(flux, bloc)
                    except Exception:        # le suivi ne doit jamais gêner l'outil
                        pass
        except (OSError, ValueError):
            pass
    lecteurs = [threading.Thread(target=lire, args=(processus.stdout, "sortie"), daemon=True),
                threading.Thread(target=lire, args=(processus.stderr, "erreurs"), daemon=True)]
    for lecteur in lecteurs:
        lecteur.start()

    def lu(flux):
        return outils._texte(b"".join(recu[flux]))
    try:
        processus.wait(timeout=delai)
        for lecteur in lecteurs:             # la fin de ce qu'il a écrit
            lecteur.join(timeout=10)
        resultat = processus.returncode, lu("sortie"), lu("erreurs"), False
        for tuyau in (processus.stdout, processus.stderr):
            try:
                tuyau.close()
            except (OSError, AttributeError, ValueError):
                pass
        return resultat
    except subprocess.TimeoutExpired:
        pass
    for nom_signal, attente in _ARRET:
        _signaler(processus, nom_signal)
        try:
            processus.wait(timeout=attente)
            break
        except subprocess.TimeoutExpired:
            pass
    _signaler(processus, "SIGKILL")       # rien ne doit continuer à tourner derrière
    if processus.poll() is None:
        processus.kill()
    for lecteur in lecteurs:
        lecteur.join(timeout=2)
    for tuyau in (processus.stdout, processus.stderr):
        try:
            tuyau.close()
        except (OSError, AttributeError):
            pass
    try:
        processus.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass
    return None, lu("sortie"), lu("erreurs"), True
