"""La conclusion d'un combo : UNE seule réponse, en français simple, pour tous ses outils.

Demande d'Anass (30/11/2026) : « bilan commun, 2 outils sur 2 ont tourné… je m'en fous.
Ce que je veux savoir, c'est : votre e-mail est bien protégé parce qu'il y a ci et ça.
Tu prends le mélange des deux et tu m'en fais un seul bilan. »

Chaque combo pose UNE question (QUESTIONS). Vigie relit la sortie de chacun de ses outils
avec les lectures existantes (lectures.LECTURES : 2 lignes + clés de problème) et le
lecteur du bilan (bilan.trouvailles : failles et portes avec leur gravité, comme le
rapport fusionné), réunit tout sans doublon (« vu par ») et rend :

- le verdict : une phrase qui répond à la question (Oui / Non / En partie), avec sa couleur ;
- pourquoi : ce qui va bien et ce qui ne va pas, tiré de TOUS les outils ;
- ce qui ne colle pas entre les outils (l'un voit un problème, l'autre non ; un outil en
  panne) : dit simplement, et on garde le problème par prudence ;
- ce qui peut se passer (consequences.py + base de connaissances, toujours « peut ») ;
- 1 à 3 actions concrètes, la plus urgente d'abord.

Rien n'est inventé : sans sortie lisible, le verdict dit « on ne peut pas conclure ».
"""
import re

from . import bilan, consensus, consequences, connaissances, fournisseurs, lectures
from .modeles import CRITIQUE, IMPORTANT, INFO, ORDRE

# La question de chaque combo, et la réponse selon le verdict.
#   bon       : aucun problème
#   attention : seulement des points « à savoir » / à surveiller
#   mauvais   : au moins un point important
#   urgent    : au moins un point grave
QUESTIONS = {
    "messagerie": ("Vos e-mails sont-ils protégés contre l'usurpation ?", {
        "bon": "Oui : vos e-mails sont bien protégés.",
        "attention": "Plutôt oui : vos e-mails sont protégés, avec un point à surveiller.",
        "mauvais": "En partie seulement : vos e-mails sont mal protégés.",
        "urgent": "Non : n'importe qui peut envoyer de faux e-mails à votre nom."}),
    "email": ("Cette adresse e-mail est-elle exposée ?", {
        "bon": "Non : cette adresse est discrète.",
        "attention": "Oui, un peu : cette adresse laisse des traces en ligne.",
        "mauvais": "Oui : cette adresse est très exposée.",
        "urgent": "Oui : cette adresse est très exposée."}),
    "pseudos": ("Ce pseudo est-il visible en ligne ?", {
        "bon": "Non : ce pseudo n'apparaît sur aucun des sites vérifiés.",
        "attention": "Oui : ce pseudo est visible en ligne.",
        "mauvais": "Oui : ce pseudo est très visible en ligne.",
        "urgent": "Oui : ce pseudo est très visible en ligne."}),
    "domaine": ("Le domaine a-t-il des portes d'entrée oubliées ?", {
        "bon": "Non : aucune porte d'entrée oubliée.",
        "attention": "Pas de problème grave, mais des points à surveiller.",
        "mauvais": "Oui : des adresses rattachées au domaine sont à vérifier.",
        "urgent": "Oui : au moins une porte d'entrée est dangereuse."}),
    "web": ("Le site est-il en bon état ?", {
        "bon": "Oui : le site est en bon état.",
        "attention": "Plutôt oui, avec des points à surveiller.",
        "mauvais": "Pas tout à fait : le site a des points à corriger.",
        "urgent": "Non : le site a un problème grave."}),
    "exposition": ("Quelqu'un imite-t-il votre nom en ligne ?", {
        "bon": "Non : personne ne semble imiter votre nom pour l'instant.",
        "attention": "Des noms ressemblants existent : à surveiller.",
        "mauvais": "Oui : des imitations de votre nom peuvent servir à tromper vos clients.",
        "urgent": "Oui : des imitations de votre nom sont prêtes à servir."}),
    "failles": ("Le site a-t-il des failles connues ?", {
        "bon": "Non : aucune faille connue trouvée.",
        "attention": "Pas de faille grave, seulement des points à savoir.",
        "mauvais": "Oui : des points importants sont à corriger.",
        "urgent": "Oui : au moins une faille grave, à corriger en priorité."}),
    "endpoints": ("Le site laisse-t-il voir des pages ou réglages sensibles ?", {
        "bon": "Non : rien de sensible n'est visible.",
        "attention": "Rien de grave, mais des pages à garder en tête.",
        "mauvais": "Oui : des pages sensibles sont visibles.",
        "urgent": "Oui : des pages sensibles sont visibles et dangereuses."}),
    "rapport": ("Votre site et votre domaine sont-ils bien protégés ?", {
        "bon": "Oui : rien d'important à corriger.",
        "attention": "Plutôt oui : seulement des points à surveiller.",
        "mauvais": "En partie : des points importants sont à corriger.",
        "urgent": "Non : au moins un problème grave, à corriger en priorité."}),
    # Combo « Fuites de données » (07/12/2026).
    "fuites": ("Vos données ont-elles fuité ?", {
        "bon": "Non : aucune fuite de données connue n'a été trouvée.",
        "attention": "Rien de grave, mais des traces à surveiller.",
        "mauvais": "Oui : des données ont fuité.",
        "urgent": "Oui : des mots de passe ont fuité, à changer tout de suite."}),
}
QUESTIONS["approfondi"] = QUESTIONS["rapport"]
# Énumération réseau (07/12/2026) : Subfinder -> Naabu -> Nmap -> Nuclei, enchaînés.
QUESTIONS["reseau"] = ("Le domaine laisse-t-il des portes d'entrée dangereuses sur Internet ?", {
    "bon": "Non : seules des portes normales sont ouvertes, sans faille connue.",
    "attention": "Pas de porte dangereuse, mais des points à surveiller.",
    "mauvais": "Oui : des portes ou des services sont à vérifier et à corriger.",
    "urgent": "Oui : au moins une porte ou une faille grave, à fermer en priorité."})
# Secrets exposés (07/12/2026) : TruffleHog + theHarvester + Nuclei « exposures ».
QUESTIONS["secrets"] = ("Le site laisse-t-il traîner des secrets ?", {
    "bon": "Non : aucune clé, aucun mot de passe ni fichier sensible visible.",
    "attention": "Rien de secret, mais des points à surveiller.",
    "mauvais": "Oui : des fichiers ou informations sensibles sont visibles.",
    "urgent": "Oui : un secret ou un fichier sensible est lisible par tout le monde, à "
              "retirer tout de suite."})
_QUESTION_PAR_DEFAUT = ("Que disent les outils, tous ensemble ?", QUESTIONS["web"][1])

# Gravité des clés que rendent les lectures (lectures.py). Même échelle que le rapport.
GRAVITE = {
    "spf": CRITIQUE, "dmarc": CRITIQUE, "https": CRITIQUE,
    "domaines_imitateurs": INFO, "sous_domaines": IMPORTANT,
    "versions_visibles": INFO, "protocoles_anciens": IMPORTANT, "hsts": IMPORTANT,
    "csp": INFO, "nosniff": INFO, "cadre": INFO, "gps": IMPORTANT,
    "comptes_pseudo": INFO, "comptes_mail": INFO, "adresses_publiques": INFO,
    "instagram": INFO, "certificat": IMPORTANT,
    # Messagerie (combo « Protection des e-mails », 01/12/2026).
    "spf_permissif": CRITIQUE, "spf_trop_long": IMPORTANT, "dmarc_rapports": INFO,
    "dkim": INFO, "dkim_faible": INFO, "mta_sts": INFO, "tls_rpt": INFO, "dnssec": INFO,
    "starttls_mx": IMPORTANT, "certificat_mail": IMPORTANT, "liste_noire": IMPORTANT,
    # Have I Been Pwned (01/12/2026).
    "fuite_site": IMPORTANT, "fuite_adresse": IMPORTANT,
    # Recherche dark web limitée (Robin, Darkdump, 07/12/2026).
    "fuite_darkweb": IMPORTANT,
    # Secrets exposés (TruffleHog, 07/12/2026).
    "secret_expose": CRITIQUE,
}
# Une même clé peut être plus grave selon la situation (le titre que donne la lecture).
_GRAVITE_TITRE = [
    (re.compile(r"p=none|surveillance", re.I), "dmarc", IMPORTANT),
    (re.compile(r"recevoir du courrier", re.I), "domaines_imitateurs", IMPORTANT),
    (re.compile(r"\?all|sans consigne", re.I), "spf_permissif", IMPORTANT),
    (re.compile(r"quarantine|quarantaine", re.I), "dmarc", INFO),
    (re.compile(r"\b512\b", re.I), "dkim_faible", IMPORTANT),
    (re.compile(r"mots de passe", re.I), "fuite_adresse", CRITIQUE),
    (re.compile(r"à vérifier", re.I), "fuite_darkweb", INFO),
]

# Le nom d'un problème quand la lecture ne donne qu'une clé.
TITRES = {
    "spf": "SPF absent : rien ne dit quels serveurs ont le droit d'envoyer vos e-mails",
    "dmarc": "DMARC absent : rien ne dit aux messageries de refuser les faux e-mails",
    "https": "Le site n'est pas chiffré (pas de https)",
    "domaines_imitateurs": "Des domaines qui ressemblent au vôtre sont enregistrés",
    "sous_domaines": "Des adresses rattachées au domaine sont à vérifier",
    "versions_visibles": "Le site montre la version exacte de ses logiciels",
    "protocoles_anciens": "Le site accepte de vieilles versions du chiffrement",
    "hsts": "Le site ne force pas la connexion chiffrée (HSTS)",
    "csp": "Protection contre les scripts piégés absente (CSP)",
    "nosniff": "Protection contre les fichiers déguisés absente (nosniff)",
    "cadre": "Le site peut être affiché dans une page piégée",
    "gps": "Des fichiers publics contiennent un lieu GPS",
    "comptes_pseudo": "Le pseudo a des comptes visibles en ligne",
    "comptes_mail": "L'adresse a servi à créer des comptes en ligne",
    "adresses_publiques": "Des adresses e-mail de la société sont publiques",
    "instagram": "Le compte Instagram est public",
    "certificat": "Problème de certificat",
    "spf_permissif": "SPF trop large : il n'interdit pas les serveurs inconnus",
    "spf_trop_long": "SPF trop long : les messageries l'ignorent",
    "dmarc_rapports": "DMARC sans adresse de rapports",
    "dkim": "Signature DKIM pas trouvée",
    "dkim_faible": "Signature DKIM trop courte",
    "mta_sts": "MTA-STS absent : le chiffrement des e-mails reçus n'est pas exigé",
    "tls_rpt": "TLS-RPT absent : pas de rapport si le chiffrement échoue",
    "dnssec": "DNSSEC non activé",
    "starttls_mx": "Le serveur mail ne chiffre pas les e-mails reçus",
    "certificat_mail": "Le certificat du serveur mail n'est pas valide",
    "liste_noire": "Un serveur mail est sur une liste noire de spam",
    "fuite_site": "Le site a été piraté et ses données publiées",
    "fuite_adresse": "L'adresse est dans une fuite de données",
    "fuite_darkweb": "La cible est citée sur le dark web",
    "secret_expose": "Une clé secrète ou un mot de passe est lisible sur le site",
}

# 1 à 3 actions concrètes : ce que le dirigeant (ou son prestataire) fait, en une phrase.
ACTIONS = {
    "spf": "Demander à la personne qui gère le nom de domaine d'ajouter un enregistrement "
           "SPF qui liste vos serveurs d'envoi et finit par « -all ».",
    "dmarc": "Publier une règle DMARC, puis la passer en « reject » une fois les rapports "
             "vérifiés (quelques semaines) : les faux e-mails seront refusés.",
    "domaines_imitateurs": "Surveiller les domaines ressemblants (ceux qui ont un serveur "
                           "mail d'abord) et réserver les 2 ou 3 plus proches du vôtre.",
    "https": "Activer le certificat gratuit (Let's Encrypt) chez l'hébergeur et rediriger "
             "tout le site vers https.",
    "sous_domaines": "Faire la liste des sous-domaines utilisés, fermer ceux d'essai ou "
                     "d'administration et supprimer ceux qui ne servent plus.",
    "versions_visibles": "Demander à l'hébergeur de cacher la version du serveur et des "
                         "logiciels, et garder les mises à jour automatiques.",
    "protocoles_anciens": "Demander à l'hébergeur de couper TLS 1.0 et 1.1 (garder 1.2 et 1.3).",
    "hsts": "Ajouter l'en-tête HSTS (une ligne dans la configuration du site ou une "
            "extension de sécurité WordPress).",
    "csp": "Ajouter les en-têtes de protection (CSP, nosniff, X-Frame-Options) via "
           "l'hébergeur ou une extension de sécurité.",
    "nosniff": "Ajouter les en-têtes de protection (CSP, nosniff, X-Frame-Options) via "
               "l'hébergeur ou une extension de sécurité.",
    "cadre": "Ajouter les en-têtes de protection (CSP, nosniff, X-Frame-Options) via "
             "l'hébergeur ou une extension de sécurité.",
    "gps": "Retirer les informations cachées des photos et documents avant de les publier.",
    "comptes_pseudo": "Fermer les comptes qui ne servent plus et ne pas réutiliser le même "
                      "mot de passe d'un site à l'autre.",
    "comptes_mail": "Activer la double authentification sur ces comptes et ne jamais "
                    "réutiliser le même mot de passe.",
    "adresses_publiques": "Prévenir les personnes dont l'adresse est publique : ce sont "
                          "elles que visent les faux e-mails. Préférer une adresse "
                          "générique (contact@) sur le site.",
    "certificat": "Faire renouveler le certificat du site, en renouvellement automatique.",
    "liste_noire": "Changer le mot de passe des boîtes mail (un compte piraté envoie souvent "
                   "du spam), puis demander le retrait sur le site de la liste noire.",
    "spf_permissif": "Remplacer la fin de l'enregistrement SPF par « -all » (ou « ~all ») "
                     "pour refuser les serveurs qui ne sont pas dans la liste.",
    "spf_trop_long": "Faire raccourcir l'enregistrement SPF (retirer les services d'envoi "
                     "qui ne servent plus) pour rester sous 10 recherches.",
    "dmarc_rapports": "Ajouter une adresse de rapports à DMARC (« rua=mailto:… ») pour "
                      "être prévenu des faux e-mails envoyés à votre nom.",
    "dkim": "Vérifier dans l'en-tête d'un e-mail envoyé que la signature DKIM est là ; "
            "sinon, l'activer chez votre fournisseur de messagerie (un clic chez la plupart).",
    "dkim_faible": "Demander au fournisseur de messagerie une nouvelle clé DKIM de 2048 bits.",
    "starttls_mx": "Demander à l'hébergeur de la messagerie d'activer le chiffrement "
                   "(STARTTLS) sur le serveur de réception.",
    "certificat_mail": "Faire renouveler le certificat du serveur mail chez l'hébergeur de "
                       "la messagerie.",
    "mta_sts": "Publier une règle MTA-STS (un petit fichier sur le site + une ligne DNS) "
               "pour exiger le chiffrement des e-mails reçus.",
    "tls_rpt": "Ajouter l'enregistrement TLS-RPT (une ligne DNS) pour recevoir les "
               "rapports de livraison chiffrée.",
    "dnssec": "Activer DNSSEC chez le bureau d'enregistrement du domaine (souvent une case "
              "à cocher).",
    "fuite_adresse": "Changer tout de suite le mot de passe de cette adresse (et partout où "
                     "il servait), puis activer la double authentification sur la messagerie.",
    "fuite_darkweb": "Ne pas ouvrir ces pages soi-même : faire vérifier par un professionnel, "
                     "changer les mots de passe de la messagerie et activer la double "
                     "authentification.",
    "fuite_site": "Vérifier que la faille du site est corrigée, faire changer les mots de "
                  "passe des inscrits et, si ce n'est pas fait, déclarer la fuite à la CNIL.",
}
ACTIONS["secret_expose"] = (
    "Changer tout de suite chaque clé ou mot de passe trouvé chez le service concerné "
    "(l'ancien est à considérer comme volé), puis le retirer des pages et scripts du site.")
RIEN_A_FAIRE = "Rien à corriger. Relancer ce combo dans 3 mois pour vérifier que ça tient."

# Les outils qui vérifient une clé : s'ils l'ont lue sans la signaler, ils contredisent
# l'outil qui la signale (« l'un voit un problème, l'autre non »).
COUVRE = {
    "httpx": {"https", "versions_visibles"},
    "whatweb": {"versions_visibles"},
    "owasp zap": {"hsts", "csp", "nosniff", "cadre", "versions_visibles"},
    "zap": {"hsts", "csp", "nosniff", "cadre", "versions_visibles"},
    "nikto": {"hsts", "csp", "nosniff", "cadre", "versions_visibles"},
    "subfinder": {"sous_domaines"}, "owasp amass": {"sous_domaines"},
}

# Un même problème dit avec d'autres mots par un autre outil (Nikto, ZAP, SpiderFoot) :
# reconnu par son texte, pour ne faire qu'UNE ligne avec la clé des lectures.
_CLE_PAR_TEXTE = [
    (re.compile(r"\bhsts\b|strict-transport", re.I), "hsts"),
    (re.compile(r"\bcsp\b|content-security-policy", re.I), "csp"),
    (re.compile(r"x-content-type|nosniff", re.I), "nosniff"),
    (re.compile(r"x-frame-options|clickjacking|page piégée", re.I), "cadre"),
    (re.compile(r"se présente|version (exacte|visible)|affiche le nom et la version", re.I),
     "versions_visibles"),
    (re.compile(r"certificat", re.I), "certificat"),
]
# Un point que l'outil lui-même donne pour douteux reste « à surveiller », pas important.
_DOUTEUX = re.compile(r"fausse alerte|à vérifier|peut-être", re.I)

# À gravité égale, ce qui compte le plus d'abord (et donc les actions dans cet ordre).
PRIORITE = ["secret_expose", "fuite_adresse", "fuite_darkweb", "spf", "dmarc", "spf_permissif", "spf_trop_long", "liste_noire", "starttls_mx",
            "certificat_mail", "domaines_imitateurs", "dkim", "dkim_faible",
            "dmarc_rapports", "mta_sts", "tls_rpt", "dnssec", "fuite_site", "comptes_mail"]

MAX_ACTIONS = 3
MAX_RISQUES = 3
MAX_PROBLEMES = 10
MAX_BIEN = 12

_COULEUR = {"bon": "bon", "attention": "attention", "mauvais": "mauvais",
            "urgent": "urgent", "inconnu": "inconnu"}


def _cle_base(cle):
    return (cle or "").split(":", 1)[0]


def _gravite(cle, titre):
    for motif, cle_motif, niveau in _GRAVITE_TITRE:
        if cle == cle_motif and motif.search(titre or ""):
            return niveau
    return GRAVITE.get(cle, IMPORTANT)


def _bons_points(puces):
    """Les puces d'une lecture qui disent qu'une protection est EN PLACE."""
    return [p for p in puces or []
            if re.search(r"\b(présent|activé|en place|propres)\b", p, re.I)
            and not re.search(r"\b(absent|non activé|manque|passent|none|surveille|"
                              r"trop long|invalide|pas pu|pas en place|quarantine)|[+?]all", p, re.I)]


# Une puce qui dit qu'un point n'a PAS pu être vérifié (serveur mail injoignable depuis la
# machine, liste noire qui ne répond pas) : ni bon ni mauvais, on le dit à part.
_PAS_VERIFIE = re.compile(r"\bpas pu (le )?(tester|vérifier)\b", re.I)


def _lire(nom, sortie, cible):
    """(l1, l2, puces, clés) d'une lecture, ou None si Vigie ne sait pas la lire."""
    lecture = lectures.LECTURES.get((nom or "").strip().lower())
    if not lecture or not lectures._lignes(sortie):
        return None
    try:
        resultat = lecture(sortie, (cible or "").strip().lower())
    except Exception:          # une lecture qui plante ne casse pas la conclusion
        return None
    if not resultat:
        return None
    l1, l2, puces, cles = (list(resultat) + [[], []])[:4]
    return l1, l2, puces or [], cles or []


# Clés qui ne répondent pas à la question du combo (dites à côté du verdict).
HORS_QUESTION = {"messagerie": {"fuite_site", "fuite_adresse", "comptes_mail"}}
_RANG = {"urgent": CRITIQUE, "mauvais": IMPORTANT, "attention": INFO, "bon": "OK"}


def _niveau(liste):
    pire = min((ORDRE[p["niveau"]] for p in liste), default=ORDRE.get("OK", 3))
    return ("urgent" if pire == ORDRE[CRITIQUE] else
            "mauvais" if pire == ORDRE[IMPORTANT] else
            "attention" if liste else "bon")


def _cible_outil(nom, cible):
    """La cible telle que l'outil l'a reçue (le domaine d'une adresse pour theHarvester)."""
    if "@" in cible and nom.lower() == "theharvester":
        return cible.split("@", 1)[1]
    return cible


def conclure(combo, cible, sorties):
    """La conclusion unique d'un combo.

    `sorties` : [{"outil", "reussi", "sortie", "saute", "lance_par_vigie"}] (comme
    combos.regrouper). Renvoie {"question", "verdict", "niveau", "bien": [...],
    "problemes": [{"titre", "niveau", "outils", "cle"}], "desaccords": [...],
    "risques": [...], "actions": [...], "fiabilite"}.
    """
    question, reponses = QUESTIONS.get(combo.get("id"), _QUESTION_PAR_DEFAUT)
    # Adresse Gmail, Outlook… : theHarvester sur tout gmail.com = bruit technique, mis de
    # côté (Anass, 07/12/2026). Les vrais résultats (comptes, fuites) passent devant.
    bruit = []
    for s in sorties:
        phrase = fournisseurs.bruit(s["outil"], cible)
        if phrase:
            bruit.append(phrase if s.get("lance_par_vigie") else
                         fournisseurs.raison_sautee(s["outil"], cible))
    faits = [s for s in sorties if s.get("lance_par_vigie")
             and not fournisseurs.bruit(s["outil"], cible)]
    lus, pannes, vides = [], [], []
    bien, problemes = [], {}               # problemes : clé -> dict
    a_confirmer = []
    notes = []             # dit juste sous la réponse (Consensus absent : on bascule)

    def ajouter(cle, titre, niveau, outil):
        base = _cle_base(cle)
        # Une même chose vue par plusieurs outils = une seule ligne, la plus grave.
        p = problemes.setdefault(cle, {"cle": cle, "base": base, "titre": titre,
                                       "niveau": niveau, "outils": []})
        if outil not in p["outils"]:
            p["outils"].append(outil)
        if ORDRE[niveau] < ORDRE[p["niveau"]]:
            p["niveau"] = niveau
            if base not in TITRES:
                p["titre"] = titre

    lectures_par_outil = {}
    cles_portes = set()            # les problèmes « porte ouverte » (machine:porte)
    toutes_portes = {}             # toutes les portes vues, même normales (le compte)
    for s in faits:
        nom = s["outil"]
        if not s.get("reussi"):
            if nom == consensus.NOM and s.get("absent"):
                notes.append(consensus.ABSENT)
                continue
            pannes.append(nom)
            continue
        sortie = s.get("sortie") or ""
        cible_outil = s.get("cible") or _cible_outil(nom, cible)
        lu = _lire(nom, sortie, cible_outil)
        # Le lecteur du bilan (failles, portes, avec leur gravité) : comme le rapport
        # fusionné. Seules les failles et les portes non « normales » sont des problèmes.
        try:
            trouves = bilan.trouvailles({"outil": nom, "sortie": sortie},
                                        bilan.cle_cible(cible_outil))
        except Exception:
            trouves = []
        graves = [(cle, niveau, texte) for genre, cle, niveau, texte in trouves
                  if genre in ("faille", "porte") and niveau in (CRITIQUE, IMPORTANT, INFO)
                  and not (genre == "porte" and niveau == INFO)]
        for genre, cle, niveau, texte in trouves:
            if genre == "porte":
                t = toutes_portes.setdefault(cle, {"cle": cle, "niveau": niveau,
                                                   "texte": texte, "outils": []})
                if nom not in t["outils"]:
                    t["outils"].append(nom)
                if niveau not in (INFO, "OK"):
                    cles_portes.add(cle)
        # Un outil que seul le lecteur du bilan sait lire (ZAP, SpiderFoot, Nmap…) et qui
        # n'a rien relevé : c'est une bonne nouvelle, pas une sortie illisible.
        lisible = nom.lower() in bilan.LECTEURS or (
            nom.lower() in bilan._NOMS_ZAP and ('"site"' in sortie or "<OWASPZAPReport" in sortie))
        if lu is None and not graves and lisible and lectures._lignes(sortie):
            lus.append(nom)
            lectures_par_outil[nom.lower()] = None
            bien.append(f"{nom} n'a relevé aucun problème.")
            continue
        if lu is None and not graves:
            if not lectures._lignes(sortie):
                vides.append(nom)
                phrase = lectures.rien(nom)
                if phrase:
                    bien.append(f"{phrase} ({nom})")
            continue
        lus.append(nom)
        lectures_par_outil[nom.lower()] = lu
        for cle, niveau, texte in graves:
            for motif, cle_connue in _CLE_PAR_TEXTE:
                if motif.search(texte):
                    cle, texte = cle_connue, TITRES[cle_connue]
                    break
            if _DOUTEUX.search(texte) and niveau != CRITIQUE:
                niveau = INFO
            ajouter(cle, texte, niveau, nom)
        if lu is None:
            continue
        l1, _, puces, cles = lu
        for puce in puces:
            if _PAS_VERIFIE.search(puce):
                a_confirmer.append(f"{puce} ({nom})")
        douteux = consensus.comptes(sortie)["a_verifier"] if nom == consensus.NOM else {}
        if douteux:
            noms = list(douteux)
            a_confirmer.append(
                f"{len(noms)} compte{'s' if len(noms) > 1 else ''} peut-être là, à vérifier "
                f"à la main (indice faible) : {', '.join(noms[:8])}"
                + (" …" if len(noms) > 8 else "") + f" ({nom})")
        if not cles and not graves and not douteux:
            bien.append(f"{l1} ({nom})")
        # Le « parce qu'il y a ci et ça » : chaque protection en place, une par ligne.
        for b in _bons_points(puces):
            bien.append(f"{b} ({nom})")
        for cle in cles:
            cle, titre = cle if isinstance(cle, tuple) else (cle, "")
            niveau = _gravite(cle, titre)
            ajouter(cle, TITRES.get(cle) if cle in TITRES and not titre else titre or l1,
                    niveau, nom)
        # Les lectures sans clés mais avec des niveaux (Nmap, Nuclei : « dont 1 grave »)
        # sont couvertes par le lecteur du bilan ci-dessus.

    # Pseudo : les comptes de TOUS les outils, réunis sans doublon (« GitHub » de Sherlock
    # = « Github » de user-scanner = github.com de Maigret), en une seule phrase.
    if combo.get("cible") == "pseudo" and "comptes_pseudo" in problemes:
        sites = _comptes(sorties, lus)
        if sites:
            noms = [s["nom"] for s in sites]
            recoupes = sum(1 for s in sites if len(s["outils"]) > 1)
            par_consensus = [s["nom"] for s in sites if consensus.NOM in s["outils"]]
            autres = [s for s in sites if consensus.NOM not in s["outils"]]
            debut = (f"Le pseudo est visible sur {len(sites)} site"
                     f"{'s' if len(sites) > 1 else ''} (sans doublon)")
            if par_consensus:
                # Les résultats de Consensus d'abord, avec leur source (Anass, 07/12/2026).
                titre = (f"{debut}. {consensus.SOURCE} : {', '.join(par_consensus[:12])}"
                         + (" …" if len(par_consensus) > 12 else ""))
                if autres:
                    qui = sorted({o for s in autres for o in s["outils"]})
                    titre += (f". Vu en plus par {' et '.join(qui)} seulement : "
                              + ", ".join(s["nom"] for s in autres[:8])
                              + (" …" if len(autres) > 8 else ""))
            else:
                titre = (f"{debut} : {', '.join(noms[:12])}" + (" …" if len(noms) > 12 else "")
                         + (f". {recoupes} vu{'s' if recoupes > 1 else ''} par plusieurs "
                            "outils" if recoupes and len(lus) > 1 else ""))
            problemes["comptes_pseudo"]["titre"] = titre
    # Adresse : les comptes de tous les outils (Holehe, Blackbird) réunis, nommés.
    if combo.get("cible") == "email" and "comptes_mail" in problemes:
        par_site = {}
        for s in faits:
            if s["outil"] in lus:
                for site in lectures.comptes_adresse(s.get("sortie") or ""):
                    par_site.setdefault(site.lower(), site)
        sites = list(par_site.values())
        if sites:
            noms = sites
            problemes["comptes_mail"]["titre"] = (
                f"L'adresse a un compte sur {len(sites)} site{'s' if len(sites) > 1 else ''}"
                f" : {', '.join(noms[:12])}" + (" …" if len(noms) > 12 else ""))
    if combo.get("id") == "fuites":
        _sources_des_fuites(problemes, sorties, bien, cible)
    en_bref, portes_douteuses = "", []
    if toutes_portes:
        en_bref, portes_douteuses = _portes_reunies(problemes, cles_portes, toutes_portes,
                                                    faits, cible)
    liste = sorted(problemes.values(), key=lambda p: (
        ORDRE[p["niveau"]], PRIORITE.index(p["base"]) if p["base"] in PRIORITE
        else len(PRIORITE), -len(p["outils"]), p["titre"]))
    if not lus and not vides:
        niveau = "inconnu"
        verdict = ("On ne peut pas conclure : aucun outil n'a donné de résultat lisible. "
                   "Regarde plus bas ce qui s'est passé pour chacun.")
    else:
        # Un point qui ne répond pas à LA question du combo (une fuite de données dans le
        # combo e-mails) ne change pas la réponse : il est ajouté à côté, et la couleur
        # suit le plus grave des deux.
        a_cote = HORS_QUESTION.get(combo.get("id"), set())
        # Une porte que Nmap ne confirme pas ne fait pas la réponse : elle est dite à
        # côté (« À vérifier : … »), avec sa gravité.
        dans = [p for p in liste if p["base"] not in a_cote and not p.get("a_verifier")]
        douteux = [p for p in liste if p.get("a_verifier")
                   and p["niveau"] in (CRITIQUE, IMPORTANT)]
        hors = [p for p in liste if p["base"] in a_cote
                and p["niveau"] in (CRITIQUE, IMPORTANT)]
        niveau = _niveau(dans)
        verdict = reponses[niveau]
        if niveau == "attention" and len(dans) > 1:
            verdict = verdict.replace("un point à surveiller",
                                      f"{len(dans)} points à surveiller")
        if hors:
            verdict += " Mais attention : " + " ; ".join(
                p["titre"][0].lower() + p["titre"][1:] for p in hors[:2]) + "."
            if ORDRE[_RANG[_niveau(hors)]] < ORDRE[_RANG[niveau]]:
                niveau = _niveau(hors)
        if douteux:
            if niveau in ("bon", "attention"):
                niveau = "attention"
                verdict = ("Aucune porte dangereuse confirmée par Nmap, mais Naabu en "
                           "signale : à vérifier à la main.")
            verdict += " En priorité : " + " ; ".join(
                _nom_porte(p) for p in douteux[:3]) + "."

    desaccords = _desaccords(combo, liste, lectures_par_outil, pannes, lus, sorties)
    if portes_douteuses:
        desaccords.insert(0, portes_douteuses)
    risques = _risques(liste)
    actions = _actions(liste) if niveau != "inconnu" else []
    if niveau == "bon":
        actions = [RIEN_A_FAIRE]
    total = len(faits)
    if niveau == "inconnu":
        fiabilite = ""
    elif len(lus) + len(vides) == total and total > 1:
        fiabilite = f"Conclusion tirée des {total} outils du combo, recoupés entre eux."
    elif len(lus) + len(vides) == 1:
        fiabilite = ("Conclusion tirée d'un seul outil : à confirmer en relançant le combo."
                     if total > 1 else "Conclusion tirée du seul outil de ce combo.")
    else:
        fiabilite = (f"Conclusion tirée de {len(lus) + len(vides)} outils sur {total} "
                     "(les autres n'ont rien donné de lisible).")
    # Le rappel « ces vérifications sont automatisées » : une seule fois, et seulement s'il
    # y a quelque chose à corriger (Anass, 07/12/2026).
    rapidite = consequences.RAPIDITE if niveau in ("attention", "mauvais", "urgent") \
        else ""
    return {"question": question, "verdict": verdict, "niveau": niveau,
            "rapidite": rapidite, "en_bref": en_bref,
            "bien": list(dict.fromkeys(bien))[:MAX_BIEN],
            "problemes": [{**{k: p[k] for k in ("cle", "titre", "niveau", "outils")},
                           "a_verifier": bool(p.get("a_verifier"))}
                          for p in liste[:MAX_PROBLEMES]],
            "reste": max(0, len(liste) - MAX_PROBLEMES),
            "desaccords": desaccords, "a_confirmer": list(dict.fromkeys(a_confirmer)),
            "risques": risques, "actions": actions,
            "fiabilite": fiabilite, "bruit": list(dict.fromkeys(bruit)),
            "notes": list(dict.fromkeys(notes))}


def _portes_reunies(problemes, cles_portes, toutes_portes, faits, cible):
    """Une ligne par porte (toutes machines réunies), confirmée ou non par Nmap, à la place
    des lignes « machine:porte ». Renvoie (la phrase qui compte comme la liste, la phrase
    « Naabu voit, Nmap ne confirme pas » ou "")."""
    nmap = bilan.nmap_vu(faits)
    groupes = bilan.grouper_portes(list(toutes_portes.values()), cible, nmap)
    for cle in cles_portes:
        problemes.pop(cle, None)
    for g in groupes:
        if g["niveau"] in (INFO, "OK") or g.get("port") is None:
            continue
        problemes[g["cle"]] = {"cle": g["cle"], "base": g["cle"], "titre": g["texte"],
                               "niveau": g["niveau"], "outils": list(g["outils"]),
                               "port": g["port"], "machines": g["machines"],
                               "a_verifier": g["a_verifier"]}
    en_bref = bilan.resume_portes(groupes, cible, nmap)
    doutes = sorted((g for g in groupes if g["a_verifier"]), key=lambda g: g["port"])
    phrase = ""
    if doutes and nmap["lu"]:
        outils = sorted({o for g in doutes for o in g["outils"]})
        nums = [str(g["port"]) for g in doutes]
        liste = nums[0] if len(nums) == 1 else ", ".join(nums[:-1]) + f" et {nums[-1]}"
        pluriel = len(nums) > 1
        phrase = (f"{' et '.join(outils)} voi{'ent' if len(outils) > 1 else 't'} "
                  f"{'les portes' if pluriel else 'la porte'} {liste} "
                  f"ouverte{'s' if pluriel else ''}, mais Nmap, qui "
                  f"{'les' if pluriel else 'la'} a retestée{'s' if pluriel else ''}, ne "
                  f"{'les' if pluriel else 'la'} voit pas. Cela arrive quand un pare-feu, la "
                  "box ou un antivirus répond à la place du serveur. Vigie "
                  f"{'les' if pluriel else 'la'} garde « à vérifier » : à contrôler à la main.")
    return en_bref, phrase


def _nom_porte(p):
    """« la porte 23 (Telnet) » d'après la ligne réunie."""
    m = re.search(r"\(([^()]*)\)\.", p["titre"]) or re.search(r"\(([^()]*)\)", p["titre"])
    quoi = f" ({m.group(1)})" if m else ""
    return f"la porte {p['port']}{quoi}" if p.get("port") is not None else p["titre"]


def _sources_des_fuites(problemes, sorties, bien, cible):
    """Combo « Fuites de données » : chaque fuite dit d'où elle vient (« Source : surface
    web » / « Source : dark web (Robin/Darkdump) »), et une fuite déjà connue de Have I
    Been Pwned qui se retrouve sur le dark web n'est pas comptée deux fois."""
    from . import combos
    fuites = combos.fuites_sans_doublon(sorties)
    for cle in ("fuite_site", "fuite_adresse"):
        p = problemes.get(cle)
        if not p:
            continue
        genre = "adresse" if cle == "fuite_adresse" else None
        les_siennes = [f for f in fuites if f["genre"] != "dark web"
                       and (f["genre"] == "adresse") == (genre == "adresse")]
        sources = set().union(*(f["sources"] for f in les_siennes)) if les_siennes \
            else {combos.SOURCE_SURFACE}
        noms = ", ".join(f["nom"] for f in les_siennes[:4])
        p["titre"] = (p["titre"].split(" — Source")[0] + (f" ({noms})" if noms and noms
                      not in p["titre"] else "") + " — " + combos.source_texte(sources))
        for f in les_siennes:
            if combos.SOURCE_DARKWEB in f["sources"]:
                for o in f["outils"]:
                    if o not in p["outils"]:
                        p["outils"].append(o)
    p = problemes.get("fuite_darkweb")
    if p:
        propres = [f for f in fuites if f["genre"] == "dark web"]
        if not propres:
            # Tout ce que le dark web a montré est déjà une fuite connue : pas de doublon.
            del problemes["fuite_darkweb"]
            bien.append("Les pages du dark web trouvées parlent de fuites déjà listées "
                        "ci-dessous (pas de nouvelle fuite).")
        else:
            n = len(propres)
            p["titre"] = (f"{cible} est cité sur {n} page{'s' if n > 1 else ''} du dark web"
                          + (" (à vérifier)" if p["niveau"] == INFO else "")
                          + " — " + combos.source_texte({combos.SOURCE_DARKWEB}))
    for cle in ("adresses_publiques",):
        if cle in problemes and "Source" not in problemes[cle]["titre"]:
            problemes[cle]["titre"] += " — " + combos.source_texte({combos.SOURCE_SURFACE})


def _comptes(sorties, lus):
    """[{"nom", "outils"}] : les sites où le pseudo est vu, un par site, tous outils."""
    import urllib.parse
    par_site = {}
    for s in sorties:
        if s["outil"] not in lus:
            continue
        trouves = lectures.comptes_trouves(s.get("sortie") or "")
        for nom, url in trouves.items():
            hote = (urllib.parse.urlsplit(url).hostname or "").lower() if url else ""
            hote = hote[4:] if hote.startswith("www.") else hote
            cle = (hote.split(".")[-2] if hote.count(".") >= 1 else "") or \
                re.sub(r"[^a-z0-9]", "", nom.lower().split(" ")[0].split(".")[0])
            joli = nom if "." not in nom else nom.split(".")[0].capitalize()
            site = par_site.setdefault(cle, {"nom": joli, "outils": []})
            if s["outil"] not in site["outils"]:
                site["outils"].append(s["outil"])
    return sorted(par_site.values(), key=lambda x: (consensus.NOM not in x["outils"],
                                                    -len(x["outils"]), x["nom"].lower()))


def _desaccords(combo, liste, lectures_par_outil, pannes, lus, sorties):
    """Ce qui ne colle pas entre les outils, dit simplement."""
    phrases = []
    for p in liste:
        if p.get("port") is not None:      # les portes : une seule phrase, plus haut
            continue
        muets = [nom for nom in lectures_par_outil
                 if p["base"] in COUVRE.get(nom, ())
                 and nom not in (o.lower() for o in p["outils"])]
        if muets and p["niveau"] in (CRITIQUE, IMPORTANT):
            noms = [s["outil"] for s in sorties if s["outil"].lower() in muets]
            phrases.append(
                f"{' et '.join(p['outils'])} signale{'nt' if len(p['outils']) > 1 else ''} "
                f"« {p['titre']} », mais {', '.join(noms)} ne le voi"
                f"{'ent' if len(noms) > 1 else 't'} pas. Vigie garde le problème par "
                "prudence : à vérifier à la main.")
        elif len(lus) > 1 and len(p["outils"]) == 1 and p["niveau"] == CRITIQUE:
            phrases.append(f"« {p['titre']} » n'est vu que par {p['outils'][0]} : à "
                           "confirmer à la relecture.")
    if combo.get("cible") in ("pseudo", "email"):
        comptes = {s["outil"]: len(lectures.comptes_trouves(s.get("sortie") or ""))
                   for s in sorties if s.get("reussi") and s["outil"] in lus
                   and s["outil"].lower() != "theharvester"}
        if len(comptes) > 1 and len(set(comptes.values())) > 1:
            detail = ", ".join(f"{nom} en voit {n}" for nom, n in comptes.items())
            phrases.append(f"Les outils ne trouvent pas le même nombre de comptes ({detail}) : "
                           "c'est normal, chacun vérifie sa propre liste de sites. Vigie "
                           "les additionne sans doublon.")
    if pannes:
        phrases.append(f"{', '.join(pannes)} n'{'ont' if len(pannes) > 1 else 'a'} rien "
                       "donné : la conclusion repose sur les autres outils.")
    return phrases


# Les portes qui font passer les mots de passe en clair (Telnet, FTP, POP3, IMAP).
PORTES_EN_CLAIR = {21, 23, 110, 143}


def _risques(liste):
    """Ce qui peut se passer, à partir des problèmes importants d'abord."""
    importants = [p for p in liste if p["niveau"] in (CRITIQUE, IMPORTANT)] or liste
    phrases = []
    # Les portes en clair trouvées ICI, nommées (Anass, 13/12/2026 : le scénario doit
    # coller aux trouvailles, pas venir d'un stock générique).
    en_clair = [p for p in importants if p.get("port") in PORTES_EN_CLAIR]
    if en_clair:
        noms = [_nom_porte(p) for p in en_clair]
        liste_noms = noms[0] if len(noms) == 1 else ", ".join(noms[:-1]) + f" et {noms[-1]}"
        machines = bilan.liste_machines(sorted({m for p in en_clair for m in p["machines"]}))
        doute = all(p.get("a_verifier") for p in en_clair)
        phrases.append(
            f"Sur {machines}, {liste_noms} "
            f"{'font' if len(noms) > 1 else 'fait'} passer les mots de passe en clair"
            + (" (si Nmap se trompe et qu'elles sont bien ouvertes)" if doute else "")
            + " : quelqu'un sur le chemin (Wi-Fi public, box, prestataire) peut les lire, "
            "puis entrer sur le serveur ou dans la messagerie à votre place.")
    cles = [(p["base"], p["titre"]) for p in importants[:3]]
    phrases += [ph for ph in lectures.ce_qui_peut_se_passer(cles) if ph not in phrases]
    # Les problèmes sans fiche dans consequences.py (ports Nmap, failles Nuclei, alertes
    # ZAP) : le scénario de la base de connaissances, reconnu par le titre.
    if len(phrases) <= (1 if en_clair else 0):
        for p in importants[:3]:
            for s in connaissances.scenarios_du_constat(
                    {"cle": p["base"], "titre": p["titre"], "niveau": p["niveau"]})[:1]:
                phrase = f"Scénario possible : {s['titre']}. {s['resume']}"
                if phrase not in phrases:
                    phrases.append(phrase)
    return phrases[:MAX_RISQUES]


_EXPOSITION = re.compile(r"disclosure|exposure|exposed|\.env\b|\.git\b|backup|\blog file",
                         re.I)


def _actions(liste):
    """1 à 3 actions concrètes, la plus urgente d'abord, sans doublon."""
    actions = []
    for p in liste:
        if p.get("port") is not None:
            # Une porte : son action à elle, qui nomme toutes ses machines ; les portes
            # qui se corrigent ensemble (110 et 143) = une seule action.
            modele = bilan.ACTIONS_PORTES.get(p["port"])
            ensemble = [q for q in liste if q.get("port") is not None and modele
                        and bilan.ACTIONS_PORTES.get(q["port"]) is modele] or [p]
            action = bilan.action_porte(ensemble, cible=(p.get("machines") or [""])[0])
            if action not in actions:
                actions.append(action)
            if len(actions) >= MAX_ACTIONS:
                break
            continue
        action = ACTIONS.get(p["base"])
        if p["base"] == "dmarc" and re.search(r"quarantine|quarantaine", p["titre"], re.I):
            action = ("Passer la règle DMARC de « quarantine » à « reject » (une ligne à "
                      "changer dans le DNS) : les faux e-mails seront refusés, plus seulement "
                      "rangés en indésirables.")
        elif p["base"] == "dmarc" and re.search(r"p=none|surveillance", p["titre"], re.I):
            action = ("Passer la règle DMARC de « none » à « quarantine » puis « reject » "
                      "(une ligne à changer dans le DNS) : les faux e-mails seront refusés.")
        if not action and _EXPOSITION.search(p["titre"]):
            # Nuclei « exposures » (.env, .git, sauvegarde, journal lisibles en ligne).
            action = ("Retirer du site le fichier sensible trouvé (ou en bloquer l'accès), "
                      "puis changer les mots de passe et clés qu'il contenait.")
        if not action:
            fiche = consequences.pour({"cle": p["base"], "titre": p["titre"],
                                       "niveau": p["niveau"]})
            scenarios = fiche.get("scenarios") or []
            prevention = scenarios[0].get("prevention") if scenarios else None
            titre = p["titre"].rstrip(". ")
            action = prevention[0] if prevention else (
                f"Vérifier ce point en ouvrant l'adresse : {titre}." if _DOUTEUX.search(titre)
                else f"Faire corriger ce point par la personne qui gère le site : {titre}.")
        if action not in actions:
            actions.append(action)
        if len(actions) >= MAX_ACTIONS:
            break
    return actions


# --- Affichage -----------------------------------------------------------------------

CSS = """
.conclusion { border-radius:14px; padding:18px 20px; margin:8px 0 22px; border:2px solid; }
.conclusion.bon { background:#eef8f2; border-color:#2e7d4f; }
.conclusion.attention { background:#fff8e8; border-color:#c98a00; }
.conclusion.mauvais { background:#fff1e8; border-color:#c2571a; }
.conclusion.urgent { background:#fdeeed; border-color:#a3241b; }
.conclusion.inconnu { background:#f4f5f7; border-color:#8a94a3; }
.conclusion .question { font-size:13px; font-weight:800; letter-spacing:.04em;
  text-transform:uppercase; color:#5c6676; margin:0; }
.conclusion .verdict { font-size:22px; font-weight:800; color:#13294b; margin:6px 0 12px;
  line-height:1.3; }
.conclusion h3 { font-size:15px; margin:14px 0 4px; color:#13294b; }
.conclusion ul { margin:4px 0 4px 2px; padding:0; list-style:none; }
.conclusion li { margin:5px 0; line-height:1.45; padding-left:24px; position:relative; }
.conclusion li::before { position:absolute; left:2px; font-weight:800; }
.conclusion .ok li::before { content:"✓"; color:#2e7d4f; }
.conclusion .ko li::before { content:"✗"; color:#a3241b; }
.conclusion .ko li.info::before { content:"•"; color:#c98a00; }
.conclusion .ecart li::before { content:"≠"; color:#5c6676; }
.conclusion .bruit li { color:#5c6676; font-size:13px; }
.conclusion .bruit li::before { content:"–"; color:#5c6676; }
.conclusion .risque li::before { content:"!"; color:#a3241b; }
.conclusion ol.faire { margin:4px 0 4px 20px; padding:0; }
.conclusion ol.faire li { padding-left:2px; }
.conclusion ol.faire li::before { content:none; }
.conclusion .qui { color:#5c6676; font-size:12.5px; }
.conclusion .rapidite { font-weight:700; color:#8a1d16; margin:8px 0 4px; }
.conclusion .note-verdict { font-weight:700; color:#9a5f00; margin:-6px 0 10px; }
.conclusion .en-bref { font-weight:700; color:#13294b; margin:-4px 0 10px; }
.conclusion .fiabilite { font-size:13px; color:#5c6676; margin:12px 0 0; }
"""

_MOT_NIVEAU = {CRITIQUE: "Grave", IMPORTANT: "Important", INFO: "À surveiller"}


def en_html(c):
    """La conclusion en HTML, prête à mettre en tête de la page du combo."""
    import html
    e = html.escape
    morceaux = [f"<div class='conclusion {_COULEUR[c['niveau']]}'>",
                f"<p class='question'>{e(c['question'])}</p>",
                f"<p class='verdict'>{e(c['verdict'])}</p>"]
    for note in c.get("notes") or []:
        morceaux.append(f"<p class='note-verdict'>{e(note)}</p>")
    if c.get("en_bref"):
        morceaux.append(f"<p class='en-bref'>{e(c['en_bref'])}</p>")
    if c["bien"] or c["problemes"]:
        morceaux.append("<h3>Pourquoi</h3>")
    if c["bien"]:
        morceaux.append("<ul class='ok'>" + "".join(f"<li>{e(b)}</li>" for b in c["bien"])
                        + "</ul>")
    if c["problemes"]:
        lignes = []
        for p in c["problemes"]:
            classe = " class='info'" if p["niveau"] == INFO else ""
            mot = _MOT_NIVEAU.get(p['niveau'], '') + (" (à vérifier)" if p.get("a_verifier")
                                                       and p["niveau"] != INFO else "")
            lignes.append(f"<li{classe}><b>{mot}</b> : "
                          f"{e(p['titre'])} <span class='qui'>(vu par "
                          f"{e(', '.join(p['outils']))})</span></li>")
        if c.get("reste"):
            lignes.append(f"<li class='info'>… et {c['reste']} autres points (détail "
                          "plus bas).</li>")
        morceaux.append("<ul class='ko'>" + "".join(lignes) + "</ul>")
    if c["desaccords"]:
        morceaux.append("<h3>Ce qui ne colle pas entre les outils</h3><ul class='ecart'>"
                        + "".join(f"<li>{e(d)}</li>" for d in c["desaccords"]) + "</ul>")
    if c.get("a_confirmer"):
        morceaux.append("<h3>Ce que Vigie n'a pas pu vérifier</h3><ul class='ecart'>"
                        + "".join(f"<li>{e(a)}</li>" for a in c["a_confirmer"]) + "</ul>")
    if c["risques"] or c.get("rapidite"):
        morceaux.append(f"<h3>{e(lectures.TITRE_RISQUES)}</h3>")
    if c["risques"]:
        morceaux.append("<ul class='risque'>"
                        + "".join(f"<li>{e(r)}</li>" for r in c["risques"]) + "</ul>")
    if c.get("rapidite"):
        morceaux.append(f"<p class='rapidite'>{e(c['rapidite'])}</p>")
    if c["actions"]:
        titre = "Quoi faire" if len(c["actions"]) > 1 or c["niveau"] != "bon" else "Et ensuite"
        morceaux.append(f"<h3>{titre}</h3><ol class='faire'>"
                        + "".join(f"<li>{e(a)}</li>" for a in c["actions"]) + "</ol>")
    if c.get("bruit"):
        morceaux.append("<h3>Mis de côté (bruit technique)</h3><ul class='bruit'>"
                        + "".join(f"<li>{e(b)}</li>" for b in c["bruit"]) + "</ul>")
    if c["fiabilite"]:
        morceaux.append(f"<p class='fiabilite'>{e(c['fiabilite'])}</p>")
    return "".join(morceaux) + "</div>"
