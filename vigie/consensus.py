"""Consensus (OSINT Experts Society) : un pseudo sur des milliers de sites, en un seul outil.

Demande d'Anass (07/12/2026) : Consensus réunit les listes de sites et les modules de 19
projets (Sherlock, Maigret, WhatsMyName, user-scanner, Holehe…), retire les doublons et
note chaque résultat (une règle solide, vue par plusieurs listes, ou un indice faible).
Il devient l'outil principal du combo « Comptes d'un pseudo » ; Sherlock et Maigret ne
tournent plus qu'en secours (Consensus absent, en panne ou muet) ou si Anass les force.

Source vérifiée le 07/12/2026 : paquet PyPI « consensus-osint » 0.4.15, publié par OSINT
Experts Society, qui renvoie au dépôt github.com/OSINT-Experts-Society/Consensus-OSINT
(licence GPL-3.0). Commande : « consensus ». Installation documentée :
« pip install "consensus-osint[modules,pdf]" » ; Vigie pose « consensus-osint[modules] »
par pipx (le PDF ne sert pas, Vigie fait ses propres rapports).

Ligne de Vigie (fiches_outils) :
  consensus scan username:<pseudo> --jsonl --no-breach --no-extract --top 3000 ...
  - --jsonl : une ligne JSON par compte TROUVÉ, au fil de l'eau (si Vigie le coupe au
    temps maximum, ce qui est déjà écrit est gardé) ;
  - --no-breach : JAMAIS de recherche dans des fuites de données (règles d'or, CNIL) ;
  - --no-extract : Vigie ne recopie pas les noms, biographies, liens des profils ;
  - jamais --allow-loud (modules qui préviennent la personne), jamais --ai, jamais -r.

Lecture : chaque ligne trouvée porte le site, l'adresse, et des indices de fiabilité.
Comme Consensus lui-même (presentation.assessment), un résultat est « à vérifier » quand
la règle est faible (_weak_rule), que la page ne cite pas le pseudo
(_page_mentions_query = false) ou que le nom diffère de celui des autres sites ; sinon il
est « trouvé ». Un même site (même _service_host) = une seule ligne.
"""
import json
import re
import urllib.parse

NOM = "Consensus"
# La source à afficher (demande d'Anass, 07/12/2026).
SOURCE = "Trouvé par Consensus (corrélation de plusieurs outils)"
ETIQUETTE = "Consensus (corrélation de plusieurs outils)"
ABSENT = "Consensus non installé, résultats Sherlock/Maigret uniquement."

# Catégories de Consensus qui ne sont PAS des comptes (analyse, liens de recherche).
_PAS_UN_COMPTE = {"analysis", "dorks"}
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def lignes(sortie):
    """Les résultats JSON de Consensus dans une sortie (les autres lignes sont ignorées)."""
    for ligne in _ANSI.sub("", sortie or "").splitlines():
        ligne = ligne.strip()
        if not ligne.startswith("{"):
            continue
        try:
            donnee = json.loads(ligne)
        except ValueError:
            continue
        if isinstance(donnee, dict) and "query_type" in donnee and "status" in donnee:
            yield donnee


def ressemble(sortie):
    """Vrai si la sortie vient de Consensus (au moins une ligne JSON à son format)."""
    return next(lignes(sortie), None) is not None


def _hote(resultat):
    extra = resultat.get("extra") if isinstance(resultat.get("extra"), dict) else {}
    hote = extra.get("_service_host") or \
        (urllib.parse.urlsplit(resultat.get("url") or "").hostname or "")
    hote = hote.lower()
    return hote[4:] if hote.startswith("www.") else hote


def _a_verifier(resultat):
    """Les mêmes réserves que Consensus (« Needs review ») : indice faible."""
    extra = resultat.get("extra") if isinstance(resultat.get("extra"), dict) else {}
    if resultat.get("verification_failed"):
        return True
    if extra.get("_weak_rule") or extra.get("_page_mentions_query") is False:
        return True
    if extra.get("_consensus") == "name differs from majority":
        return True
    confiance = resultat.get("confidence")
    return isinstance(confiance, (int, float)) and confiance < 0.5


def _joli(resultat, hote):
    site = (resultat.get("site") or "").strip()
    # « GitHub (User) » -> « GitHub » ; « github.sponsors » -> « GitHub »
    site = re.sub(r"\s*[\(\[-].*$", "", site).strip() if site else ""
    if not site or "." in site:
        morceaux = hote.split(".")
        site = (morceaux[-2] if len(morceaux) >= 2 else hote).capitalize()
    return site


def comptes(sortie):
    """Les comptes trouvés par Consensus, UN par site (le plus sûr gardé).

    Renvoie {"surs": {site: adresse}, "a_verifier": {site: adresse},
    "listes": {site: nombre de listes d'origine qui connaissent ce site}}.
    """
    par_hote = {}
    for r in lignes(sortie):
        if r.get("status") != "found" or r.get("category") in _PAS_UN_COMPTE:
            continue
        hote = _hote(r)
        if not hote:
            continue
        douteux = _a_verifier(r)
        deja = par_hote.get(hote)
        if deja and (deja["douteux"] <= douteux):
            continue             # on garde le résultat le plus sûr pour ce site
        extra = r.get("extra") if isinstance(r.get("extra"), dict) else {}
        par_hote[hote] = {"site": _joli(r, hote), "url": r.get("url") or "",
                          "douteux": douteux,
                          "listes": int(extra.get("_source_count") or 0)}
    surs, douteux, listes = {}, {}, {}
    for hote, c in sorted(par_hote.items(), key=lambda x: x[1]["site"].lower()):
        cible = douteux if c["douteux"] else surs
        nom = c["site"]
        if nom in surs or nom in douteux:      # deux sites au même joli nom
            nom = hote
        cible[nom] = c["url"]
        listes[nom] = c["listes"]
    return {"surs": surs, "a_verifier": douteux, "listes": listes}


def comptes_surs(sortie):
    """{site: adresse} des comptes que Consensus donne pour sûrs."""
    return comptes(sortie)["surs"]


def lecture(sortie, cible):
    """La lecture en français (l1, l2, puces, clés) d'une sortie de Consensus, ou None."""
    if not ressemble(sortie):
        return None
    c = comptes(sortie)
    surs, douteux = c["surs"], c["a_verifier"]
    pluriel = lambda n, mot: f"{n} {mot}{'s' if n > 1 else ''}"   # noqa: E731
    adresse = "@" in (cible or "")          # Consensus lancé sur une adresse e-mail
    quoi = "l'adresse" if adresse else "le pseudo"
    if not surs and not douteux:
        return (f"Consensus ne voit {quoi} « {cible} » sur aucun site.",
                "Il a vérifié des milliers de sites d'un coup : personne ne peut "
                "retrouver de compte public à ce nom. C'est discret.", [], [])
    puces = []
    for nom, url in surs.items():
        n = c["listes"].get(nom) or 0
        recoupe = f" — site connu de {n} des outils réunis" if n > 1 else ""
        puces.append(f"{'Un compte existe' if adresse else 'Ton pseudo est là'} : "
                     f"{nom} ({url}){recoupe}")
    for nom, url in douteux.items():
        puces.append(f"Peut-être là, à vérifier : {nom} ({url}) — indice faible (la page "
                     "ne prouve pas que c'est ce compte)")
    if surs:
        apercu = ", ".join(list(surs)[:6]) + (" …" if len(surs) > 6 else "")
        if adresse:
            l1 = (f"L'adresse « {cible} » a un compte sur {pluriel(len(surs), 'site')} : "
                  f"{apercu}.")
            l2 = (f"{SOURCE} : un site n'apparaît qu'une fois, même si plusieurs outils le "
                  "connaissent. Chaque compte est une porte d'entrée si le même mot de passe "
                  "sert ailleurs.")
        else:
            l1 = (f"Ton pseudo « {cible} » est visible sur {pluriel(len(surs), 'site')} : "
                  f"{apercu}.")
            l2 = (f"{SOURCE} : un site n'apparaît qu'une fois, même si plusieurs outils le "
                  "connaissent. Attention : un même pseudo peut appartenir à quelqu'un "
                  "d'autre, ouvre chaque lien pour vérifier.")
        if douteux:
            l2 += (f" {pluriel(len(douteux), 'autre site')} à vérifier à la main "
                   "(indice faible).")
        return l1, l2, puces, ["comptes_mail" if adresse else "comptes_pseudo"]
    return (f"Consensus voit {quoi} « {cible} » peut-être sur "
            f"{pluriel(len(douteux), 'site')}, mais sans preuve solide.",
            f"Ce sont des indices faibles (la page ne cite pas clairement {quoi}) : "
            "ouvre chaque lien pour vérifier avant d'en parler.", puces, [])


# --- Le combo « Comptes d'un pseudo » --------------------------------------------------

# Un nom Instagram : 1 à 30 caractères, lettres, chiffres, « . » et « _ » ; pas de point
# au début, à la fin, ni deux points de suite.
_INSTAGRAM = re.compile(r"^(?!\.)(?!.*\.\.)(?!.*\.$)[A-Za-z0-9._]{1,30}$")


def ressemble_instagram(pseudo):
    """Le pseudo peut-il être un nom de compte Instagram ?"""
    return bool(_INSTAGRAM.match((pseudo or "").strip().lstrip("@")))


OSINTGRAM_PAS_AUTO = (
    "Le pseudo peut être un compte Instagram, mais Osintgram n'est pas lancé "
    "automatiquement : sa version 2.0 est une page web à ouvrir soi-même, qui demande "
    "une clé payante (HikerAPI) ou la connexion à un compte Instagram (risque de "
    "blocage), et qui lit aussi les abonnés de la personne (données d'autres gens). "
    "Consensus vérifie déjà si le compte Instagram existe.")
OSINTGRAM_PAS_INSTAGRAM = (
    "Ce pseudo ne peut pas être un nom Instagram (seulement lettres, "
    "chiffres, « . » et « _ », 30 caractères au plus).")


def decision_secours(outil, compte_consensus, force):
    """Sherlock et Maigret : on les lance, ou pas ? Renvoie (lancer, phrase).

    `compte_consensus` : le compte rendu de Consensus (lancer_seul.lancer), ou None s'il
    n'a pas tourné. `force` : la case « lancer aussi … » cochée.
    """
    c = compte_consensus or {}
    if c.get("absent"):
        return True, ABSENT
    if force:
        return True, f"Lancé à ta demande (case « lancer aussi {outil} » cochée)."
    if not c or not c.get("lance") or c.get("code") or c.get("panne"):
        return True, (f"Consensus n'a pas donné de résultat : {outil} prend le relais.")
    n = len(comptes(c.get("sortie") or "")["surs"])
    if not n:
        # Rien, ou seulement des indices faibles : un 2e avis est utile.
        return True, (f"Consensus n'a trouvé aucun compte sûr : {outil} vérifie une 2e "
                      "fois avec sa propre liste de sites.")
    return False, (f"Consensus a déjà trouvé {n} compte{'s' if n > 1 else ''} "
                   f"en recoupant plusieurs outils (dont la liste de {outil}). Coche « lancer "
                   f"aussi {outil} » pour le forcer.")
