"""Tester une partie protégée par mot de passe : on donne au moteur d'audit le cookie de
connexion de l'opérateur (injection de session).

Demande d'Anass (10/12/2026) : beaucoup de failles ne se voient qu'une fois CONNECTÉ (un
IDOR sur un compte client, une page d'admin). Decepticon ne sait pas se connecter tout
seul (formulaire, double authentification, captcha). La bonne méthode, et la plus sûre :
  1. l'OPÉRATEUR se connecte à la main dans son navigateur ;
  2. il copie le cookie de session (ou le jeton) ;
  3. Vigie le garde et l'ajoute aux requêtes des agents pendant le run.

GARDE-FOU CENTRAL (sortie hostile) : le cookie n'est JAMAIS envoyé ailleurs que vers le
domaine autorisé. Si un agent, trompé par une page piégée, essaie une URL chez quelqu'un
d'autre, `entetes_pour(url)` ne rend rien : le cookie du client ne fuite pas.

Le cookie est gardé sur la machine (donnees/sessions.json, droits 600), jamais sur GitHub,
jamais réaffiché en entier. Une session a une durée de vie courte (par défaut 8 h) : une
session expirée n'est plus utilisée.
"""
import datetime
import json
import os
import re
import time

FICHIER = os.path.join("donnees", "sessions.json")
DUREE_DEFAUT = 8 * 3600          # secondes : un cookie de session ne vit pas des jours
# Ce qu'on accepte dans un cookie : pas de retour à la ligne ni de caractère de contrôle
# (sinon on pourrait injecter un autre en-tête HTTP).
_COOKIE = re.compile(r"^[\x20-\x7e]{1,8000}$")


class Refus(ValueError):
    """Session refusée (cookie douteux, domaine absent) : raison en français."""


def _hote(url_ou_hote):
    """Le domaine seul, en minuscules (sans http://, sans chemin, sans port)."""
    texte = (url_ou_hote or "").strip().lower()
    texte = re.sub(r"^[a-z]+://", "", texte).split("/")[0]
    return texte.split(":")[0].strip(".")


def _meme_domaine(hote, autorise):
    """hote est-il le domaine autorisé ou un de ses sous-domaines ?"""
    return bool(hote) and (hote == autorise or hote.endswith("." + autorise))


def _lire():
    try:
        with open(FICHIER, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _ecrire(donnees):
    os.makedirs(os.path.dirname(os.path.abspath(FICHIER)), mode=0o700, exist_ok=True)
    descripteur = os.open(FICHIER, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descripteur, "w", encoding="utf-8") as f:
        json.dump(donnees, f, ensure_ascii=False, indent=2)
    os.chmod(FICHIER, 0o600)


def enregistrer(domaine, cookie="", jeton="", duree=DUREE_DEFAUT):
    """Garde la session de l'opérateur pour un domaine. `cookie` = la chaîne « nom=valeur;
    … » copiée du navigateur ; `jeton` = un Bearer (API). Au moins l'un des deux."""
    hote = _hote(domaine)
    if not hote or "." not in hote:
        raise Refus("Donne le domaine de la cible (par exemple pavillon-noir.tech).")
    cookie, jeton = (cookie or "").strip(), (jeton or "").strip()
    if not cookie and not jeton:
        raise Refus("Colle le cookie de session (ou un jeton) copié depuis ton navigateur "
                    "une fois connecté.")
    for valeur in (cookie, jeton):
        if valeur and not _COOKIE.match(valeur):
            raise Refus("Ce cookie contient des caractères interdits. Recopie-le proprement "
                        "depuis les outils du navigateur (onglet Réseau ou Application).")
    donnees = _lire()
    donnees[hote] = {"cookie": cookie, "jeton": jeton,
                     "expire": time.time() + max(60, int(duree))}
    _ecrire(donnees)
    fin = datetime.datetime.fromtimestamp(donnees[hote]["expire"]).strftime("%H:%M")
    return f"Session enregistrée pour {hote} (valable jusqu'à {fin} environ)."


def oublier(domaine):
    donnees = _lire()
    if donnees.pop(_hote(domaine), None) is None:
        return "Aucune session enregistrée pour ce domaine."
    _ecrire(donnees)
    return f"Session de {_hote(domaine)} oubliée."


def session_active(domaine):
    """La session d'un domaine si elle existe et n'est pas expirée, sinon None."""
    fiche = _lire().get(_hote(domaine))
    if not fiche:
        return None
    if fiche.get("expire", 0) < time.time():
        return None
    return fiche


def entetes_pour(url, domaine_autorise=None):
    """Les en-têtes HTTP à ajouter à une requête d'agent vers `url`. VIDE si l'URL n'est pas
    sur le domaine autorisé (le cookie du client ne doit jamais partir ailleurs).

    On cherche une session enregistrée dont le domaine couvre l'hôte de l'URL (le domaine
    lui-même ou un de ses sous-domaines). Si `domaine_autorise` est donné, l'hôte doit AUSSI
    en relever : double verrou contre une URL piégée vers un autre site."""
    hote = _hote(url)
    if domaine_autorise and not _meme_domaine(hote, _hote(domaine_autorise)):
        return {}
    fiche = None
    for domaine in _lire():
        if _meme_domaine(hote, domaine) and session_active(domaine):
            fiche = session_active(domaine)
            break
    if not fiche:
        return {}
    entetes = {}
    if fiche.get("cookie"):
        entetes["Cookie"] = fiche["cookie"]
    if fiche.get("jeton"):
        entetes["Authorization"] = "Bearer " + fiche["jeton"]
    return entetes


def resume(domaine):
    """Une ligne pour l'écran : y a-t-il une session, jusqu'à quand (sans montrer le cookie)."""
    fiche = session_active(domaine)
    if not fiche:
        return ""
    fin = datetime.datetime.fromtimestamp(fiche["expire"]).strftime("%H:%M")
    quoi = "cookie" if fiche.get("cookie") else "jeton"
    return f"Session {quoi} active pour {_hote(domaine)} (jusqu'à ~{fin})."


MODE_EMPLOI = """\
Tester une partie protégée (connexion) — la méthode sûre :

1. Dans TON navigateur, connecte-toi normalement au site de la cible (identifiant + mot de
   passe, double authentification s'il y en a une).
2. Ouvre les outils du navigateur (touche F12), onglet « Réseau » : clique une page du
   site, puis, dans la requête, copie la ligne « Cookie: … » (tout après « Cookie: »).
3. Dans Vigie, enregistre-la pour ce domaine ; Vigie l'ajoutera aux requêtes des agents
   pendant le run, et seulement vers CE domaine.
4. Le run fini (ou la session expirée), Vigie oublie le cookie. Déconnecte-toi du site.

Rappel : ne fais ça que sur TA cible ou une cible qui t'a donné son accord écrit. Le cookie
donne accès au compte : Vigie le garde sur ta machine, en droits 600, jamais sur GitHub.
"""
