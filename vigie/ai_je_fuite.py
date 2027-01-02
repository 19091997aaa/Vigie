"""« Ai-je fuité ? » : un mot de passe ou MON adresse est-il dans une fuite connue ?

Demande d'Anass (02/01/2027) : la même chose que le site Have I Been Pwned, dans Vigie, sans
abonnement payant. Deux questions, deux sources gratuites et sans clé :

1. **Le mot de passe** : Pwned Passwords (Have I Been Pwned), gratuit, sans clé ni limite.
   Le mot de passe ne quitte JAMAIS l'ordinateur : Vigie calcule son empreinte (SHA-1),
   n'envoie que les 5 premiers caractères, reçoit des centaines de fins d'empreintes et
   cherche la bonne ici. « Add-Padding » cache en plus la taille de la réponse.
   Le mot de passe n'est ni gardé, ni noté au journal, ni réaffiché.
2. **Mon adresse** : avec une clé HIBP déjà rangée (fuites.cle()), HIBP ; sinon
   XposedOrNot, gratuit et sans clé (25 questions par heure, 100 par jour).

Garde-fous : XposedOrNot réserve son accès gratuit à un usage PERSONNEL, et chercher
l'adresse d'un autre dans des fuites sans son accord est interdit (CNIL). Cette page ne sert
donc qu'à SA propre adresse (case obligatoire) ; elle n'entre ni dans un combo, ni dans le
diagnostic, ni dans un rapport de client. Pour un client : combo « Fuites de données ».
Jamais une donnée de fuite : le nom, l'année et le genre de données seulement.
"""
import hashlib
import json
import urllib.error
import urllib.parse
import urllib.request

from . import fuites

MOTS_DE_PASSE = "https://api.pwnedpasswords.com/range/"
XON = "https://api.xposedornot.com/v1/breach-analytics?email="
SOURCE_XON = "XposedOrNot"
SOURCE_HIBP = "Have I Been Pwned"
INJOIGNABLE = ("{} ne répond pas (pas d'internet, ou site bloqué). Rien n'a été vérifié : "
               "réessaie dans quelques minutes.")


class Refus(Exception):
    """La question ne part pas : raison en français."""


class PasVerifie(Exception):
    """La source n'a pas répondu clairement : jamais « aucune fuite » dans ce cas."""


def _lire(url, entetes=None):
    """(code HTTP, texte). Code 0 = injoignable."""
    requete = urllib.request.Request(url, headers={"User-Agent": fuites.AGENT,
                                                   **(entetes or {})})
    try:
        with urllib.request.urlopen(requete, timeout=fuites.DELAI) as reponse:
            return reponse.status, reponse.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as erreur:
        return erreur.code, ""
    except (urllib.error.URLError, OSError, ValueError):
        return 0, ""


def mot_de_passe(secret):
    """Combien de fois ce mot de passe apparaît dans les fuites connues (0 = jamais vu)."""
    if not secret:
        raise Refus("Tape un mot de passe à vérifier.")
    empreinte = hashlib.sha1(secret.encode("utf-8"),  # noqa: S324 — imposé par HIBP
                             usedforsecurity=False).hexdigest().upper()
    debut, fin = empreinte[:5], empreinte[5:]
    code, texte = _lire(MOTS_DE_PASSE + debut, {"Add-Padding": "true"})
    lignes = [l.strip().split(":") for l in texte.splitlines() if ":" in l]
    if code != 200 or not lignes:
        raise PasVerifie(INJOIGNABLE.format(SOURCE_HIBP))
    for morceaux in lignes:
        if morceaux[0].upper() == fin:
            try:
                return int(morceaux[1].replace(",", ""))
            except ValueError:
                raise PasVerifie(INJOIGNABLE.format(SOURCE_HIBP)) from None
    return 0


def _fuite_xon(f):
    donnees = [d.strip() for d in str(f.get("xposed_data") or "").split(";") if d.strip()]
    sensible = str(f.get("industry") or "").lower() in ("adult", "dating", "health",
                                                        "health care", "healthcare")
    return {"nom": "un site sensible" if sensible else str(f.get("breach") or "?"),
            "date": str(f.get("xposed_date") or "")[:10],
            "donnees": [fuites.DONNEES_FR.get(d.lower(), d) for d in donnees],
            "mots_de_passe": any(d.lower() in fuites.SENSIBLES for d in donnees)}


def adresse(texte, accord=False):
    """{"source", "fuites"} pour SA propre adresse."""
    texte = (texte or "").strip().lower()
    if not fuites._ADRESSE.match(texte):
        raise Refus("Ce n'est pas une adresse e-mail. Exemple : prenom@gmail.com")
    if not accord:
        raise Refus("Coche la case : cette page sert seulement à vérifier ta propre adresse.")
    if fuites.cle():
        r = fuites.de_l_adresse(texte)
        if "fuites" not in r:
            raise PasVerifie(r.get("erreur", "") + ". Rien n'a été vérifié.")
        return {"source": SOURCE_HIBP, "fuites": r["fuites"]}
    code, corps = _lire(XON + urllib.parse.quote(texte, safe=""))
    if code == 404:
        return {"source": SOURCE_XON, "fuites": []}
    if code == 429:
        raise PasVerifie("XposedOrNot limite les questions gratuites (25 par heure, 100 par "
                         "jour). Rien n'a été vérifié : réessaie dans une heure.")
    if code != 200:
        raise PasVerifie(INJOIGNABLE.format(SOURCE_XON))
    illisible = PasVerifie("XposedOrNot a répondu, mais Vigie n'a pas compris sa réponse. "
                           "Rien n'a été vérifié.")
    try:
        donnees = json.loads(corps)
    except ValueError:
        raise illisible from None
    if not isinstance(donnees, dict):
        raise illisible
    if donnees.get("Error") == "Not found":
        return {"source": SOURCE_XON, "fuites": []}
    if "ExposedBreaches" not in donnees:
        raise illisible
    exposees = donnees["ExposedBreaches"]
    if exposees is None:                       # adresse absente : tout est à « null »
        return {"source": SOURCE_XON, "fuites": []}
    details = exposees.get("breaches_details") if isinstance(exposees, dict) else None
    if not isinstance(details, list):
        raise illisible
    return {"source": SOURCE_XON, "fuites": fuites._trier(
        [_fuite_xon(f) for f in details if isinstance(f, dict)])}
