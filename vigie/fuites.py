"""Have I Been Pwned : le domaine ou l'adresse apparaît-il dans une fuite de données connue ?

Demande d'Anass (01/12/2026) : ajouter au combo « Protection des e-mails » une vérification
Have I Been Pwned (HIBP), « même en version simple ». Deux niveaux :

1. **Le domaine** (sans clé, gratuit, libre) : HIBP publie la liste des fuites connues et
   le site d'où chacune vient (`/api/v3/breaches?domain=…`). Vigie demande seulement :
   « le site de cette entreprise a-t-il lui-même été piraté, avec ses données publiées ? »
   C'est une information publique sur l'entreprise (comme un article de presse) : aucune
   adresse n'est cherchée, aucune donnée personnelle n'est lue.
2. **Une adresse** (clé HIBP payante, environ 4 € par mois, facultatif) : « cette adresse est-elle dans une
   fuite ? » (`/api/v3/breachedaccount/…`). HIBP ne la donne qu'avec une clé
   (haveibeenpwned.com/API/Key). Sans clé : Vigie le dit en français, explique comment
   l'ajouter, et le reste du combo tourne normalement.

Garde-fous (CLAUDE.md, MARCHE.md §2) :
- chercher les adresses d'un prospect dans des fuites, à froid, est interdit (CNIL ;
  recel, art. 321-1). Le contrôle d'une adresse ne part donc que dans un combo, avec la
  case « accord écrit » cochée (notée au journal), jamais dans le diagnostic gratuit ;
- Vigie ne garde QUE le nom de la fuite, sa date et le genre de données perdues (« mots de
  passe », « adresses e-mail ») : jamais une donnée de la fuite elle-même (HIBP n'en donne
  d'ailleurs aucune) ;
- une fuite « sensible » (site de rencontre, santé…) n'est jamais nommée : « un site
  sensible » seulement ;
- la clé est gardée sur cette machine (~/.config/vigie/hibp.env, droits 600) ou lue dans
  la variable HIBP_API_KEY, jamais dans le dépôt ni réaffichée.

Le mot de passe (Pwned Passwords) n'est pas dans ce combo : il faudrait taper un mot de
passe dans Vigie, ce qui n'a rien à faire dans un diagnostic des e-mails d'un domaine.
Il a sa propre page depuis le 02/01/2027 : « Ai-je fuité ? » (vigie/ai_je_fuite.py).

    python3 -m vigie fuites pavillon-noir.tech        # JSON (lu par lectures._hibp)
    python3 -m vigie fuites contact@pavillon-noir.tech
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

NOM_DOMAINE = "Have I Been Pwned"
NOM_ADRESSE = "Have I Been Pwned (adresse)"

API = "https://haveibeenpwned.com/api/v3"
# HIBP refuse une question sans « User-Agent » : un nom générique, rien sur l'utilisateur.
AGENT = "Vigie-diagnostic"
DELAI = 20
VARIABLE = "HIBP_API_KEY"
# Une clé HIBP : 32 caractères hexadécimaux. On accepte un peu large, sans signe
# dangereux (le fichier est lu ligne à ligne, jamais par un shell).
_CLE = re.compile(r"[A-Za-z0-9]{16,64}")
_ADRESSE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_DOMAINE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

# Message revu le 07/12/2026 (Anass : « on dirait qu'il faut un abonnement, je ne sais pas
# si je peux tester gratuitement »). Vérifié sur haveibeenpwned.com/Subscription le
# 07/12/2026 : la recherche d'une adresse PAR L'API demande une clé payante (la plus petite,
# « Core 1 », environ 4,40 $ par mois) ; la clé de test gratuite ne marche que sur les
# adresses d'essai de HIBP. Gratuit : taper l'adresse soi-même sur le site.
SANS_CLE = ("Have I Been Pwned n'a pas pu vérifier les fuites : une clé API est nécessaire. "
            "Sans clé, cette vérification est sautée.")
COMMENT_AJOUTER = (
    "La clé se prend sur haveibeenpwned.com/API/Key. Il n'existe pas de clé gratuite "
    "pour chercher une vraie adresse : la plus petite formule coûte environ 4 € par mois "
    "(la clé de test gratuite ne marche que sur des adresses d'essai). Gratuit, mais à la "
    "main : tape l'adresse toi-même sur haveibeenpwned.com. Une fois la clé reçue : onglet "
    "« Combos », partie « Clé Have I Been Pwned » : colle-la, clique « Garder la clé ». "
    "Vigie la garde sur cet ordinateur.")

# Le genre de données perdues, en français (les « DataClasses » de HIBP).
DONNEES_FR = {
    "email addresses": "adresses e-mail", "passwords": "mots de passe",
    "usernames": "noms d'utilisateur", "names": "noms", "phone numbers": "numéros de "
    "téléphone", "physical addresses": "adresses postales", "dates of birth": "dates de "
    "naissance", "ip addresses": "adresses IP", "genders": "genre",
    "geographic locations": "localisation", "credit cards": "cartes bancaires",
    "partial credit card data": "morceaux de cartes bancaires",
    "bank account numbers": "numéros de compte bancaire", "password hints": "indices de "
    "mot de passe", "security questions and answers": "questions secrètes",
    "job titles": "postes", "employers": "employeurs", "social media profiles": "profils "
    "de réseaux sociaux", "website activity": "activité sur le site",
    "purchases": "achats", "auth tokens": "jetons de connexion", "government issued ids":
    "pièces d'identité", "salutations": "civilités", "spoken languages": "langues",
    "device information": "appareils utilisés", "browser user agent details":
    "navigateurs utilisés", "private messages": "messages privés",
    "historical passwords": "anciens mots de passe",
}
# Les données qui rendent la fuite dangereuse tout de suite.
SENSIBLES = {"passwords", "historical passwords", "password hints", "credit cards",
             "bank account numbers", "auth tokens", "security questions and answers",
             "government issued ids", "partial credit card data"}


# --- La clé (facultative) ------------------------------------------------------------

class Refus(Exception):
    """La clé n'est pas acceptée : raison en français."""


def fichier():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "vigie", "hibp.env")


def cle():
    """La clé HIBP (variable HIBP_API_KEY d'abord, sinon le fichier gardé), ou ""."""
    valeur = (os.environ.get(VARIABLE) or "").strip()
    if valeur:
        return valeur
    try:
        with open(fichier(), encoding="utf-8") as f:
            for ligne in f:
                m = re.match(rf"^\s*(?:export\s+)?{VARIABLE}\s*=\s*['\"]?([A-Za-z0-9]+)",
                             ligne)
                if m:
                    return m.group(1)
    except OSError:
        pass
    return ""


def enregistrer(valeur):
    """Garde la clé (remplace l'ancienne), lisible par ce compte seulement."""
    valeur = (valeur or "").strip()
    if not _CLE.fullmatch(valeur):
        raise Refus("Ça ne ressemble pas à une clé Have I Been Pwned (32 lettres et "
                    "chiffres). Copie-la en entier depuis l'e-mail de HIBP, sans espace.")
    chemin = fichier()
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    descripteur = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descripteur, "w", encoding="utf-8") as f:
        f.write("# Clé Have I Been Pwned enregistrée par Vigie. Ne pas partager.\n"
                f"{VARIABLE}={valeur}\n")
    os.chmod(chemin, 0o600)


def effacer():
    try:
        os.remove(fichier())
    except OSError:
        pass


def resume():
    """Pour la page : une clé est-elle là ? (4 derniers caractères seulement)."""
    valeur = cle()
    return {"presente": bool(valeur), "fin": valeur[-4:] if valeur else ""}


# --- Les questions à HIBP ------------------------------------------------------------

def _demander(chemin, avec_cle=""):
    """(code HTTP, données JSON ou None). Code 0 = HIBP injoignable."""
    entetes = {"User-Agent": AGENT, "Accept": "application/json"}
    if avec_cle:
        entetes["hibp-api-key"] = avec_cle
    requete = urllib.request.Request(API + chemin, headers=entetes)
    for essai in range(2):
        try:
            with urllib.request.urlopen(requete, timeout=DELAI) as reponse:
                texte = reponse.read().decode("utf-8", "replace")
                return reponse.status, (json.loads(texte) if texte.strip() else None)
        except urllib.error.HTTPError as erreur:
            if erreur.code == 429 and essai == 0:
                # Trop de questions d'un coup : HIBP dit combien de secondes attendre.
                try:
                    attente = int(erreur.headers.get("retry-after", "2"))
                except ValueError:
                    attente = 2
                time.sleep(min(max(attente, 1), 10))
                continue
            return erreur.code, None
        except (urllib.error.URLError, OSError, ValueError):
            if essai == 0:
                continue
            return 0, None
    return 0, None


def _fuite(f):
    """Ce que Vigie garde d'une fuite : nom, date, genre de données. Jamais plus."""
    sensible = bool(f.get("IsSensitive"))
    donnees = [d for d in f.get("DataClasses") or [] if isinstance(d, str)]
    return {
        "nom": "un site sensible" if sensible else (f.get("Title") or f.get("Name") or "?"),
        "site": "" if sensible else (f.get("Domain") or ""),
        "date": (f.get("BreachDate") or "")[:10],
        "comptes": f.get("PwnCount") if isinstance(f.get("PwnCount"), int) else None,
        "donnees": [DONNEES_FR.get(d.lower(), d) for d in donnees],
        "mots_de_passe": any(d.lower() in SENSIBLES for d in donnees),
        "verifiee": bool(f.get("IsVerified", True)),
        "sensible": sensible,
        "liste_spam": bool(f.get("IsSpamList")),
    }


def _trier(fuites):
    return sorted(fuites, key=lambda f: f.get("date") or "", reverse=True)


def du_domaine(domaine):
    """Les fuites publiques dont la SOURCE est ce site (aucune clé, aucune adresse)."""
    code, donnees = _demander("/breaches?domain=" + urllib.parse.quote(domaine))
    resultat = {"outil": NOM_DOMAINE, "genre": "domaine", "cible": domaine}
    if code == 200 and isinstance(donnees, list):
        resultat["fuites"] = _trier([_fuite(f) for f in donnees if isinstance(f, dict)])
    else:
        resultat["erreur"] = _erreur(code)
    return resultat


def de_l_adresse(adresse, avec_cle=None):
    """Les fuites où apparaît l'adresse (clé HIBP obligatoire)."""
    avec_cle = cle() if avec_cle is None else avec_cle
    resultat = {"outil": NOM_ADRESSE, "genre": "adresse", "cible": adresse}
    if not avec_cle:
        resultat["sans_cle"] = True
        resultat["comment"] = COMMENT_AJOUTER
        return resultat
    code, donnees = _demander("/breachedaccount/" + urllib.parse.quote(adresse, safe="@")
                              + "?truncateResponse=false&includeUnverified=true", avec_cle)
    if code == 404:
        resultat["fuites"] = []
    elif code == 200 and isinstance(donnees, list):
        resultat["fuites"] = _trier([_fuite(f) for f in donnees if isinstance(f, dict)])
    else:
        resultat["erreur"] = _erreur(code)
        if code in (401, 403):
            resultat["cle_refusee"] = True
    return resultat


def _erreur(code):
    return {0: "HIBP injoignable depuis cette machine (pas de réseau, ou site bloqué)",
            401: "HIBP refuse la clé (clé fausse ou abonnement terminé)",
            403: "HIBP refuse la question (clé ou abonnement à vérifier)",
            429: "HIBP demande d'attendre (trop de questions d'un coup) : relance dans "
                 "une minute",
            503: "HIBP est momentanément indisponible"}.get(
        code, f"HIBP a répondu par une erreur (code {code})")


def verifier(cible):
    cible = (cible or "").strip()
    if _ADRESSE.match(cible):
        return de_l_adresse(cible.lower())
    domaine = cible.lower().strip(".")
    if not _DOMAINE.match(domaine):
        return {"outil": NOM_DOMAINE, "cible": cible,
                "erreur": "ce n'est ni un nom de domaine ni une adresse e-mail"}
    return du_domaine(domaine)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("Indique un nom de domaine ou une adresse, par exemple : pavillon-noir.tech",
              file=sys.stderr)
        return 2
    print(json.dumps(verifier(argv[0]), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
