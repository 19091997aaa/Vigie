"""TruffleHog sur les fichiers PUBLICS d'un site : clés et mots de passe oubliés en ligne.

Demande d'Anass (07/12/2026), combo « Secrets exposés ». TruffleHog ne sait pas lire un
site : il lit des dossiers et des dépôts Git. Vigie lui prépare donc un dossier avec ce
qu'un navigateur charge en ouvrant le site :
  - la page d'accueil et jusqu'à MAX_PAGES pages du même site liées depuis l'accueil ;
  - leurs scripts (.js) et les cartes de scripts (.map) qu'ils annoncent : c'est là que
    les développeurs oublient le plus souvent une clé d'API ou un mot de passe.
Seulement le site lui-même et ses sous-domaines, jamais un autre site ; des limites de
nombre et de taille pour rester raisonnable.

Garde-fous :
- `--no-verification` : TruffleHog n'essaie JAMAIS un secret trouvé auprès du service
  (se connecter avec une clé trouvée = accès frauduleux, art. 323-1 du Code pénal).
- Aucun secret n'est gardé : la sortie de TruffleHog est réécrite (lire_resultat) avec
  seulement le genre de secret (clé AWS, jeton GitHub…), l'adresse du fichier et la
  ligne. Le dossier téléchargé est effacé après la lecture.
- TruffleHog reste un outil de la famille audit : il ne part que sur une propre cible
  (garde-fous de lancer_seul / combos).
"""
import html.parser
import json
import os
import re
import shutil
import tempfile
import urllib.error
import urllib.parse
import urllib.request

TRAVAIL = "~/vigie-travail"
MAX_PAGES = 10            # pages du site en plus de l'accueil
MAX_FICHIERS = 60
MAX_OCTETS = 3 * 1024 * 1024        # par fichier
MAX_TOTAL = 30 * 1024 * 1024
DELAI_HTTP = 15
AGENT = "Mozilla/5.0 (compatible; Vigie diagnostic)"
NOM = "TruffleHog"

_SOURCE_MAP = re.compile(r"[#@]\s*sourceMappingURL=([^\s'\"*]+)")


class _Liens(html.parser.HTMLParser):
    """Les scripts et les liens d'une page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts, self.pages = [], []

    def handle_starttag(self, balise, attributs):
        a = dict(attributs)
        if balise == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif balise == "link" and (a.get("href") or "").split("?")[0].endswith(
                (".js", ".json", ".map")):
            self.scripts.append(a["href"])
        elif balise == "a" and a.get("href"):
            self.pages.append(a["href"])


def du_site(url, domaine):
    """Vrai si l'adresse est sur le site (le domaine ou un de ses sous-domaines)."""
    hote = (urllib.parse.urlsplit(url).hostname or "").lower().strip(".")
    domaine = domaine.lower().strip(".")
    return hote == domaine or hote.endswith("." + domaine)


def _lire(url):
    """(contenu en octets, adresse finale) ou (None, raison)."""
    demande = urllib.request.Request(url, headers={"User-Agent": AGENT})
    try:
        with urllib.request.urlopen(demande, timeout=DELAI_HTTP) as reponse:  # nosec B310
            return reponse.read(MAX_OCTETS + 1)[:MAX_OCTETS], reponse.geturl()
    except (urllib.error.URLError, OSError, ValueError) as erreur:
        return None, str(getattr(erreur, "reason", erreur))


def _nom_fichier(url, numero):
    morceau = urllib.parse.urlsplit(url)
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", (morceau.netloc + morceau.path).strip("/"))
    return f"{numero:03d}_{base[-80:] or 'accueil'}"


def telecharger(domaine, dossier, lire=None):
    """Télécharge les fichiers publics du site dans `dossier`.

    Renvoie {"fichiers": {chemin local: adresse}, "pages": n, "erreur": raison ou ""}."""
    lire = lire or _lire
    fichiers, total = {}, 0
    accueil, adresse = None, ""
    raison = ""
    for schema in ("https", "http"):
        accueil, adresse = lire(f"{schema}://{domaine}/")
        if accueil is not None:
            break
        raison = adresse
    if accueil is None:
        return {"fichiers": {}, "pages": 0,
                "erreur": f"le site {domaine} ne répond pas ({raison})"}
    vus = set()

    def garder(contenu, url):
        nonlocal total
        if contenu is None or len(fichiers) >= MAX_FICHIERS or total >= MAX_TOTAL:
            return False
        chemin = os.path.join(dossier, _nom_fichier(url, len(fichiers)))
        with open(chemin, "wb") as f:
            f.write(contenu)
        fichiers[chemin] = url
        total += len(contenu)
        return True

    def scripts_de(contenu, base):
        texte = contenu.decode("utf-8", "replace")
        liens = _Liens()
        try:
            liens.feed(texte)
        except Exception:          # page mal formée : on garde ce qu'on a lu
            pass
        return liens, texte

    pages = [(accueil, adresse)]
    liens, _ = scripts_de(accueil, adresse)
    for href in liens.pages:
        url = urllib.parse.urljoin(adresse, href).split("#")[0]
        if len(pages) > MAX_PAGES:
            break
        if url in vus or url.rstrip("/") == adresse.rstrip("/") or not du_site(url, domaine) \
                or not url.startswith(("http://", "https://")) \
                or re.search(r"\.(jpe?g|png|gif|svg|webp|pdf|zip|mp4|woff2?|ico)$", url, re.I):
            continue
        vus.add(url)
        contenu, finale = lire(url)
        if contenu is not None and du_site(finale, domaine):
            pages.append((contenu, finale))
    scripts = []
    for contenu, url in pages:
        garder(contenu, url)
        liens, _ = scripts_de(contenu, url)
        scripts += [urllib.parse.urljoin(url, s) for s in liens.scripts]
    for url in list(dict.fromkeys(scripts)):
        if url in vus or not du_site(url, domaine):
            continue
        vus.add(url)
        contenu, finale = lire(url)
        if not garder(contenu, finale if contenu is not None else url):
            continue
        carte = _SOURCE_MAP.search(contenu.decode("utf-8", "replace")[-2000:])
        if carte and not carte.group(1).startswith("data:"):
            url_carte = urllib.parse.urljoin(url, carte.group(1))
            if url_carte not in vus and du_site(url_carte, domaine):
                vus.add(url_carte)
                contenu_carte, _ = lire(url_carte)
                garder(contenu_carte, url_carte)
    return {"fichiers": fichiers, "pages": len(pages), "erreur": ""}


# --- Ce que lancer_seul attend d'un lecteur -----------------------------------------

def avant_lancement(chemin):
    return []


def preparer_arguments(arguments, cible):
    """Télécharge le site et met le dossier à la place du domaine dans la ligne."""
    base = os.path.expanduser(TRAVAIL)
    os.makedirs(base, exist_ok=True)
    dossier = tempfile.mkdtemp(prefix="secrets-", dir=base)
    contexte = {"dossier": dossier, "cible": cible}
    contexte.update(telecharger(cible, dossier))
    arguments = [dossier if a == cible else a for a in arguments]
    return arguments, contexte


def secrets_sans_valeur(sortie, fichiers, dossier=""):
    """Les secrets trouvés par TruffleHog, SANS leur valeur : genre, adresse, ligne."""
    vus, liste = set(), []
    for ligne in (sortie or "").splitlines():
        ligne = ligne.strip()
        if not ligne.startswith("{"):
            continue
        try:
            fiche = json.loads(ligne)
        except ValueError:
            continue
        if not fiche.get("DetectorName"):
            continue
        meta = ((fiche.get("SourceMetadata") or {}).get("Data") or {})
        lieu = meta.get("Filesystem") or meta.get("Git") or {}
        fichier = lieu.get("file") or ""
        if dossier and fichier and not os.path.isabs(fichier):
            fichier = os.path.join(dossier, fichier)
        url = fichiers.get(fichier) or fichiers.get(os.path.realpath(fichier)) or \
            os.path.basename(fichier)
        cle = (fiche["DetectorName"], url, lieu.get("line"))
        if cle in vus:
            continue
        vus.add(cle)
        liste.append({"genre": fiche["DetectorName"], "url": url, "ligne": lieu.get("line")})
    return liste


def lire_resultat(compte, contexte):
    """Réécrit la sortie sans aucun secret, puis efface le dossier téléchargé."""
    fichiers = dict(contexte.get("fichiers") or {})
    fichiers.update({os.path.realpath(k): v for k, v in fichiers.items()})
    resume = {"vigie": "secrets du site", "site": contexte.get("cible", ""),
              "pages": contexte.get("pages", 0), "fichiers": len(contexte.get("fichiers")
                                                                    or {}),
              "secrets": secrets_sans_valeur(compte.get("sortie"), fichiers,
                                             contexte.get("dossier", "")),
              "erreur": contexte.get("erreur", "")}
    compte["sortie"] = json.dumps(resume, ensure_ascii=False)
    # Les journaux de TruffleHog peuvent citer un morceau du secret : on ne garde que
    # les lignes d'erreur sans valeur.
    compte["erreurs"] = "\n".join(
        l for l in (compte.get("erreurs") or "").splitlines()
        if re.search(r"error|erreur|fatal|panic", l, re.I) and "Raw" not in l)[:2000]
    if compte.get("commande"):
        compte["commande"] = compte["commande"].replace(contexte.get("dossier", ""),
                                                        "<fichiers du site>")
    shutil.rmtree(contexte.get("dossier", ""), ignore_errors=True)


def lire(sortie):
    """Le résumé gardé par lire_resultat (dict), ou None."""
    try:
        donnees = json.loads((sortie or "").strip())
    except ValueError:
        return None
    if isinstance(donnees, dict) and donnees.get("vigie") == "secrets du site":
        return donnees
    return None


def panne(sortie, erreurs, cible=""):
    donnees = lire(sortie)
    if donnees is None:
        return ""
    if not donnees.get("fichiers"):
        return ("Vigie n'a pu lire aucun fichier du site : "
                + (donnees.get("erreur") or "le site n'a rien renvoyé") + ". TruffleHog "
                "n'avait donc rien à fouiller.")
    return ""


def resumer(sortie, erreurs="", cible="", secondes=None, partiel=False):
    from . import lectures
    return lectures.resumer(NOM, sortie, cible)
