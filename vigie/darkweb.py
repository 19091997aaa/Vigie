"""Recherche dark web LIMITÉE (Robin, Darkdump) pour le combo « Fuites de données ».

Demande d'Anass (07/12/2026) : en option avancée du combo « Fuites de données », chercher
si un domaine ou une adresse est cité sur le dark web, avec deux outils libres :

- **Darkdump** (github.com/josh0xA/darkdump, mode « breach ») : pose une série de
  recherches toutes faites (« "exemple.fr" leak », « … combolist »…) au moteur **Ahmia**
  (le moteur .onion soutenu par le Tor Project, qui filtre les contenus abusifs) en passant
  par Tor, et classe chaque résultat (forum, site de copie, index de fuites…).
- **Robin** (github.com/apurvsinghgautam/robin) : une IA (Ollama, sur cette machine)
  reformule la recherche, interroge des moteurs .onion par Tor, garde les pages utiles et
  en fait un résumé. Robin n'a pas de ligne de commande : Vigie appelle son « pipeline »
  depuis le Python de Robin (installé à part par recettes.py), sans copier son code.

Garde-fous (CLAUDE.md « règles d'or », MARCHE.md §2 ; CNIL, recel art. 321-1) :
- jamais dans le diagnostic gratuit, jamais en automatique : seulement dans le combo
  « fuites », avec la case dark web cochée ET (propre cible OU accord écrit coché) ET Tor
  disponible (combos.preparer) ; depuis « Lancer un outil », propres cibles seulement ;
- Vigie ne garde AUCUNE donnée volée : ni adresse (sauf la cible elle-même), ni empreinte
  de mot de passe, ni mot de passe, ni lien .onion. Il garde le titre de la page (masqué),
  son genre (forum, copie, index de fuites, marché) et le nombre d'indices trouvés ;
- Darkdump : moteur Ahmia seulement (filtré), jamais un moteur « non filtré », jamais le
  mode « deep » qui ouvre chaque page ; Robin : quelques pages seulement, aucune sauvegarde.

    python3 -m vigie darkweb darkdump pavillon-noir.tech     # JSON (lu par lectures)
    python3 -m vigie darkweb robin contact@pavillon-noir.tech
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.request

NOM_ROBIN = "Robin (dark web)"
NOM_DARKDUMP = "Darkdump (dark web)"
NOMS = (NOM_ROBIN, NOM_DARKDUMP)
SOURCE = "dark web (Robin/Darkdump)"

PHRASE = "Je confirme vouloir faire une recherche dark web sur cette cible autorisée"

TOR = ("127.0.0.1", 9050)
OLLAMA = "http://127.0.0.1:11434"
DELAI_ROBIN = 15 * 60
NUM_CTX = "8192"
# Le modèle d'IA que l'installeur Linux pose pour Robin (petit : la VM n'a pas de carte
# graphique). Un autre : VIGIE_MODELE_IA=… à l'installation, ROBIN_MODEL=… au lancement.
MODELE_CONSEILLE = "llama3.2:3b"
DELAI_DARKDUMP = 15 * 60

_ADRESSE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_EMPREINTE = re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|\b[0-9a-fA-F]{32,128}\b")
_MOT_DE_PASSE = re.compile(r"(?i)\b(password|passwd|pass|pwd|mot de passe|mdp)\s*[:=]\s*\S+")
_ONION = re.compile(r"(?i)\b(?:https?://)?[a-z2-7]{16,56}\.onion\S*")
_URL = re.compile(r"(?i)\bhttps?://\S+")
_CIBLE_OK = re.compile(r"^(?:[A-Za-z0-9._%+\-]+@)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                       r"[a-z]{2,63}$", re.I)

GENRES_FR = {"paste-site": "site de copie de texte (paste)", "forum": "forum",
             "market": "marché", "leak-index": "index de fuites", "other": "autre page"}
GRAVITE_FR = {"CRITICAL": "grave", "HIGH": "important", "MEDIUM": "moyen", "INFO": "faible"}


class Refus(Exception):
    """La recherche ne peut pas partir : raison en français."""


def tor_disponible(adresse=TOR, delai=3):
    """True si Tor écoute sur cette machine (port SOCKS 9050), sans rien envoyer."""
    try:
        with socket.create_connection(adresse, timeout=delai):
            return True
    except OSError:
        return False


SANS_TOR = ("Tor n'est pas lancé sur cet ordinateur (Vigie ne le trouve pas sur le port "
            "9050) : la recherche dark web ne peut pas partir. L'installeur de Vigie pose "
            "Tor sur Linux ; relance-le, ou redémarre la machine pour que Tor démarre.")


def masquer(texte, cible=""):
    """Retire d'un texte tout ce qui pourrait être une donnée volée : adresses (sauf la
    cible), empreintes, mots de passe, liens .onion et liens web."""
    cible = (cible or "").lower()

    def adresse(m):
        return m.group(0) if m.group(0).lower() == cible else "[adresse masquée]"
    texte = _MOT_DE_PASSE.sub(lambda m: m.group(1) + " : [masqué]", texte or "")
    texte = _EMPREINTE.sub("[empreinte masquée]", texte)
    texte = _ONION.sub("[lien .onion masqué]", texte)
    texte = _URL.sub("[lien masqué]", texte)
    return _ADRESSE.sub(adresse, texte).strip()


def _cible(cible):
    cible = (cible or "").strip().lower()
    if not _CIBLE_OK.match(cible):
        raise Refus("La recherche dark web attend un nom de domaine ou une adresse e-mail.")
    return cible


# --- Darkdump ---------------------------------------------------------------------------

def lire_darkdump(donnees, cible):
    """Le JSON de « darkdump --breach -o x.json », réduit à ce que Vigie a le droit de
    garder : titre masqué, genre, gravité, NOMBRE d'indices (jamais leur valeur)."""
    mentions = []
    for r in (donnees or {}).get("results") or []:
        if not isinstance(r, dict):
            continue
        indices = r.get("artefacts") or {}
        nb = sum(len(v) for v in indices.values() if isinstance(v, list))
        mentions.append({
            "titre": masquer(r.get("title") or "", cible)[:140] or "(sans titre)",
            "genre": GENRES_FR.get(r.get("category"), "autre page"),
            "gravite": GRAVITE_FR.get((r.get("severity") or "").upper(), "faible"),
            "indices": nb,
            "cite_la_cible": cible in ((r.get("title") or "") + " "
                                       + (r.get("description") or "")).lower(),
        })
    return mentions


def darkdump(cible, commande=None, executer=subprocess.run):
    """Darkdump en mode « breach » sur Ahmia, par Tor. Renvoie le résultat filtré."""
    cible = _cible(cible)
    resultat = {"outil": NOM_DARKDUMP, "source": SOURCE, "cible": cible}
    commande = commande or commande_darkdump()
    if not commande:
        resultat["erreur"] = ("Darkdump n'est pas installé sur cet ordinateur : relance "
                              "l'installeur de Vigie")
        return resultat
    if not tor_disponible():
        resultat["erreur"] = SANS_TOR
        return resultat
    dossier = tempfile.mkdtemp(prefix="vigie-darkdump-")
    fichier = os.path.join(dossier, "resultat.json")
    try:
        fini = executer([commande, "--breach", "-q", cible, "-e", "ahmia", "-p", "-a", "10",
                         "-o", fichier], capture_output=True, text=True,
                        timeout=DELAI_DARKDUMP, stdin=subprocess.DEVNULL)
        sortie = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", (getattr(fini, "stdout", "") or "")
                        + (getattr(fini, "stderr", "") or ""))
        if os.path.exists(fichier):
            with open(fichier, encoding="utf-8") as f:
                resultat["mentions"] = lire_darkdump(json.load(f), cible)
        elif re.search(r"Tor is inactive|not through Tor", sortie):
            resultat["erreur"] = SANS_TOR
        elif re.search(r"Total unique results\s*:\s*0|No new results", sortie):
            resultat["mentions"] = []
        else:
            resultat["erreur"] = "Darkdump n'a rien rendu (" + (
                masquer(sortie.strip().splitlines()[-1], cible)[:160]
                if sortie.strip() else "aucune sortie") + ")"
    except subprocess.TimeoutExpired:
        resultat["erreur"] = "Darkdump n'a pas fini en 15 minutes (Tor est lent)"
    except (OSError, ValueError) as erreur:
        resultat["erreur"] = f"Darkdump n'a pas pu tourner ({erreur.__class__.__name__})"
    finally:
        shutil.rmtree(dossier, ignore_errors=True)   # rien de brut n'est gardé
    return resultat


# --- Robin ------------------------------------------------------------------------------

# Exécuté par le Python de Robin, dans le dossier de Robin : appelle son pipeline, sans
# sauvegarde, et écrit le compte rendu en JSON. Rien n'est copié du code de Robin.
_SCRIPT_ROBIN = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
from config import RobinConfig
from pipeline import run_investigation, PipelineError
cfg = RobinConfig.from_env()
try:
    inv = run_investigation(cfg, sys.argv[2], sys.argv[3], max_results=30, max_scrape=6,
                            save=False)
    print(json.dumps({"statut": inv.status, "resume": inv.summary,
                      "sources": [{"titre": s.get("title", "")} for s in inv.filtered or []],
                      "resultats": len(inv.results or [])}))
except PipelineError as e:
    print(json.dumps({"erreur_etape": e.stage}))
"""


def _racines():
    """Où l'installeur a pu poser les outils. Sur la VM, c'est le disque des outils
    (/opt/vigie-outils, « --dest ») : la variable VIGIE_OUTILS_RACINE n'existe que
    pendant l'installation, l'interface ne la voit pas (bug du 08/12/2026 : Robin
    installé mais vu « pas installé »)."""
    from . import recettes
    racines = [recettes.dossiers()[0], "/opt/vigie-outils",
               os.path.expanduser("~/vigie-outils"),
               os.path.expanduser("~/.local/share/vigie-outils")]
    return [r for i, r in enumerate(racines) if r and r not in racines[:i]]


def dossier_robin():
    """Le dossier de Robin posé par l'installeur (recettes.py), ou "" (il faut aussi
    son Python à part, « vigie-venv »)."""
    for d in [os.environ.get("VIGIE_ROBIN", "")] + [os.path.join(r, "Robin")
                                                    for r in _racines()]:
        if d and os.path.exists(os.path.join(d, "pipeline.py")) and \
                os.path.exists(os.path.join(d, "vigie-venv", "bin", "python")):
            return d
    return ""


def commande_darkdump():
    """La commande Darkdump posée par l'installeur, cherchée aussi dans les dossiers
    d'outils de Vigie (/opt/vigie-outils/bin, ~/.local/bin), pas seulement le PATH."""
    from . import outils
    return outils.trouver("darkdump") or outils.trouver("darkdump-cli") or ""


def modele_ollama(adresse=OLLAMA):
    """Le modèle d'IA pour Robin : ROBIN_MODEL, sinon le 1er modèle d'Ollama, sinon ""."""
    choisi = (os.environ.get("ROBIN_MODEL") or "").strip()
    if choisi:
        return choisi
    # L'IA locale choisie dans « Ta clé d'IA » passe avant le 1er modèle venu
    # (10/12/2026 : le 1er modèle d'Ollama d'Anass était un WhiteRabbitNeo cassé).
    from . import cles_ia
    reglage = cles_ia.lire()
    if reglage and reglage["fournisseur"] == "ollama" and reglage["modele"]:
        return reglage["modele"]
    try:
        with urllib.request.urlopen(adresse + "/api/tags", timeout=5) as reponse:
            modeles = json.loads(reponse.read().decode("utf-8")).get("models") or []
    except (OSError, ValueError):
        return ""
    noms = [m.get("name") or m.get("model") for m in modeles if isinstance(m, dict)]
    noms = [n for n in noms if n]
    if MODELE_CONSEILLE in noms:
        return MODELE_CONSEILLE
    return noms[0] if noms else ""


_ETAPES_FR = {"load_llm": "charger l'IA", "refine": "reformuler la recherche",
              "search": "interroger les moteurs du dark web", "filter": "trier les résultats",
              "scrape": "lire les pages", "summarize": "écrire le résumé"}
_STATUTS_FR = {"no_results": "aucun résultat sur les moteurs du dark web",
               "nothing_relevant": "des résultats, mais aucun ne parle de la cible",
               "nothing_readable": "les pages trouvées n'ont pas pu être ouvertes (sites "
                                   "fermés ou trop lents)"}


def robin(cible, executer=subprocess.run):
    """Robin (IA locale Ollama + Tor) sur la cible. Renvoie le résultat filtré."""
    cible = _cible(cible)
    resultat = {"outil": NOM_ROBIN, "source": SOURCE, "cible": cible}
    dossier = dossier_robin()
    python = os.path.join(dossier, "vigie-venv", "bin", "python") if dossier else ""
    if not dossier or not os.path.exists(python):
        resultat["erreur"] = ("Robin n'est pas installé sur cet ordinateur : relance "
                              "l'installeur de Vigie")
        return resultat
    if not tor_disponible():
        resultat["erreur"] = SANS_TOR
        return resultat
    modele = modele_ollama()
    if not modele:
        resultat["erreur"] = ("Robin a besoin d'une IA sur cet ordinateur (Ollama, gratuit, "
                              "avec au moins un modèle) et Vigie n'en trouve pas. Darkdump, "
                              "lui, n'en a pas besoin")
        return resultat
    question = f'"{cible}" data breach leak credentials'
    # Robin demande à l'IA une mémoire de 32 768 mots par défaut : sur la VM (8 Go, sans
    # carte graphique) ça déborde. 8 192 suffit pour 6 pages résumées (08/12/2026).
    env = dict(os.environ, OLLAMA_BASE_URL=os.environ.get("OLLAMA_BASE_URL", OLLAMA),
               OLLAMA_NUM_CTX=os.environ.get("OLLAMA_NUM_CTX", NUM_CTX))
    try:
        fini = executer([python, "-c", _SCRIPT_ROBIN, dossier, question, modele],
                        capture_output=True, text=True, timeout=DELAI_ROBIN, cwd=dossier,
                        env=env, stdin=subprocess.DEVNULL)
        lignes = [l for l in (fini.stdout or "").splitlines() if l.startswith("{")]
        donnees = json.loads(lignes[-1]) if lignes else {}
    except subprocess.TimeoutExpired:
        resultat["erreur"] = "Robin n'a pas fini en 15 minutes (Tor ou l'IA sont lents)"
        return resultat
    except (OSError, ValueError) as erreur:
        resultat["erreur"] = f"Robin n'a pas pu tourner ({erreur.__class__.__name__})"
        return resultat
    if "erreur_etape" in donnees:
        resultat["erreur"] = ("Robin s'est arrêté en voulant "
                              + _ETAPES_FR.get(donnees["erreur_etape"], "travailler"))
        return resultat
    if not donnees:
        resultat["erreur"] = "Robin n'a rien rendu (voir le détail technique)"
        return resultat
    resultat["modele"] = modele
    resultat["statut"] = _STATUTS_FR.get(donnees.get("statut"), "")
    if donnees.get("statut") == "engines_unreachable":
        resultat["erreur"] = "aucun moteur du dark web n'a répondu par Tor"
        return resultat
    resultat["mentions"] = [
        {"titre": masquer(s.get("titre") or "", cible)[:140] or "(sans titre)",
         "genre": "page trouvée par l'IA", "gravite": "", "indices": 0,
         "cite_la_cible": cible in (s.get("titre") or "").lower()}
        for s in donnees.get("sources") or [] if isinstance(s, dict)]
    # Le résumé de l'IA, masqué et court : une IA peut recopier ce qu'elle a lu.
    resultat["resume"] = masquer(donnees.get("resume") or "", cible)[:1200]
    return resultat


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) < 2 or argv[0] not in ("robin", "darkdump"):
        print("Usage : python3 -m vigie darkweb robin|darkdump domaine-ou-adresse",
              file=sys.stderr)
        return 2
    try:
        resultat = (robin if argv[0] == "robin" else darkdump)(argv[1])
    except Refus as erreur:
        resultat = {"outil": NOM_ROBIN if argv[0] == "robin" else NOM_DARKDUMP,
                    "source": SOURCE, "cible": argv[1], "erreur": str(erreur)}
    print(json.dumps(resultat, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
