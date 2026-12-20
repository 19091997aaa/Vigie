"""Brancher Decepticon (le moteur d'audit payant) tout seul, en local.

Demande d'Anass (20/12/2026) : « que ce soit automatique ». Jusqu'ici il fallait, à la
main sur la VM : `pip install fastapi uvicorn`, lancer `python3 -m vigie proxy-ia`, puis
faire pointer Decepticon vers le proxy. Ce module fait tout ça pour l'installeur :

  1. il copie le dépôt OFFICIEL de Decepticon (BitterSecurity/Decepticon, Apache-2.0,
     AUCUN fork) dans le dossier des outils de Vigie ;
  2. il écrit d'avance le fichier de réglages de Decepticon (`~/.decepticon/.env`) pour
     qu'il n'utilise QUE l'IA locale (Ollama) et, quand il tourne, le proxy-ia de Vigie
     (jetons + budget + accords). Aucune clé d'IA en ligne : rien ne sort de la machine
     (RGPD). Il ne touche JAMAIS un `.env` déjà présent.

Garde-fous du projet, inchangés : tout en local (127.0.0.1), IA locale uniquement,
Decepticon reste un outil GATE (offensif) — il n'est JAMAIS dans un diagnostic ni dans
un enchaînement automatique ; Anass le lance lui-même, sur une cible autorisée.

Decepticon a beaucoup grossi : c'est maintenant une pile Docker (passerelle LiteLLM,
PostgreSQL, Neo4j, bac à sable Kali). Vigie ne la construit pas : la commande
`decepticon` de l'outil s'en charge au premier lancement. Vigie prépare seulement le
dépôt et les réglages, pour qu'Anass n'ait plus qu'à lancer et faire ses 3 runs.
"""
import os

# Dépôt officiel (Apache-2.0). Le README renvoie LICENSE et les publications à
# BitterSecurity/Decepticon : c'est la source, pas un fork.
DEPOT = "https://github.com/BitterSecurity/Decepticon"
NOM_DOSSIER = "Decepticon"

# Les réglages de Decepticon vivent là (son installeur y copie .env.example).
DOSSIER_REGLAGES = os.path.expanduser("~/.decepticon")
FICHIER_ENV = os.path.join(DOSSIER_REGLAGES, ".env")

# Le proxy-ia de Vigie (bench_logger) : il écoute en local et transmet à Ollama en
# comptant les jetons, en tenant le budget et en demandant l'accord pour une action qui
# casse. Decepticon tourne dans Docker : pour l'atteindre, un conteneur passe par
# « host.docker.internal » (l'hôte vu depuis Docker), pas par 127.0.0.1 (= le conteneur
# lui-même). Le proxy doit alors écouter aussi pour Docker (voir bench_logger
# --ecoute-docker) ; sinon Decepticon bascule tout seul sur l'Ollama local (repli).
PORT_PROXY = 8790
BASE_PROXY = "http://host.docker.internal:%d/v1" % PORT_PROXY
BASE_OLLAMA = "http://host.docker.internal:11434"
MODELE_DEFAUT = "llama3.2:3b"


def _racines():
    """Où l'installeur a pu poser les outils (comme darkweb._racines)."""
    from . import recettes
    racines = [recettes.dossiers()[0], "/opt/vigie-outils",
               os.path.expanduser("~/vigie-outils"),
               os.path.expanduser("~/.local/share/vigie-outils")]
    return [r for i, r in enumerate(racines) if r and r not in racines[:i]]


def dossier():
    """Le dépôt Decepticon posé par l'installeur, ou "" s'il n'est pas là."""
    for r in [os.environ.get("VIGIE_DECEPTICON", "")] + \
            [os.path.join(r, NOM_DOSSIER) for r in _racines()]:
        if r and os.path.isdir(os.path.join(r, ".git")):
            return r
    return ""


def modele(defaut=MODELE_DEFAUT):
    """Le modèle Ollama à donner à Decepticon : VIGIE_MODELE_IA (celui que l'installeur
    télécharge), sinon le 1er modèle présent dans Ollama, sinon le défaut."""
    choisi = os.environ.get("VIGIE_MODELE_IA", "").strip()
    if choisi:
        return choisi
    try:
        from . import darkweb
        trouve = darkweb.modele_ollama()
        if trouve:
            return trouve
    except Exception:
        pass
    return defaut


# Les lignes que Vigie impose dans le .env de Decepticon : IA locale uniquement.
# Tout le reste du .env.example (clés en ligne) garde ses valeurs d'exemple : Decepticon
# les ignore (« placeholder values are skipped at runtime »).
def reglages_locaux(modele_ollama, via_proxy=True):
    """Le dictionnaire des réglages à forcer pour que Decepticon reste 100 % local.

    via_proxy=True : Decepticon essaie d'abord le proxy-ia de Vigie (jetons/budget/
    accords), et bascule tout seul sur l'Ollama local si le proxy n'est pas lancé.
    via_proxy=False : Ollama local directement (toujours RGPD, mais sans le compteur
    de Vigie)."""
    reglages = {
        # Profil « eco » : les petits modèles, adaptés à une VM sans carte graphique.
        "DECEPTICON_MODEL_PROFILE": "eco",
        # Ollama local (le repli garanti, et la source de l'IA).
        "OLLAMA_API_BASE": BASE_OLLAMA,
        "OLLAMA_MODEL": modele_ollama,
    }
    if via_proxy:
        # On met le proxy de Vigie EN PREMIER (via une passerelle « compatible OpenAI »),
        # puis Ollama en repli. Si le proxy n'est pas joignable, Decepticon bascule sur
        # Ollama : dans les deux cas l'IA reste locale.
        reglages["DECEPTICON_AUTH_PRIORITY"] = "custom_openai_api,ollama_local"
        reglages["CUSTOM_OPENAI_API_BASE"] = BASE_PROXY
        reglages["CUSTOM_OPENAI_API_KEY"] = "pas-de-cle-en-local"
        reglages["CUSTOM_OPENAI_MODEL"] = modele_ollama
    else:
        reglages["DECEPTICON_AUTH_PRIORITY"] = "ollama_local"
    return reglages


_ENTETE = """# Réglages de Decepticon écrits par Vigie (brancher-decepticon).
# IA LOCALE UNIQUEMENT : aucune clé d'IA en ligne, rien ne sort de la machine (RGPD).
# Pour reconfigurer à la main : `decepticon onboard` (ça remplacera ce fichier).
"""


def composer_env(texte_exemple, modele_ollama, via_proxy=True):
    """Construit le contenu du .env de Decepticon à partir de son .env.example (ou d'un
    gabarit minimal si on ne l'a pas), en imposant nos lignes « IA locale »."""
    reglages = reglages_locaux(modele_ollama, via_proxy=via_proxy)
    restantes = dict(reglages)
    lignes_sorties = []
    for ligne in (texte_exemple or "").splitlines():
        depouillee = ligne.strip()
        remplacee = False
        if depouillee and not depouillee.startswith("#") and "=" in depouillee:
            cle = depouillee.split("=", 1)[0].strip()
            if cle in reglages:
                lignes_sorties.append("%s=%s" % (cle, reglages[cle]))
                restantes.pop(cle, None)
                remplacee = True
        if not remplacee:
            lignes_sorties.append(ligne)
    # Les réglages que l'exemple ne contenait pas (ou pas d'exemple du tout) : ajoutés.
    if restantes:
        lignes_sorties.append("")
        lignes_sorties.append("# --- Vigie : IA locale uniquement ---")
        for cle, valeur in restantes.items():
            lignes_sorties.append("%s=%s" % (cle, valeur))
    corps = "\n".join(lignes_sorties).rstrip("\n") + "\n"
    if not (texte_exemple or "").strip():
        corps = _ENTETE + corps
    return corps


def ecrire_env(dossier_depot=None, modele_ollama=None, via_proxy=True, forcer=False):
    """Écrit ~/.decepticon/.env pour l'IA locale. Ne touche JAMAIS un .env déjà présent
    (sauf forcer=True). Renvoie (écrit?, message)."""
    modele_ollama = modele_ollama or modele()
    if os.path.exists(FICHIER_ENV) and not forcer:
        return False, "Decepticon a déjà ses réglages (~/.decepticon/.env) : je n'y touche pas."
    exemple = ""
    dossier_depot = dossier_depot or dossier()
    if dossier_depot:
        chemin = os.path.join(dossier_depot, ".env.example")
        if os.path.isfile(chemin):
            try:
                with open(chemin, encoding="utf-8", errors="replace") as fichier:
                    exemple = fichier.read()
            except OSError:
                exemple = ""
    corps = composer_env(exemple, modele_ollama, via_proxy=via_proxy)
    os.makedirs(DOSSIER_REGLAGES, exist_ok=True)
    with open(FICHIER_ENV, "w", encoding="utf-8") as fichier:
        fichier.write(corps)
    os.chmod(FICHIER_ENV, 0o600)
    return True, "Réglages de Decepticon écrits (IA locale « %s », RGPD)." % modele_ollama


def brancher(dossier_outils=None, via_proxy=True):
    """Copie le dépôt officiel de Decepticon et écrit ses réglages locaux. Appelé par
    l'installeur. Renvoie un bilan en français (liste de lignes)."""
    from . import recettes
    bilan = []
    if dossier_outils:
        os.environ.setdefault("VIGIE_OUTILS_RACINE", dossier_outils)
    racine = dossier_outils or recettes.dossiers()[0]
    cible = os.path.join(racine, NOM_DOSSIER)
    # 1. Le dépôt officiel (git), peu profond. Déjà là = on met à jour.
    if os.path.isdir(os.path.join(cible, ".git")):
        reussi, message, _ = recettes._lancer(["git", "-C", cible, "pull", "--ff-only"])
        bilan.append("  [ok] Decepticon déjà présent (mis à jour)" if reussi
                     else "  [!] Decepticon présent, mise à jour impossible : " + message)
    else:
        os.makedirs(racine, exist_ok=True)
        reussi, message, _ = recettes._lancer(
            ["git", "clone", "--depth", "1", DEPOT, cible], delai=600)
        if not reussi:
            bilan.append("  [!] Copie de Decepticon ratée (git) : " + message)
            bilan.append("      Relance plus tard, ou copie-le à la main : git clone " + DEPOT)
            return bilan
        bilan.append("  [ok] Decepticon copié (dépôt officiel, Apache-2.0)")
    # 2. Les réglages « IA locale uniquement ».
    ecrit, message = ecrire_env(dossier_depot=cible, via_proxy=via_proxy)
    bilan.append("  " + ("[ok] " if ecrit else "[=] ") + message)
    bilan.append("  Pour lancer Decepticon : va dans « %s » et suis son README" % cible)
    bilan.append("  (commande « decepticon » ; il construit sa pile Docker au 1er lancement).")
    return bilan
