"""OWASP ZAP piloté par Vigie, sans fenêtre : parcours du site, puis lecture passive.

Demande d'Anass (30/11/2026) : lancer SpiderFoot, ZAP et Nmap sur une cible, puis que
Vigie fusionne leurs résultats en un seul rapport. Jusqu'ici, ZAP ne s'utilisait que
dans sa fenêtre, et son rapport s'importait à la main dans « Bilan d'une cible ».

Ici, Vigie lance le ZAP installé (recettes.zap_officiel : lanceur « zaproxy ») en mode
« sans fenêtre » (`-cmd -autorun plan`). Le plan, écrit par Vigie à chaque lancement :
  1. parcourir le site (spider, 5 min au plus, profondeur 3), comme un visiteur ;
  2. attendre que ZAP ait LU les pages reçues (analyse passive, 5 min au plus) ;
  3. écrire le rapport « Traditional JSON » (le même que l'import à la main).
Aucune attaque (pas de « scan actif ») : c'est l'équivalent du « baseline » de ZAP.
ZAP reste un outil de la famille audit : il ne part que sur une propre cible ou avec
une autorisation signée (garde-fous de lancer_seul / combos).

Le rapport est relu par bilan.lire_zap (mêmes traductions que l'import à la main).
ZAP a son propre dossier de réglages pour Vigie (~/vigie-travail/zap-maison) : il peut
donc tourner même si sa fenêtre est ouverte à côté.
"""
import glob
import json
import os
import re
import shutil
import tempfile

DELAI = 25 * 60          # démarrage de ZAP (1-2 min) + parcours + lecture + rapport
TRAVAIL = "~/vigie-travail"
MAISON = "zap-maison"


def ligne():
    """La ligne de lancement ({plan} et {maison} sont remplis juste avant de lancer)."""
    return ["zaproxy", "-cmd", "-dir", "{maison}", "-autorun", "{plan}"]


def plan(url, dossier):
    """Le plan d'automatisation de ZAP (du JSON : ZAP le lit comme du YAML)."""
    origine = re.match(r"^(https?://[^/]+)", url)
    debut = origine.group(1) if origine else url
    return {
        "env": {
            "contexts": [{"name": "vigie", "urls": [url],
                          "includePaths": [re.escape(debut) + ".*"]}],
            "parameters": {"failOnError": False, "failOnWarning": False,
                           "progressToStdout": True},
        },
        "jobs": [
            {"type": "passiveScan-config",
             "parameters": {"maxAlertsPerRule": 10, "scanOnlyInScope": True}},
            {"type": "spider",
             "parameters": {"context": "vigie", "maxDuration": 5, "maxDepth": 3,
                            "maxChildren": 30}},
            {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}},
            {"type": "report",
             "parameters": {"template": "traditional-json", "reportDir": dossier,
                            "reportFile": "zap-vigie", "reportTitle": "Vigie"}},
        ],
    }


def avant_lancement(chemin):
    return ["ZAP parcourt le site comme un visiteur puis lit les pages reçues, sans "
            "attaque. Il met 1 à 2 minutes à démarrer : c'est normal."]


def preparer_arguments(arguments, cible):
    """Écrit le plan dans un dossier de travail et remplit {plan} et {maison}.
    Renvoie (arguments, dossier du rapport)."""
    racine = os.path.expanduser(TRAVAIL)
    os.makedirs(racine, exist_ok=True)
    maison = os.path.join(racine, MAISON)
    os.makedirs(maison, exist_ok=True)
    dossier = tempfile.mkdtemp(prefix="zap-", dir=racine)
    chemin_plan = os.path.join(dossier, "plan.yaml")
    with open(chemin_plan, "w", encoding="utf-8") as f:
        json.dump(plan(cible, dossier), f, ensure_ascii=False, indent=1)
    remplis = [a.replace("{plan}", chemin_plan).replace("{maison}", maison)
               for a in arguments]
    return remplis, dossier


def rapport_ecrit(dossier):
    """Le texte du rapport JSON que ZAP a écrit dans le dossier, ou ""."""
    for chemin in sorted(glob.glob(os.path.join(dossier or "", "zap-vigie*"))):
        try:
            with open(chemin, encoding="utf-8", errors="replace") as f:
                texte = f.read()
        except OSError:
            continue
        if texte.lstrip().startswith("{"):
            return texte
    return ""


def lire_resultat(compte, dossier):
    """Après le lancement : la sortie devient le rapport de ZAP (ce que le bilan lit).
    Ce que ZAP a écrit à l'écran (son avancement) passe dans « erreurs »."""
    texte = rapport_ecrit(dossier)
    if texte:
        ecran = "\n".join(x for x in (compte.get("sortie"), compte.get("erreurs")) if x)
        compte["ecran"] = ecran
        compte["sortie"] = texte
        # ZAP répond 1 ou 2 quand son plan a eu des avertissements (une page qui ne
        # répond pas…) même si le rapport est complet : le rapport fait foi.
        if compte.get("code"):
            compte["code_zap"] = compte["code"]
            compte["code"] = 0
        compte["echoue"] = False
    if dossier:
        shutil.rmtree(dossier, ignore_errors=True)
    return compte


def panne(sortie, erreurs, cible=""):
    """Pourquoi ZAP n'a pas donné de rapport, en français, ou ""."""
    if (sortie or "").lstrip().startswith("{"):
        return ""
    texte = f"{sortie}\n{erreurs}"
    if re.search(r"java: not found|Unable to locate a Java|JAVA_HOME", texte, re.I):
        return ("ZAP a besoin de Java (version 17 ou plus) et ne le trouve pas. Relance "
                "l'installeur de Vigie : il pose Java avec ZAP.")
    if re.search(r"home directory.*(in use|locked)|already in use", texte, re.I):
        return ("Le dossier de réglages de ZAP est déjà utilisé par un autre ZAP lancé "
                "sans fenêtre. Attends qu'il finisse, puis relance.")
    if re.search(r"UnknownHost|Failed to access|Connection refused|timed out", texte, re.I):
        return ("ZAP n'a pas réussi à joindre le site. Vérifie l'adresse, ou que le site "
                "répond dans un navigateur.")
    if (sortie or erreurs or "").strip():
        return ("ZAP s'est arrêté sans écrire son rapport. Le détail technique ci-dessous "
                "dit pourquoi (en anglais) : montre-le à Claude.")
    return ""


def resumer(sortie, erreurs="", cible="", secondes=None, partiel=False):
    """Le résumé français du rapport de ZAP : les points les plus graves d'abord."""
    from . import bilan
    from .modeles import CRITIQUE, IMPORTANT, ORDRE
    try:
        trouvailles = list(bilan.lire_zap(sortie))
    except bilan.ImportImpossible:
        return "ZAP n'a pas écrit de rapport lisible."
    failles = sorted({(n, t) for g, _, n, t in trouvailles if g == "faille"},
                     key=lambda x: (ORDRE[x[0]], x[1]))
    pages = {t for g, _, _, t in trouvailles if g == "page"}
    if not failles:
        return ("ZAP a parcouru le site et n'a rien relevé : les réglages visibles du site "
                "sont corrects.")
    graves = sum(1 for n, _ in failles if n in (CRITIQUE, IMPORTANT))
    lignes = [f"ZAP a parcouru le site et relevé {len(failles)} point(s) sur "
              f"{len(pages)} page(s), dont {graves} à corriger :"]
    marques = {CRITIQUE: "[GRAVE]", IMPORTANT: "[À corriger]"}
    for niveau, texte in failles[:20]:
        lignes.append(f"• {marques.get(niveau, '[Pour info]')} {texte}")
    if len(failles) > 20:
        lignes.append(f"… et {len(failles) - 20} autres (onglet « Bilan d'une cible »).")
    if partiel:
        lignes.append("Attention : ZAP a été arrêté avant la fin, ce résumé est incomplet.")
    return "\n".join(lignes)
