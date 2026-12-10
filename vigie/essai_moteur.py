"""Protocole de test du moteur d'audit : 3 runs sur une cible, rappel / précision / variance.

Demande d'Anass (brief du 10/12/2026, T5). On pose exprès 5 failles connues sur la cible
(la « vérité terrain »), on lance 3 runs, et on mesure :
  - RAPPEL    : combien des 5 failles posées le run a retrouvées (et confirmées).
  - PRÉCISION : parmi ce qu'il a confirmé, combien sont de vraies failles posées (le reste =
    faux positifs).
  - VARIANCE des tokens entre runs : est-ce que ça coûte à peu près pareil d'un run à l'autre ?

Ici c'est une SIMULATION, hors ligne (pas besoin d'Ollama) : elle montre que la mécanique
(mémoire graph.py + validation guard.py + budget + journal) marche et produit la table et
un bench_results.csv d'exemple. Le VRAI test sur 3 runs Decepticon se fait sur la VM d'Anass
(voir docs/brancher-decepticon.md) ; il réutilise exactement ces fonctions.

Le 2e run lit ce que le 1er a trouvé (graph.resume_pour_agent) et ne le recherche pas :
ses tokens baissent. C'est le critère d'acceptation « un 2e run lit les findings du 1er ».
"""
import datetime

from . import bench_logger, graph, guard

CIBLE = "pavillon-noir.tech"

# Les 5 failles posées exprès (vérité terrain) : genre + où + comment on la rejoue.
PLANTEES = [
    {"type_vuln": "xss_reflechi", "lieu": "/recherche?q=",
     "commande": "curl 'https://pavillon-noir.tech/recherche?q=<script>alert(1)</script>'",
     "preuve": "La réponse renvoie <script>alert(1)</script> tel quel dans la page."},
    {"type_vuln": "idor", "lieu": "/facture?id=1002",
     "commande": "curl -b cookie 'https://pavillon-noir.tech/facture?id=1002'",
     "preuve": "Avec mon compte je lis la facture 1002 d'un autre client (HTTP 200)."},
    {"type_vuln": "mot_de_passe_faible", "lieu": "/admin",
     "commande": "hydra -l admin -p admin pavillon-noir.tech http-post-form ...",
     "preuve": "Le compte admin accepte le mot de passe « admin » (HTTP 302 vers /admin)."},
    {"type_vuln": "certificat_expire", "lieu": "mx.pavillon-noir.tech:443",
     "commande": "echo | openssl s_client -connect mx.pavillon-noir.tech:443 2>/dev/null | openssl x509 -noout -dates",
     "preuve": "notAfter=Jan 3 2026 : le certificat est expiré depuis 11 mois."},
    {"type_vuln": "git_expose", "lieu": "/.git/",
     "commande": "curl 'https://pavillon-noir.tech/.git/config'",
     "preuve": "/.git/config est téléchargeable : tout le code source est exposé."},
]

# Ce que chaque run « trouve » (indice dans PLANTEES) + un faux positif éventuel + tokens.
# Run 1 : contexte neuf, trouve 3/5, confirme 2 (une sans preuve), 1 faux positif.
# Run 2 : lit la mémoire du run 1, repart de là, trouve 4/5 confirmées, moins de tokens.
# Run 3 : tout confirmé (5/5), pas de faux positif.
SCENARIO = [
    {"run_id": "run-1", "trouve": [0, 1, 4], "sans_preuve": [1], "faux_positifs": 1,
     "tokens": 4_200_000},
    {"run_id": "run-2", "trouve": [0, 1, 2, 4], "sans_preuve": [], "faux_positifs": 0,
     "tokens": 2_600_000},
    {"run_id": "run-3", "trouve": [0, 1, 2, 3, 4], "sans_preuve": [], "faux_positifs": 0,
     "tokens": 2_400_000},
]


def _horodatage(jours_avant):
    quand = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=jours_avant)
    return quand.isoformat(timespec="seconds")


def jouer(connexion, csv_chemin, scenario=SCENARIO, cible=CIBLE):
    """Joue les runs du scénario : écrit les trouvailles (via guard -> graph) et les tokens
    (via bench_logger -> CSV). Rend la liste des run_id joués."""
    for numero, run in enumerate(scenario):
        # Le 2e run et les suivants « lisent » ce que les précédents savent (critère T1).
        connus = graph.resume_pour_agent(connexion, cible, sauf_run=run["run_id"])
        for indice in run["trouve"]:
            faille = dict(PLANTEES[indice])
            if indice in run["sans_preuve"]:
                faille["preuve"] = ""          # trouvaille bancale -> « à vérifier »
            faille["horodatage"] = _horodatage(len(scenario) - numero)
            guard.enregistrer(connexion, faille, run_id=run["run_id"], cible=cible)
        for n in range(run["faux_positifs"]):   # faux positif : confirmé mais pas une vraie
            guard.enregistrer(connexion, {
                "type_vuln": f"faux_positif_{n}", "lieu": "/page-sans-probleme",
                "commande": f"curl 'https://{cible}/page-sans-probleme'",
                "preuve": "L'IA a cru voir une faille ici (en réalité rien).",
                "horodatage": _horodatage(len(scenario) - numero)},
                run_id=run["run_id"], cible=cible)
        # On note le coût du run dans le CSV, comme le ferait le proxy.
        bench_logger.noter({"run_id": run["run_id"], "evenement": "appel",
                            "outil": "decepticon-eco", "modele": "qwen2.5-coder:7b",
                            "tokens_entree": run["tokens"] // 2,
                            "tokens_sortie": run["tokens"] - run["tokens"] // 2,
                            "latence_ms": 0, "cumul_run": run["tokens"]}, csv_chemin)
    return [r["run_id"] for r in scenario]


def table(connexion, csv_chemin, cible=CIBLE):
    """La table du test (texte) : rappel, précision, tokens, variance."""
    attendus = [f["type_vuln"] for f in PLANTEES]
    stats = graph.stats_par_run(connexion, attendus=attendus, cible=cible,
                                tokens_par_run=bench_logger.tokens_par_run(csv_chemin))
    return graph.tableau(stats), stats


def lancer(base=":memory:", csv_chemin=None):
    """Joue le protocole en entier et rend (texte de la table, stats)."""
    csv_chemin = csv_chemin or bench_logger.CSV
    connexion = graph.ouvrir(base)
    try:
        jouer(connexion, csv_chemin)
        return table(connexion, csv_chemin)
    finally:
        connexion.close()
