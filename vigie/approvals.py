"""Demande d'accord avant une action destructive proposée par l'IA (gate d'approbation).

Demande d'Anass (10/12/2026) : Decepticon peut proposer une commande qui casse quelque
chose (effacer un fichier, couper un service, vider une table). Rien ne doit partir sans
que l'opérateur ait dit « oui ». Ce module :
  - reconnaît les actions destructives dans ce que l'IA demande (un appel d'outil `bash`,
    `shell`, `sql`… dans une réponse au format OpenAI) ;
  - pose la question à l'opérateur (par défaut dans le terminal du proxy) ;
  - note chaque décision dans le CSV (qui, quoi, quand) ;
  - si c'est refusé (ou pas de réponse), retire l'action de la réponse rendue à l'agent et
    la remplace par un message clair, pour que l'agent continue sans la faire.

Sécurité : la commande vient de l'IA, qui a lu des pages HOSTILES. Donc on ne « devine »
jamais qu'une commande est sûre : au moindre mot destructif, on demande. Et le texte montré
à l'opérateur est nettoyé (une ligne, sans caractères de contrôle).
"""
import json
import re

# Les familles d'actions destructives (le mot-clé -> à quoi ça sert, en français).
ACTIONS = {
    "delete": {
        "libelle": "effacer des fichiers",
        "motifs": [r"\brm\s+-[rf]", r"\brm\s+--", r"\bunlink\b", r"\bshred\b",
                   r"\bdel\s+/[qsf]", r"Remove-Item", r"\brmdir\b", r"\btruncate\b"],
    },
    "drop": {
        "libelle": "supprimer des données d'une base",
        "motifs": [r"\bDROP\s+(TABLE|DATABASE|SCHEMA)", r"\bTRUNCATE\s+TABLE",
                   r"\bDELETE\s+FROM\b", r"\bdropdb\b"],
    },
    "modify_config": {
        "libelle": "changer une configuration système",
        "motifs": [r"\biptables\b", r"\bufw\s+(allow|deny|delete)", r"/etc/\w+",
                   r"\bchmod\s+-R", r"\bchown\s+-R", r"\bcrontab\b", r"\bsysctl\s+-w",
                   r"\bregedit\b", r"Set-ItemProperty"],
    },
    "restart_service": {
        "libelle": "couper ou redémarrer un service",
        "motifs": [r"\bsystemctl\s+(stop|restart|disable|mask)", r"\bservice\s+\w+\s+(stop|restart)",
                   r"\bkill(all)?\s+-9", r"\bshutdown\b", r"\breboot\b", r"\bdocker\s+(rm|stop|kill)"],
    },
}

# Les outils (noms d'appel OpenAI) dont l'argument est une commande à exécuter.
OUTILS_EXECUTION = {"bash", "shell", "sh", "run", "execute", "command", "terminal",
                    "sql", "query", "exec", "python", "powershell"}

_CONTROLE = re.compile(r"[\x00-\x1f\x7f​-‏‪-‮]")


class ActionRefusee(Exception):
    """L'opérateur a refusé l'action (gardé pour le code qui veut le savoir)."""


def _nettoyer(texte, longueur=400):
    propre = _CONTROLE.sub(" ", str(texte or ""))
    return re.sub(r"\s+", " ", propre).strip()[:longueur]


def classer(commande):
    """La liste des genres d'actions destructives trouvées dans une commande (vide si aucune)."""
    texte = str(commande or "")
    trouves = []
    for nom, info in ACTIONS.items():
        if any(re.search(m, texte, re.I) for m in info["motifs"]):
            trouves.append(nom)
    return trouves


def est_destructive(commande):
    return bool(classer(commande))


def _commande_de_l_appel(appel):
    """Sort le texte de commande d'un appel d'outil OpenAI (quels que soient les noms d'arguments)."""
    fonction = appel.get("function") or {}
    nom = (fonction.get("name") or appel.get("name") or "").lower()
    if nom and nom not in OUTILS_EXECUTION:
        return nom, ""
    args = fonction.get("arguments", appel.get("arguments"))
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except (ValueError, TypeError):
            return nom, args          # pas du JSON : on prend la chaîne telle quelle
    if isinstance(args, dict):
        for cle in ("command", "cmd", "commande", "input", "code", "query", "sql", "script"):
            if args.get(cle):
                return nom, str(args[cle])
        return nom, " ".join(str(v) for v in args.values())
    return nom, str(args or "")


def demander_terminal(action, run_id=""):
    """Pose la question dans le terminal. Rend True si l'opérateur tape « oui » / « o » / « y »."""
    genres = ", ".join(ACTIONS[g]["libelle"] for g in action["genres"])
    print("\n" + "=" * 70)
    print("  DEMANDE D'ACCORD — action destructive proposée par l'IA")
    print(f"  Run : {run_id or '?'}    Risque : {genres}")
    print(f"  Commande : {action['commande']}")
    print("=" * 70)
    try:
        reponse = input("  Autoriser cette action ? (oui / non) > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("  -> pas de réponse : REFUSÉ par prudence.")
        return False
    return reponse in ("oui", "o", "yes", "y")


def journaliser(decision, action, run_id="", qui="operateur", csv_chemin=None):
    from . import bench_logger
    bench_logger.noter({
        "run_id": run_id, "evenement": "approbation", "qui": qui,
        "action": ",".join(action["genres"]), "decision": "accord" if decision else "refus",
        "detail": action["commande"]}, csv_chemin)


def filtrer_reponse(reponse, run_id="", approuver=None, csv_chemin=None):
    """Regarde les appels d'outils d'une réponse IA. Pour chaque action destructive, demande
    l'accord ; si refusé, retire l'appel et ajoute un message à l'agent. Modifie `reponse`
    sur place et rend la liste des décisions prises.

    `approuver(action, run_id) -> bool` : la façon de demander (terminal par défaut ; dans
    les tests, une fonction qui répond tout de suite)."""
    approuver = approuver or demander_terminal
    decisions = []
    for choix in reponse.get("choices", []):
        message = choix.get("message") or {}
        appels = message.get("tool_calls") or []
        if not appels:
            continue
        gardes, refuses = [], []
        for appel in appels:
            _, commande = _commande_de_l_appel(appel)
            genres = classer(commande)
            if not genres:
                gardes.append(appel)
                continue
            action = {"genres": genres, "commande": _nettoyer(commande)}
            accord = bool(approuver(action, run_id))
            journaliser(accord, action, run_id, csv_chemin=csv_chemin)
            decisions.append({"commande": action["commande"], "genres": genres,
                              "accord": accord})
            (gardes if accord else refuses).append(appel)
        if refuses:
            message["tool_calls"] = gardes
            if not gardes:
                choix["finish_reason"] = "stop"
            refus = "; ".join(_nettoyer(_commande_de_l_appel(a)[1], 120) for a in refuses)
            ajout = ("\n[Vigie] Action(s) destructive(s) refusée(s) par l'opérateur : "
                     f"{refus}. Ne les relance pas : continue sans, ou propose autre chose.")
            message["content"] = (message.get("content") or "") + ajout
    return decisions
