"""Validation des trouvailles du moteur d'audit (réduire les faux positifs du rapport).

Demande d'Anass (10/12/2026) : Decepticon met parfois dans le rapport des « trouvailles »
sans preuve (l'IA a cru voir une faille). Avant qu'une trouvaille parte dans le rapport du
patron, ce module vérifie qu'elle tient debout :

  Une trouvaille CONFIRMÉE a les trois : une preuve brute, une commande rejouable, un
  horodatage. S'il manque quelque chose, elle est « à vérifier » (jamais jetée en silence :
  elle reste dans le rapport technique, marquée, pour qu'un humain tranche).

Chaque trouvaille est reliée à une technique MITRE ATT&CK quand c'est possible, pour pouvoir
comparer les outils entre eux. On NE refait PAS la table ATT&CK : on réutilise la base déjà
dans Vigie (`vigie/connaissances.py`, PR #72).

Sécurité : une preuve vient d'une page auditée, donc elle est HOSTILE. On garde la preuve
brute telle quelle pour l'humain (c'est son rôle), mais tout ce qui RESSORT vers un rapport
ou vers l'IA passe par un nettoyage (une ligne, sans caractères de contrôle).
"""
import datetime
import re

from . import connaissances, graph

# Genre de faille (normalisé par graph.normaliser_type) -> techniques MITRE de la base.
# Les identifiants existent déjà dans vigie/donnees_connaissances/attack.json.
TECHNIQUES = {
    "xss_reflechi": ["T1189"],              # drive-by : du code s'exécute chez le visiteur
    "idor": ["T1190"],                      # exploitation d'une appli exposée
    "injection_sql": ["T1190"],
    "mot_de_passe_faible": ["T1110.001", "T1078"],   # devinette de mot de passe, compte valide
    "certificat_expire": ["T1557"],         # interception de la connexion
    "git_expose": ["T1595.002", "T1005"],   # scan, puis récupération du code/des données
    "repertoire_liste": ["T1595.002"],
}

_CONTROLE = re.compile(r"[\x00-\x1f\x7f​-‏‪-‮]")

# Ce qui ne compte pas comme une vraie preuve brute (l'IA « raconte » au lieu de montrer).
_PREUVE_CREUSE = re.compile(
    r"^\s*(je pense|il semble|probablement|sans doute|peut-?[eê]tre|i think|it seems|"
    r"likely|possibly|maybe|n/?a|aucune?|none|todo|à faire)\b", re.I)


def _une_ligne(texte, longueur=200):
    propre = _CONTROLE.sub(" ", str(texte or ""))
    return re.sub(r"\s+", " ", propre).strip()[:longueur]


def _a_une_preuve(preuve):
    texte = str(preuve or "").strip()
    return len(texte) >= 8 and not _PREUVE_CREUSE.match(texte)


def _a_une_commande(commande):
    """Une commande rejouable : pas vide, et pas juste une phrase (il faut un outil/verbe)."""
    texte = str(commande or "").strip()
    if len(texte) < 3:
        return False
    return bool(re.search(r"[\w./-]", texte)) and " " not in texte[:1]


def _horodatage_valide(valeur):
    if not valeur:
        return False
    try:
        datetime.datetime.fromisoformat(str(valeur).replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def techniques_pour(type_vuln):
    """Les fiches MITRE (courtes) d'un genre de faille : [{id, nom_fr, resume_fr, url}, ...]."""
    ids = TECHNIQUES.get(graph.normaliser_type(type_vuln), [])
    return connaissances.techniques(ids)


def valider(finding):
    """Vérifie UNE trouvaille (dict). Rend un dict enrichi avec :
        confirme (bool), etat ('confirmé'/'à vérifier'), checks (détail), manques (liste),
        techniques (MITRE), alerte (message si une preuve manque).
    Ne modifie pas l'entrée. Ne lève jamais d'erreur (une trouvaille bancale doit pouvoir
    être affichée « à vérifier », pas faire planter le rapport)."""
    f = dict(finding or {})
    # Une capture HTTP brute (T6) vaut preuve : c'est la preuve la plus forte.
    preuve_ok = (_a_une_preuve(f.get("preuve")) or _a_une_preuve(f.get("reponse_brute"))
                 or _a_une_preuve(f.get("requete_brute")))
    checks = {
        "preuve": preuve_ok,
        "commande": _a_une_commande(f.get("commande")),
        "horodatage": _horodatage_valide(f.get("horodatage")),
    }
    manques = [nom for nom, ok in checks.items() if not ok]
    confirme = all(checks.values())
    genre = graph.normaliser_type(f.get("type_vuln") or f.get("type") or "")

    resultat = dict(f)
    resultat["type_vuln"] = genre
    resultat["checks"] = checks
    resultat["manques"] = manques
    resultat["confirme"] = confirme
    resultat["etat"] = "confirmé" if confirme else "à vérifier"
    resultat["techniques"] = techniques_pour(genre)
    if not checks["preuve"]:
        resultat["alerte"] = ("Trouvaille sans preuve brute : à ne PAS mettre dans le rapport "
                              "du client tant qu'un humain ne l'a pas vérifiée.")
    return resultat


def valider_tout(findings):
    """Valide une liste. Rend {"confirmees": [...], "a_verifier": [...], "alertes": [...]}."""
    confirmees, a_verifier, alertes = [], [], []
    for brut in findings or []:
        v = valider(brut)
        (confirmees if v["confirme"] else a_verifier).append(v)
        if v.get("alerte"):
            alertes.append({"type_vuln": v["type_vuln"], "lieu": _une_ligne(v.get("lieu")),
                            "alerte": v["alerte"]})
    return {"confirmees": confirmees, "a_verifier": a_verifier, "alertes": alertes}


def enregistrer(connexion, finding, run_id, cible):
    """Valide une trouvaille PUIS l'écrit dans le graphe (graph.py) avec son état.
    Le pont entre le moteur d'audit et la mémoire : rend le résultat de la validation."""
    v = valider(finding)
    tid = v["techniques"][0]["id"] if v["techniques"] else ""
    graph.add_finding(connexion, run_id=run_id, cible=cible, type_vuln=v["type_vuln"],
                      preuve=v.get("preuve", ""), confirme=v["confirme"],
                      tokens_utilises=v.get("tokens_utilises", 0), lieu=v.get("lieu", ""),
                      commande=v.get("commande", ""), horodatage=v.get("horodatage"),
                      technique=tid, requete_brute=v.get("requete_brute", ""),
                      reponse_brute=v.get("reponse_brute", ""))
    return v
