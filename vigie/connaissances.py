"""La base de connaissances de Vigie : scénarios d'attaque et conséquences métier pour TPE.

Une petite base embarquée (quelques dizaines de Ko, pas des Go), faite pour que CHAQUE
générateur de rapport de Vigie (rapport du diagnostic, rapport fusionné, bilan d'une cible,
collecte manuelle, lectures « Ce qui peut se passer ») puise au même endroit :

- `donnees_connaissances/scenarios.json` : ~30 scénarios métier (fraude au faux RIB, faux
  ordre de virement, domaine sosie, rançongiciel, messagerie espionnée…), écrits pour un
  dirigeant : le récit, ce qui le rend possible, ce que ça coûte, les signes, les premiers
  réflexes, la prévention. Chaque scénario dit quels constats de Vigie le déclenchent (clés,
  ou motifs du titre pour les sorties d'outils sans clé fixe : Nmap, Nuclei, ZAP), quelles
  failles F01-F34 il recouvre et quels cas réels (table des failles) l'illustrent.
- `donnees_connaissances/attack.json` : la quarantaine de techniques MITRE ATT&CK qui servent
  à ces scénarios (et seulement celles-là), avec un nom et un résumé en français et un exemple
  réel traduit. Rafraîchi depuis les données officielles par `chantier/attack.py`. Quelques
  techniques pointent vers un jeu de traces du dépôt Splunk attack_data (pour l'offre de
  sécurisation : tester qu'une détection voit l'attaque).

Les textes de conséquences par constat restent dans `consequences.py` (une seule table) : ce
module y AJOUTE le scénario et les techniques, il ne la remplace pas.

Pour un autre module (exemples) :
    from vigie import connaissances
    connaissances.pour({"cle": "dmarc", "titre": "DMARC absent", "niveau": "CRITIQUE"})
    connaissances.pour_constats(liste_de_constats_en_dict)   # niveau rapport, sans doublon
    connaissances.scenario("rancongiciel"), connaissances.technique("T1486")
    connaissances.chercher("virement"), connaissances.par_faille("F19")

Licences : MITRE ATT&CK est réutilisable avec la mention de MITRE (`ATTRIBUTION`, affichée
dans les rapports qui citent une technique). Splunk attack_data : Apache 2.0 (seuls des liens
et des descriptions traduites sont gardés, aucune trace n'est copiée).
"""
import json
import os
import re

from . import failles

DOSSIER = os.path.join(os.path.dirname(__file__), "donnees_connaissances")

GRAVITES = ("critique", "haute", "moyenne", "basse")   # même échelle que la table des failles
# Niveaux de Vigie à partir desquels un constat déclenche un scénario au niveau du rapport.
NIVEAUX_RAPPORT = ("CRITIQUE", "IMPORTANT")
# Clés dont le nom change avec la cible : on lit le début (comme failles.PREFIXES).
PREFIXES = {"https_": "https", "marque_": "marque"}

_CACHE = {}


def _charger(nom):
    if nom not in _CACHE:
        with open(os.path.join(DOSSIER, nom), encoding="utf-8") as lu:
            _CACHE[nom] = json.load(lu)
    return _CACHE[nom]


def base_attack():
    return _charger("attack.json")


def base_scenarios():
    return _charger("scenarios.json")


def attribution():
    """La mention à afficher dès qu'un rapport cite une technique ATT&CK."""
    meta = base_attack().get("meta", {})
    return {"texte": meta.get("licence_fr", ""), "copyright": meta.get("attribution", ""),
            "version": meta.get("version", ""), "url": meta.get("url", "https://attack.mitre.org")}


# --- Techniques ---------------------------------------------------------------------------

def technique(tid, complet=False):
    """Une technique ATT&CK en français ({} si Vigie ne la connaît pas).
    complet=False : identifiant, nom, lien (ce qu'un rapport affiche en une ligne)."""
    base = base_attack()
    fiche = base["techniques"].get(tid)
    if not fiche:
        return {}
    court = {"id": tid, "nom": fiche["nom_fr"], "nom_officiel": fiche.get("nom_officiel", ""),
             "url": fiche.get("url", "")}
    if not complet:
        return court
    tactiques = base.get("tactiques", {})
    court.update({
        "resume": fiche["resume_fr"],
        "etapes": [tactiques.get(t, t) for t in fiche.get("tactiques", [])],
        "exemples": [{"qui": x.get("qui", ""), "texte": x["texte_fr"], "source": x.get("source", ""),
                      "fiche_qui": x.get("fiche_qui", "")} for x in fiche.get("exemples", [])],
    })
    if fiche.get("splunk"):
        court["traces"] = dict(fiche["splunk"])
        if fiche.get("splunk_exemple"):
            court["traces"]["exemple"] = fiche["splunk_exemple"]["texte_fr"]
            court["traces"]["dossier"] = fiche["splunk_exemple"]["dossier"]
    return court


def techniques(ids, complet=False):
    return [t for t in (technique(i, complet) for i in ids) if t]


# --- Scénarios ----------------------------------------------------------------------------

def scenarios():
    """Tous les scénarios (liste de dictionnaires, ordre du fichier)."""
    return base_scenarios()["scenarios"]


def _rang(scenario):
    return GRAVITES.index(scenario["gravite"]) if scenario["gravite"] in GRAVITES else len(GRAVITES)


def _cas(ids):
    """Les cas réels de la table des failles, seulement ceux de fiabilité « forte »."""
    tous = failles.cas_reels()
    return [{"id": c["id"], "titre": c["titre"], "pays": c.get("pays", ""), "date": c.get("date", ""),
             "resume": c["resume"], "sources": list(c.get("sources") or [])}
            for c in (tous.get(i) for i in ids) if c and c.get("fiabilite") == "forte"]


def fiche(scenario, complet=True):
    """Le scénario prêt à afficher (cas réels filtrés, techniques en français)."""
    sortie = {cle: scenario[cle] for cle in ("id", "titre", "gravite", "resume")}
    if complet:
        for cle in ("recit", "comment_ca_commence", "ce_que_ca_coute", "signes",
                    "premiers_reflexes", "prevention", "failles"):
            sortie[cle] = scenario.get(cle, "" if cle in ("recit", "comment_ca_commence") else [])
        sortie["cas"] = _cas(scenario.get("cas") or [])
    sortie["techniques"] = techniques(scenario.get("techniques") or [])
    return sortie


def scenario(sid, complet=True):
    for s in scenarios():
        if s["id"] == sid:
            return fiche(s, complet)
    return {}


def _cle(constat):
    cle = constat.get("cle") or ""
    for prefixe, base in PREFIXES.items():
        if cle.startswith(prefixe):
            return base
    return cle


def correspond(scenario, constat):
    """Ce scénario est-il rendu possible par ce constat (clé, ou motif du titre) ?"""
    cle = _cle(constat)
    if cle and cle in scenario.get("constats", []):
        return True
    texte = (constat.get("titre") or "") + " " + (constat.get("explication") or "")
    return any(re.search(motif, texte, re.I) for motif in scenario.get("motifs", []))


def scenarios_du_constat(constat):
    """Les scénarios d'un constat (dictionnaires bruts), du plus grave au moins grave."""
    if constat.get("niveau") == "OK":
        return []
    trouves = [s for s in scenarios() if correspond(s, constat)]
    return sorted(trouves, key=_rang)   # tri stable : à gravité égale, l'ordre du fichier


def pour(constat, maximum=2):
    """Ce que la base dit d'UN constat : {"scenarios": [...], "techniques": [...]}, ou {}.
    Les scénarios sont complets (récit, coûts, réflexes, cas forts) ; les techniques sont
    l'union de celles des scénarios, sans doublon."""
    trouves = scenarios_du_constat(constat)[:maximum]
    if not trouves:
        return {}
    vus, ids = set(), []
    for s in trouves:
        for tid in s.get("techniques", []):
            if tid not in vus:
                vus.add(tid)
                ids.append(tid)
    return {"scenarios": [fiche(s) for s in trouves], "techniques": techniques(ids)}


def pour_constats(constats, niveaux=NIVEAUX_RAPPORT, maximum=None):
    """Au niveau d'un rapport : les scénarios rendus possibles par l'ensemble des constats,
    sans doublon, du plus grave au moins grave. Chacun dit par quels constats il est
    déclenché (« declenche_par » : titres). `niveaux` : seuls les constats de ces niveaux
    comptent (par défaut critique et important : jamais de scénario sur un simple « à savoir »)."""
    par_scenario = {}
    for constat in constats:
        if constat.get("niveau") not in niveaux:
            continue
        for s in scenarios_du_constat(constat):
            par_scenario.setdefault(s["id"], (s, []))[1].append(constat.get("titre") or "")
    ordonnes = sorted(par_scenario.values(), key=lambda paire: _rang(paire[0]))
    sortie = []
    for s, titres in ordonnes[:maximum]:
        complet = fiche(s)
        complet["declenche_par"] = list(dict.fromkeys(t for t in titres if t))
        sortie.append(complet)
    return sortie


def par_faille(fid):
    """Les scénarios qui recouvrent une faille Fxx de la table (pour la collecte manuelle)."""
    return [fiche(s) for s in sorted(scenarios(), key=_rang) if fid in s.get("failles", [])]


def _sans_accents(texte):
    import unicodedata
    return "".join(c for c in unicodedata.normalize("NFD", texte.lower())
                   if unicodedata.category(c) != "Mn")


def chercher(texte):
    """Les scénarios dont le titre, le résumé ou le récit contiennent tous les mots cherchés
    (sans tenir compte des accents ni des majuscules)."""
    mots = [m for m in re.split(r"\W+", _sans_accents(texte or "")) if len(m) > 2]
    if not mots:
        return []
    trouves = []
    for s in scenarios():
        contenu = _sans_accents(" ".join([s["titre"], s["resume"], s["recit"]]))
        if all(m in contenu for m in mots):
            trouves.append(fiche(s))
    return trouves
