#!/usr/bin/env python3
"""Met à jour vigie/donnees_connaissances/attack.json depuis les données officielles MITRE ATT&CK.

Vigie n'embarque PAS la base ATT&CK entière (55 Mo) : seulement la quarantaine de techniques
qui servent à ses constats, avec un nom et un résumé en français écrits pour un dirigeant, et
un ou deux exemples réels (« procedure examples » d'ATT&CK) traduits.

Ce script ne touche jamais aux textes français. Il rafraîchit ce qui vient de MITRE :
nom officiel, tactiques, lien, nom du groupe de chaque exemple et sa source, version de la base.
Avec --splunk, il compte aussi les jeux de traces du dépôt splunk/attack_data (licence Apache 2.0).

Utilisation (sur une machine qui a Internet) :
    curl -LO https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
    python3 chantier/attack.py enterprise-attack.json
    # facultatif : git clone --depth 1 --filter=blob:none --no-checkout https://github.com/splunk/attack_data.git
    python3 chantier/attack.py enterprise-attack.json --splunk attack_data
    # chercher des exemples pour une technique avant de l'ajouter :
    python3 chantier/attack.py enterprise-attack.json --candidats T1566.002

Licence ATT&CK : réutilisation libre avec la mention de copyright de MITRE (dans « meta »).
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys

ICI = os.path.dirname(os.path.abspath(__file__))
FICHIER = os.path.join(ICI, "..", "vigie", "donnees_connaissances", "attack.json")

ATTRIBUTION = ("© The MITRE Corporation. This work is reproduced and distributed with the "
               "permission of The MITRE Corporation.")
LICENCE_FR = ("MITRE ATT&CK® est une marque déposée de The MITRE Corporation. Extraits "
              "traduits et résumés en français par Vigie ; la base complète et les textes "
              "originaux sont sur https://attack.mitre.org.")


def _sans_citations(texte):
    texte = re.sub(r"\(Citation:[^)]*\)", "", texte or "")
    texte = re.sub(r"\[([^\]]+)\]\(https://attack\.mitre\.org/[^)]*\)", r"\1", texte)
    return re.sub(r"\s+", " ", texte).strip()


def charger_stix(chemin):
    objets = json.load(open(chemin, encoding="utf-8"))["objects"]
    par_id = {o["id"]: o for o in objets}
    techniques = {}
    for o in objets:
        if o["type"] != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        for ref in o.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                techniques[ref["external_id"]] = o
    collection = next((o for o in objets if o["type"] == "x-mitre-collection"), {})
    return objets, par_id, techniques, collection


def _url(objet):
    for ref in objet.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("url", "")
    return ""


def candidats(objets, par_id, techniques, tid, nombre=15):
    cible = techniques[tid]["id"]
    for o in objets:
        if (o["type"] == "relationship" and o["relationship_type"] == "uses"
                and o["target_ref"] == cible and not o.get("revoked")):
            source = par_id[o["source_ref"]]
            print(f"{o['id']} | {source['name']} | {_sans_citations(o.get('description'))[:300]}")
            nombre -= 1
            if nombre == 0:
                break


def jeux_splunk(depot, tid):
    """Les dossiers de jeux de traces de splunk/attack_data pour une technique."""
    sortie = subprocess.run(["git", "-C", depot, "ls-tree", "-d", "--name-only",
                             f"HEAD:datasets/attack_techniques/{tid}"],
                            capture_output=True, text=True)
    return [l for l in sortie.stdout.splitlines() if l.strip()] if sortie.returncode == 0 else []


def mettre_a_jour(base, objets, par_id, techniques, collection, depot_splunk=None):
    erreurs = []
    for tid, fiche in base["techniques"].items():
        officielle = techniques.get(tid)
        if not officielle:
            erreurs.append(f"{tid} : absente, retirée ou remplacée dans ATT&CK")
            continue
        fiche["nom_officiel"] = officielle["name"]
        if "." in tid:   # sous-technique : « Phishing: Spearphishing Link »
            parent = techniques.get(tid.split(".")[0])
            if parent:
                fiche["nom_officiel"] = f"{parent['name']}: {officielle['name']}"
        fiche["tactiques"] = [p["phase_name"] for p in officielle.get("kill_chain_phases", [])]
        fiche["url"] = _url(officielle)
        for exemple in fiche.get("exemples", []):
            rel = par_id.get(exemple["ref"])
            if not rel or rel.get("revoked") or rel["target_ref"] != officielle["id"]:
                erreurs.append(f"{tid} : exemple {exemple['ref']} introuvable")
                continue
            source = par_id[rel["source_ref"]]
            exemple["qui"] = source["name"]
            exemple["fiche_qui"] = _url(source)
            exemple["texte_officiel"] = _sans_citations(rel.get("description"))
            sources = [r for r in rel.get("external_references", []) if r.get("url")]
            exemple["source"] = sources[0]["url"] if sources else exemple["fiche_qui"]
        if depot_splunk:
            dossiers = jeux_splunk(depot_splunk, tid)
            if dossiers:
                fiche["splunk"] = {
                    "jeux": len(dossiers),
                    "url": "https://github.com/splunk/attack_data/tree/master/datasets/"
                           f"attack_techniques/{tid}"}
                choisi = fiche.get("splunk_exemple")
                if choisi and choisi["dossier"] not in dossiers:
                    erreurs.append(f"{tid} : jeu Splunk {choisi['dossier']} disparu")
            else:
                fiche.pop("splunk", None)
    base["meta"] = {
        "source": "MITRE ATT&CK, Enterprise",
        "version": collection.get("x_mitre_version", ""),
        "date_donnees": (collection.get("modified") or "")[:10],
        "mis_a_jour_le": datetime.date.today().isoformat(),
        "url": "https://attack.mitre.org",
        "attribution": ATTRIBUTION,
        "licence_fr": LICENCE_FR,
        "splunk": ("Jeux de traces : splunk/attack_data (licence Apache 2.0), "
                   "https://github.com/splunk/attack_data") if depot_splunk
        else base.get("meta", {}).get("splunk", ""),
    }
    return erreurs


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("stix", help="enterprise-attack.json (dépôt mitre-attack/attack-stix-data)")
    parser.add_argument("--splunk", help="clone de splunk/attack_data (sans les fichiers lourds)")
    parser.add_argument("--candidats", help="liste des exemples réels d'une technique")
    args = parser.parse_args()
    objets, par_id, techniques, collection = charger_stix(args.stix)
    if args.candidats:
        candidats(objets, par_id, techniques, args.candidats)
        return 0
    base = json.load(open(FICHIER, encoding="utf-8"))
    erreurs = mettre_a_jour(base, objets, par_id, techniques, collection, args.splunk)
    with open(FICHIER, "w", encoding="utf-8") as sortie:
        json.dump(base, sortie, ensure_ascii=False, indent=1)
        sortie.write("\n")
    print(f"{len(base['techniques'])} techniques mises à jour (ATT&CK v{base['meta']['version']}).")
    for erreur in erreurs:
        print("ATTENTION :", erreur)
    return 1 if erreurs else 0


if __name__ == "__main__":
    sys.exit(main())
