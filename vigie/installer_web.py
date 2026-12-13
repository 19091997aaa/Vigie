"""Installer UN outil depuis l'interface, en un clic (« un bouton = boum »).

Retour d'Anass (13/12/2026) : le combo pseudo disait « Consensus n'est pas installé ».
L'outil s'installe très bien (`python3 -m vigie installer --outil "Consensus"`, essayé le
13/12/2026), mais il fallait relancer l'installeur à la main après la mise à jour de
Vigie. Désormais, un outil « pas installé » d'un combo a un bouton « Installer » : Vigie
lance la même commande que l'installeur (mêmes méthodes, mêmes vérifications, le compte
rendu ~/vigie-installation.json est complété), en arrière-plan, et la page dit en
français où il en est, puis si l'outil est prêt ou pourquoi ça a raté.

Garde-fous : seulement depuis la machine elle-même (route en 127.0.0.1), un seul outil à la
fois, seulement un outil du registre, jamais un outil payant ni un outil « à la main ».
Les outils qui demandent les droits administrateur (apt) peuvent rater ici : la page le dit
et renvoie vers l'installeur à double-cliquer.
"""
import html
import os
import secrets
import subprocess
import sys
import threading
import time

RAPPORT = "~/vigie-installation.json"
# Le disque des outils de la VM (installer-linux.command le donne en « --dest »).
DOSSIER_OUTILS = "/opt/vigie-outils"
DELAI = 45 * 60

SUIVIS = {}
VERROU = threading.Lock()
_RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Refus(Exception):
    """L'outil ne peut pas être installé d'ici : la raison est dite en français."""


def _outil(nom):
    from . import registre
    nom = (nom or "").strip()
    for o in registre.charger():
        if o["nom"].lower() == nom.lower():
            return o
    return None


def verifier(nom):
    """Le vrai nom de l'outil s'il peut être installé d'ici. Lève Refus sinon."""
    from . import recettes, registre
    outil = _outil(nom)
    if not outil:
        raise Refus("Outil inconnu : Vigie ne l'installe pas.")
    vrai = outil["nom"]
    payants = registre.noms_payants() - recettes.GRATUITS_MALGRE_CLE
    if vrai.lower() in payants:
        raise Refus(f"{vrai} est payant : Vigie ne l'installe pas.")
    raison = recettes.manuel(vrai)
    if raison:
        raise Refus(f"{vrai} ne s'installe pas d'un clic : {raison}")
    return vrai


def commande(nom, dossier_outils=DOSSIER_OUTILS):
    """La ligne exacte, la même que celle de l'installeur (un seul outil)."""
    argv = [sys.executable, "-m", "vigie", "installer", "--outil", nom,
            "--rapport", os.path.expanduser(RAPPORT), "--parallele", "1"]
    if dossier_outils and os.path.isdir(os.path.join(dossier_outils, "bin")) \
            and os.access(dossier_outils, os.W_OK):
        argv += ["--dest", dossier_outils]
    return argv


def retour_sur(retour):
    """Une adresse de retour interne à Vigie seulement (jamais « //autre-site »)."""
    retour = retour or ""
    if retour.startswith("/") and not retour.startswith("//") and "\\" not in retour:
        return retour
    return "/combos"


def proposable(nom):
    """Vrai si un bouton « Installer » a du sens pour cet outil."""
    try:
        verifier(nom)
        return True
    except Refus:
        return False


def en_cours():
    """L'identifiant de l'installation qui tourne, ou None."""
    with VERROU:
        for ident, s in SUIVIS.items():
            if s["etat"] == "en_cours":
                return ident
    return None


def demarrer(nom, retour="/combos", lanceur=None):
    """Lance l'installation en arrière-plan. Renvoie l'identifiant de suivi."""
    vrai = verifier(nom)
    deja = en_cours()
    if deja:
        return deja                  # une seule à la fois : on montre celle qui tourne
    ident = secrets.token_urlsafe(9)
    with VERROU:
        SUIVIS[ident] = {"outil": vrai, "etat": "en_cours", "debut": time.monotonic(),
                         "sortie": "", "pret": False, "raison": "",
                         "retour": retour_sur(retour)}

    def travail():
        try:
            if lanceur:
                code, sortie = lanceur(commande(vrai))
            else:
                fini = subprocess.run(commande(vrai), capture_output=True, text=True,
                                      timeout=DELAI, errors="replace", cwd=_RACINE,
                                      stdin=subprocess.DEVNULL)
                code, sortie = fini.returncode, (fini.stdout or "") + (fini.stderr or "")
        except subprocess.TimeoutExpired:
            code, sortie = -1, "trop long : arrêté au bout de 45 minutes"
        except OSError as erreur:
            code, sortie = -1, str(erreur)
        pret, raison = resultat(vrai)
        if not pret and not raison:
            raison = sortie.strip().splitlines()[-1] if sortie.strip() else f"code {code}"
        with VERROU:
            SUIVIS[ident].update(etat="fini", sortie=sortie[-6000:], pret=pret,
                                 raison=raison)

    threading.Thread(target=travail, daemon=True).start()
    return ident


def resultat(nom, chemin=RAPPORT):
    """(prêt ?, raison) d'après le compte rendu de l'installeur."""
    import json
    try:
        with open(os.path.expanduser(chemin), encoding="utf-8") as fichier:
            details = json.load(fichier).get("details", [])
    except (OSError, ValueError, AttributeError):
        return False, ""
    for d in details:
        if isinstance(d, dict) and (d.get("nom") or "").lower() == nom.lower():
            return bool(d.get("installe") and d.get("repond")), d.get("raison") or ""
    return False, ""


def bouton(nom, retour="/combos"):
    """Le petit bouton « Installer » à côté d'un outil pas installé."""
    e = html.escape
    return (f"<form class='installer-un' method='post' action='/outil/installer'>"
            f"<input type='hidden' name='outil' value='{e(nom, quote=True)}'>"
            f"<input type='hidden' name='retour' value='{e(retour, quote=True)}'>"
            f"<button type='submit'>Installer</button></form>")


CSS = """
form.installer-un { display:inline; margin:0 0 0 6px; }
form.installer-un button { padding:2px 9px !important; font-size:12px !important;
  border-radius:6px !important; background:#1c4e8a !important; }
"""


def page(ident):
    """La page de suivi (se recharge toute seule tant que ça tourne), ou None."""
    from . import erreurs, interface_outils, rapport
    with VERROU:
        s = dict(SUIVIS.get(ident) or {})
    if not s:
        return None
    e = html.escape
    secondes = int(time.monotonic() - s["debut"])
    rafraichir = "<meta http-equiv='refresh' content='3'>" if s["etat"] == "en_cours" else ""
    if s["etat"] == "en_cours":
        corps = (f"<div class='avancement'><p><b>Installation de {e(s['outil'])} en "
                 f"cours</b> ({secondes // 60} min {secondes % 60:02d} s).</p><p>Vigie "
                 "utilise la même méthode que l'installeur. Ça prend en général 1 à 5 "
                 "minutes. Cette page se met à jour toute seule.</p></div>")
    elif s["pret"]:
        corps = (f"<div class='reussi'><p><b>{e(s['outil'])} est installé et démarre "
                 "bien.</b></p><p>Tu peux relancer le combo.</p></div>")
    else:
        explications = erreurs.expliquer_installation(s["raison"]) or \
            ["Raison non reconnue (détail technique ci-dessous)."]
        corps = (f"<div class='refus'><b>{e(s['outil'])} ne s'est pas installé.</b><ul>"
                 + "".join(f"<li>{e(x)}</li>" for x in explications) + "</ul>"
                 "<p>Si ça demande les droits administrateur, double-clique sur "
                 "l'installeur de Vigie (« installer-linux.command ») : il les demande, "
                 "puis réessaie les outils qui manquent.</p></div>")
    detail = ""
    if s["sortie"]:
        detail = ("<details class='brut'><summary>Détail technique (en anglais)</summary>"
                  f"<pre>{e(s['sortie'])}</pre></details>")
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">{rafraichir}
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vigie - Installer {e(s['outil'])}</title>
<style>{rapport.CSS}{interface_outils.CSS}</style></head><body><main>
<div class="couv"><div class="enseigne">{rapport.LOGO}<div class="mot">Vigie<small>Sécurité</small></div></div>
<h1>Installer {e(s['outil'])}</h1></div>
<div class="corps">{corps}{detail}
<p><a href="{e(s['retour'], quote=True)}">Revenir</a> · <a href="/">Accueil</a></p></div>
</main></body></html>"""
