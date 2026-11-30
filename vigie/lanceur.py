"""Lancer en série beaucoup d'outils sur une même cible, pour les comparer.

Sans ça, tester 222 outils est impossible : personne ne lance 222 commandes à la
main. Chaque outil n'a pas besoin d'un traducteur, seulement d'une ligne de
déclaration : sa commande et ses arguments, avec {cible} là où va le domaine.

On chronomètre chaque outil, parce qu'un outil qui trouve une seule chose en
dix minutes est un mauvais marché face à un outil qui trouve tout en dix secondes.

Rien n'est lancé via un shell : les arguments sont passés en liste, donc une
valeur saisie ne peut pas devenir une commande.
"""
import os
import shutil
import subprocess
import time

# Une ligne par outil. « facettes » dit à quelle question l'outil répond.
# Ces lignes sont des déclarations à vérifier : le premier lancement les valide.
LANCEMENTS = {
    "subfinder":   {"commande": "subfinder", "arguments": ["-silent", "-d", "{cible}"],
                    "facettes": ["domaines"]},
    "amass":       {"commande": "amass", "arguments": ["enum", "-passive", "-d", "{cible}"],
                    "facettes": ["domaines"]},
    # dnsx -d exige une liste de mots (« missing wordlist », VM 30/11/2026) : Vigie lui
    # donne un fichier avec le domaine et ses noms courants (www, mail…), voir arguments().
    "dnsx":        {"commande": "dnsx", "arguments": ["-silent", "-recon", "-resp", "-l",
                                                      "{liste_cible}"],
                    "facettes": ["domaines", "ip"]},
    "assetfinder": {"commande": "assetfinder", "arguments": ["--subs-only", "{cible}"],
                    "facettes": ["domaines"]},
    "dnsrecon":    {"commande": "dnsrecon", "arguments": ["-d", "{cible}"],
                    "facettes": ["domaines", "ip"]},
    "dnstwist":    {"commande": "dnstwist", "arguments": ["--format", "json", "--registered",
                                                          "{cible}"],
                    "facettes": ["domaines"]},
    # Une seule source (duckduckgo) = fini en 1 s sans rien (VM, 30/11/2026) : mêmes
    # sources publiques que le diagnostic (modules/adresses.SOURCES, aucune fuite).
    "theHarvester": {"commande": "theHarvester", "arguments": [
                         "-d", "{cible}", "-l", "200", "-q", "-b",
                         "crtsh,certspotter,hackertarget,rapiddns,otx,urlscan,waybackarchive,"
                         "duckduckgo,yahoo,mojeek,subdomaincenter,thc,robtex"],
                     "facettes": ["mails", "domaines"]},
    # Sans options, httpx ne réécrit que l'adresse (« le résumé c'est juste mon adresse ») :
    # on lui demande ce qu'il voit (code, titre, serveur, technologies), en JSON.
    "httpx":       {"commande": "httpx", "arguments": ["-silent", "-json", "-no-color",
                                                       "-status-code", "-title", "-web-server",
                                                       "-tech-detect", "-ip",
                                                       "-follow-redirects", "-u", "{cible}"],
                    "facettes": ["urls"]},
    "whatweb":     {"commande": "whatweb", "arguments": ["--color=never", "-a", "1",
                                                         "--open-timeout", "20",
                                                         "--read-timeout", "30", "{cible}"],
                    "facettes": ["urls"]},
}


# Les noms courants d'un domaine, vérifiés par dnsx (simple lecture du DNS public).
NOMS_COURANTS = ("www", "mail", "webmail", "smtp", "imap", "autodiscover", "ftp", "vpn",
                 "remote", "intranet", "extranet", "admin", "portail", "blog", "shop", "cloud")


def arguments(liste, cible):
    """Les arguments d'une déclaration pour cette cible : {cible} = la cible,
    {liste_cible} = un fichier (créé ici) avec la cible et ses noms courants."""
    fichier = None
    if any("{liste_cible}" in a for a in liste):
        import re
        import tempfile
        nom = re.sub(r"[^a-z0-9.-]", "_", (cible or "").lower())[:100] or "cible"
        fichier = os.path.join(tempfile.gettempdir(), f"vigie-noms-{nom}.txt")
        with open(fichier, "w", encoding="utf-8") as f:
            f.write("\n".join([cible] + [f"{n}.{cible}" for n in NOMS_COURANTS]) + "\n")
    return [a.replace("{liste_cible}", fichier or "").replace("{cible}", cible) for a in liste]


def pour_facette(facette):
    """Les outils déclarés qui répondent à cette question."""
    return [nom for nom, ligne in LANCEMENTS.items() if facette in ligne["facettes"]]


def installe(nom):
    ligne = LANCEMENTS.get(nom)
    return bool(ligne) and shutil.which(ligne["commande"]) is not None


def lancer_un(nom, cible, delai=300):
    """Lance un outil sur la cible. Renvoie un compte rendu, sans jamais lever d'erreur."""
    ligne = LANCEMENTS.get(nom)
    if not ligne:
        return {"outil": nom, "lance": False, "raison": "non déclaré", "secondes": 0, "sortie": ""}
    chemin = shutil.which(ligne["commande"])
    if not chemin:
        return {"outil": nom, "lance": False, "raison": "pas installé", "secondes": 0, "sortie": ""}
    args = arguments(ligne["arguments"], cible)
    depart = time.monotonic()
    try:
        fini = subprocess.run([chemin] + args, capture_output=True, text=True,
                              timeout=delai, errors="replace")
    except subprocess.TimeoutExpired:
        return {"outil": nom, "lance": False, "raison": f"dépassement de {delai} s",
                "secondes": round(time.monotonic() - depart, 1), "sortie": ""}
    secondes = round(time.monotonic() - depart, 1)
    sortie = (fini.stdout or "") + ("\n" + fini.stderr if fini.returncode else "")
    # Un outil qui sort en erreur, ou qui n'affiche rien, n'a rien mesuré : on le marque.
    # Sans ça, le message d'erreur (qui contient souvent la cible) passerait pour une trouvaille.
    echoue = fini.returncode != 0 or not (fini.stdout or "").strip()
    return {"outil": nom, "lance": True, "echoue": echoue, "raison": "", "secondes": secondes,
            "code": fini.returncode, "sortie": sortie}


def lancer_tous(noms, cible, dossier, delai=300, journal=print):
    """Lance chaque outil et écrit sa sortie dans dossier/<outil>.txt. Renvoie les comptes rendus."""
    os.makedirs(dossier, exist_ok=True)
    comptes = []
    for numero, nom in enumerate(noms, 1):
        journal(f"[{numero}/{len(noms)}] {nom}…")
        resultat = lancer_un(nom, cible, delai)
        if resultat["lance"]:
            chemin = os.path.join(dossier, f"{nom}.txt")
            with open(chemin, "w", encoding="utf-8") as fichier:
                fichier.write(resultat["sortie"])
            journal(f"    {resultat['secondes']} s, {len(resultat['sortie'])} caractères")
        else:
            journal(f"    écarté : {resultat['raison']}")
        comptes.append({k: v for k, v in resultat.items() if k != "sortie"})
    return comptes


def temps_par_outil(comptes):
    """Le chronomètre, pour arbitrer : un outil lent qui apporte peu est un mauvais marché."""
    return {c["outil"]: c["secondes"] for c in comptes if c["lance"]}
