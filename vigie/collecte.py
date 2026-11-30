"""La collecte manuelle : coller la sortie de n'importe quel outil, puis un seul rapport.

Demande d'Anass (30/11/2026) : il lance des outils à la main (SpiderFoot, Nmap,
Unlighthouse, ARTEX, ZAP…), copie leur sortie (texte, JSON, capture d'écran) et la colle
dans Vigie, un bloc à la fois, avec un titre et le nom de l'outil. Quand il a tout
collé, un bouton fait le rapport habituel en français (technique + dirigeant, encadrés
« Ce qui peut se passer », note, PDF si un Chrome est là).

Rien n'est inventé ici, tout est réutilisé :
- chaque bloc est rangé comme un lancement du « Bilan d'une cible »
  (`bilan.enregistrer`, depuis = « Collecte manuelle ») : il apparaît aussi dans le bilan ;
- un bloc d'un outil connu passe par son lecteur : `bilan.LECTEURS` (Nmap, SpiderFoot,
  ZAP, Nuclei… : recoupement « vu par », sans doublon) et `lectures.LECTURES` (les
  2 lignes en français, et les clés des Conséquences) ;
- un bloc d'un outil inconnu est résumé simplement (lignes, sous-domaines, pages,
  adresses IP, failles connues citées, mots « critical / high ») : jamais recopié brut ;
- le rapport = `bilan.regrouper` + `bilan.constats` + `rapport.construire/ecrire`, avec
  en annexe du rapport technique ce que dit chaque bloc et les captures d'écran.

Garde-fous : ce qui est collé vient d'outils lancés HORS de Vigie, qui ne peut pas
vérifier l'autorisation. Un bloc d'un outil actif (audit, offensif) est donc noté comme
tel : il ne compte jamais comme une autorisation signée (les failles de case C restent
cachées) et ne va jamais dans un diagnostic gratuit. Le rapport est relu avant envoi.
"""
import base64
import binascii
import csv
import datetime
import io
import ipaddress
import json
import os
import re
import time

from . import bilan, lancer_seul, lectures, spiderfoot
from .modeles import CRITIQUE, IMPORTANT, INFO, OK, Constat

DEPUIS = "Collecte manuelle"
GARDE_ACTIF = "collé à la main : outil actif lancé hors de Vigie"
MAX_TEXTE = 10_000_000          # un rapport ZAP ou SpiderFoot peut peser plusieurs Mo
MAX_IMAGE = 8_000_000           # octets d'une capture d'écran
MAX_TITRE = 120
TYPES_IMAGE = {"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp",
               "image/gif": "gif"}

# Outils que l'on colle souvent et que le registre appelle autrement (ou pas du tout).
_ALIAS = {"zap": "ZAP", "owasp zap": "ZAP", "nmap": "Nmap", "spiderfoot": "SpiderFoot",
          "unlighthouse": "Unlighthouse", "artex": "ARTEX", "autre": "Autre"}
# Outils actifs même s'ils ne sont pas (ou autrement) dans le registre.
_ACTIFS = {"zap", "owasp zap", "nmap", "artex", "nuclei", "nikto", "naabu", "sqlmap",
           "wapiti", "dirsearch", "dalfox", "xsstrike", "arjun", "katana", "burp",
           "burp suite", "metasploit", "openvas", "masscan", "rustscan"}
# Clés de Conséquences qui disent « voici ce qui est visible », pas « voici un trou ».
_CLES_INFO = {"sous_domaines", "comptes_pseudo", "comptes_mail", "adresses_publiques",
              "instagram", "liens_casses", "versions_visibles"}


class CollecteImpossible(ValueError):
    """Le bloc ne peut pas être ajouté (raison en français, pour la page)."""


# --- Les outils proposés et la devinette -----------------------------------------------

def nom_propre(outil):
    """« nmap » -> « Nmap », « owasp zap » -> « ZAP » : le nom affiché d'un outil."""
    texte = re.sub(r"\s+", " ", (outil or "").strip())[:60]
    cle = texte.lower()
    if not cle:
        return ""
    if cle in _ALIAS:
        return _ALIAS[cle]
    fiche = lancer_seul.info(cle)
    return fiche["nom"] if fiche else texte


def outils_proposes():
    """Les noms à proposer dans la liste (ceux que Vigie sait lire d'abord)."""
    noms = {nom_propre(n) for n in list(lectures.LECTURES) + list(bilan.LECTEURS)}
    noms.update(("ZAP", "SpiderFoot", "Nmap", "Unlighthouse", "ARTEX"))
    return sorted(noms, key=str.lower) + ["Autre"]


def sait_lire(outil):
    """True si Vigie a un lecteur pour cet outil (sinon : résumé simple)."""
    cle = (outil or "").strip().lower()
    return cle in lectures.LECTURES or cle in bilan.LECTEURS or cle in ("zap", "owasp zap")


def deviner(contenu):
    """Le nom de l'outil d'après sa sortie, ou "" si rien ne le trahit."""
    texte = (contenu or "").lstrip()[:20000]
    debut = texte[:3000]
    if "<nmaprun" in debut or texte.startswith("# Nmap") or "Nmap scan report for" in texte:
        return "Nmap"
    if "<OWASPZAPReport" in debut or '"@programName": "ZAP"' in debut \
            or ('"site"' in debut and '"alerts"' in texte and '"pluginid"' in texte):
        return "ZAP"
    if _spiderfoot_csv(texte) or '"event_type"' in debut or (
            '"type"' in debut and '"module"' in debut and '"sfp_' in texte):
        return "SpiderFoot"
    if '"template-id"' in debut and '"matched-at"' in texte:
        return "Nuclei"
    if '"lighthouseVersion"' in texte:
        return "Lighthouse"
    if '"fuzzer"' in debut and '"domain' in debut:
        return "dnstwist"
    if '"dmarc"' in texte and '"spf"' in texte:
        return "checkdmarc"
    if "unlighthouse" in texte.lower():
        return "Unlighthouse"
    return ""


def actif(outil):
    """True si l'outil scanne activement (famille audit ou offensive)."""
    cle = (outil or "").strip().lower()
    fiche = lancer_seul.info(cle)
    return cle in _ACTIFS or bool(fiche and fiche.get("actif"))


# --- SpiderFoot : son export (CSV ou JSON de l'interface) en événements lisibles --------

def _spiderfoot_csv(texte):
    premiere = (texte or "").lstrip("﻿").split("\n", 1)[0]
    return "Type" in premiere and "Data" in premiere and "Module" in premiere


def normaliser(outil, contenu):
    """Remet une sortie dans la forme que son lecteur attend. Aujourd'hui : l'export de
    l'interface SpiderFoot (CSV « Scan Name, Updated, Type, Module, Source, F/P, Data »
    ou JSON « event_type / data ») devient un événement JSON par ligne, comme sa ligne de
    commande, pour que `spiderfoot.evenements` le lise."""
    if (outil or "").lower() != "spiderfoot":
        return contenu
    texte = (contenu or "").lstrip("﻿")
    evenements = []
    if _spiderfoot_csv(texte):
        for ligne in csv.DictReader(io.StringIO(texte)):
            if ligne.get("Type") and ligne.get("Data") is not None:
                if (ligne.get("F/P") or "0").strip() not in ("0", ""):
                    continue                    # marqué « faux positif » dans SpiderFoot
                evenements.append({"type": ligne["Type"], "data": ligne["Data"],
                                   "module": ligne.get("Module", ""),
                                   "source": ligne.get("Source", "")})
    elif '"event_type"' in texte[:5000]:
        try:
            donnees = json.loads(texte)
        except ValueError:
            return contenu
        for e in donnees if isinstance(donnees, list) else []:
            if isinstance(e, dict) and e.get("event_type") and not e.get("false_positive"):
                evenements.append({"type": e["event_type"], "data": e.get("data", ""),
                                   "module": e.get("module", ""),
                                   "source": e.get("source_data", "")})
    if not evenements:
        return contenu
    return "[\n" + ",\n".join(json.dumps(e, ensure_ascii=False) for e in evenements) + "\n]"


# --- Ajouter, lister, retirer -----------------------------------------------------------

def _image(donnee):
    """« data:image/png;base64,… » -> (type, base64). Lève CollecteImpossible."""
    trouve = re.fullmatch(r"data:(image/[a-z+.-]+);base64,([A-Za-z0-9+/=\s]+)",
                          (donnee or "").strip(), re.S)
    if not trouve or trouve.group(1) not in TYPES_IMAGE:
        raise CollecteImpossible("Cette image n'est pas lisible. Colle une capture PNG ou "
                                 "JPEG (ou choisis le fichier).")
    brut = re.sub(r"\s+", "", trouve.group(2))
    try:
        octets = base64.b64decode(brut, validate=True)
    except (binascii.Error, ValueError):
        raise CollecteImpossible("Cette image est abîmée : reprends la capture.")
    if len(octets) > MAX_IMAGE:
        raise CollecteImpossible("Cette capture est trop lourde (plus de 8 Mo) : recadre-la.")
    return trouve.group(1), brut


def ajouter(dossier, cible, outil="", titre="", contenu="", image=""):
    """Garde un bloc collé. Renvoie le bloc tel qu'il est rangé (dict).
    Lève CollecteImpossible avec une phrase en français."""
    cible = (cible or "").strip()
    if not cible:
        raise CollecteImpossible("Indique d'abord la cible (exemple : pavillon-noir.tech).")
    contenu = (contenu or "").replace("\r\n", "\n")
    if len(contenu) > MAX_TEXTE:
        raise CollecteImpossible("Ce texte est trop long (plus de 10 millions de "
                                 "caractères). Colle-le en plusieurs blocs.")
    type_image, image_b64 = ("", "")
    if image:
        type_image, image_b64 = _image(image)
    if not contenu.strip() and not image_b64:
        raise CollecteImpossible("Le bloc est vide : colle la sortie de l'outil, choisis "
                                 "un fichier ou colle une capture d'écran.")
    outil = nom_propre(outil)
    if not outil or outil == "Autre":
        outil = deviner(contenu) or outil or ("Capture" if image_b64 else "Autre")
    contenu = normaliser(outil, contenu)
    titre = re.sub(r"\s+", " ", (titre or "").strip())[:MAX_TITRE] or f"Sortie de {outil}"
    garde = GARDE_ACTIF if actif(outil) else "passif"
    chemin = bilan.enregistrer(dossier, outil, cible, contenu, depuis=DEPUIS, garde=garde,
                               en_plus={"titre": titre, "ordre": time.time_ns(),
                                        "type_image": type_image,
                                        "image_base64": image_b64})
    with open(chemin, encoding="utf-8") as fichier:
        bloc = json.load(fichier)
    bloc["id"] = f"{os.path.basename(os.path.dirname(chemin))}/{os.path.basename(chemin)}"
    return bloc


def blocs(dossier, cible):
    """Les blocs collés pour une cible (et ses sous-domaines), du plus ancien au plus
    récent : l'ordre où Anass les a ajoutés."""
    return sorted((l for l in bilan.lancements(dossier, cible) if l.get("depuis") == DEPUIS),
                  key=lambda l: (l.get("quand", ""), l.get("ordre", 0), l["id"]))


def cibles(dossier):
    """[(cible, nombre de blocs)] des cibles qui ont une collecte en cours."""
    sortie = []
    for nom, _, _ in bilan.cibles(dossier):
        rep = os.path.join(dossier, nom)
        n = 0
        for fichier in os.listdir(rep):
            if fichier.endswith(".json"):
                try:
                    with open(os.path.join(rep, fichier), encoding="utf-8") as f:
                        n += json.load(f).get("depuis") == DEPUIS
                except (OSError, ValueError):
                    continue
        if n:
            sortie.append((nom, n))
    return sortie


_ID = re.compile(r"[a-z0-9@._-]{1,120}/[0-9]{8}-[0-9]{6}_[a-z0-9@._-]{1,80}\.json")


def retirer(dossier, ident):
    """Retire un bloc collé (jamais un autre lancement). Renvoie son titre."""
    if not _ID.fullmatch(ident or "") or ".." in ident:
        raise CollecteImpossible("Ce bloc est introuvable.")
    chemin = os.path.join(dossier, *ident.split("/"))
    try:
        with open(chemin, encoding="utf-8") as fichier:
            bloc = json.load(fichier)
    except (OSError, ValueError):
        raise CollecteImpossible("Ce bloc est introuvable (déjà retiré ?).")
    if bloc.get("depuis") != DEPUIS:
        raise CollecteImpossible("Seuls les blocs collés à la main se retirent ici.")
    os.remove(chemin)
    return bloc.get("titre") or bloc.get("outil") or "bloc"


# --- Ce que dit chaque bloc, en français -----------------------------------------------

_IP = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_ELEVE = re.compile(r"\b(critical|critique|high|élevée?|severe)\b", re.I)
_MOYEN = re.compile(r"\b(medium|moyenne?|moderate)\b", re.I)


def _pluriel(n, mot, pluriel=None):
    return f"{n} {mot if n == 1 else (pluriel or mot + 's')}"


def _liste(valeurs, maximum=6):
    valeurs = list(valeurs)
    return ", ".join(valeurs[:maximum]) + (" …" if len(valeurs) > maximum else "")


def resume_simple(outil, contenu, cible=""):
    """Le résumé d'une sortie que Vigie ne sait pas lire : ce qu'on y repère sans la
    comprendre (jamais une ligne recopiée telle quelle, sauf des noms et des adresses)."""
    texte = lancer_seul.outils.sans_couleurs(contenu or "")
    lignes = [l for l in texte.splitlines() if l.strip()]
    if not lignes:
        return "Le bloc est vide."
    trouve = bilan.trouvailles({"outil": outil, "sortie": texte}, cible)
    sous_domaines = sorted({t[1] for t in trouve if t[0] == "sous-domaine"})
    pages = sorted({t[1] for t in trouve if t[0] == "page"})
    cves = [t[1].upper() for t in trouve if t[1].startswith("cve-")]
    ips = []
    for ip in _IP.findall(texte):
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if ip not in ips:
            ips.append(ip)
    eleves = sum(1 for l in lignes if _ELEVE.search(l))
    moyens = sum(1 for l in lignes if _MOYEN.search(l))
    forme = "texte"
    debut = texte.lstrip()[:1]
    if debut in "[{":
        try:
            json.loads(texte)
            forme = "données JSON"
        except ValueError:
            pass
    l1 = (f"Vigie ne lit pas encore {outil} en détail : voici ce qu'il repère dans ce "
          f"{forme} de {_pluriel(len(lignes), 'ligne')}.")
    if eleves:
        l2 = (f"{_pluriel(eleves, 'ligne parle', 'lignes parlent')} d'un niveau élevé "
              "(« critical » ou « high ») : à lire en priorité à la relecture.")
    elif cves:
        l2 = "Des failles connues sont citées : à vérifier à la relecture."
    elif moyens:
        l2 = (f"{_pluriel(moyens, 'ligne parle', 'lignes parlent')} d'un niveau moyen : "
              "rien de grave repéré, à relire quand même.")
    else:
        l2 = "Rien d'alarmant repéré automatiquement ; relis le détail avant d'envoyer."
    puces = []
    if cves:
        puces.append(f"Failles connues citées : {_liste(cves)}.")
    if sous_domaines:
        puces.append(f"{_pluriel(len(sous_domaines), 'sous-domaine')} : "
                     f"{_liste(sous_domaines)}.")
    if pages:
        puces.append(f"{_pluriel(len(pages), 'page')} du site citée"
                     f"{'s' if len(pages) > 1 else ''}.")
    if ips:
        puces.append(f"{_pluriel(len(ips), 'adresse IP', 'adresses IP')} : {_liste(ips)}.")
    return "\n".join([l1, l2] + ["• " + p for p in puces])


def _resume_zap(contenu, cible):
    try:
        trouve = list(bilan.lire_zap(contenu, cible))
    except Exception:  # noqa: BLE001 — un ZAP illisible se dit, il ne casse rien
        return ("Ce bloc ne ressemble pas à un rapport ZAP lisible.\nDans ZAP : menu "
                "« Rapport » → « Générer un rapport », modèle « Traditional JSON Report », "
                "puis colle ou choisis ce fichier.")
    alertes = [t for t in trouve if t[0] == "faille"]
    if not alertes:
        return "ZAP n'a relevé aucune alerte sur ce site.\nRien à faire sur ce point."
    graves = [t for t in alertes if t[2] in (CRITIQUE, IMPORTANT)]
    l1 = f"ZAP a relevé {_pluriel(len(alertes), 'alerte')}" + (
        f", dont {len(graves)} à corriger." if graves else ", toutes pour information.")
    l2 = ("Il y a des protections à ajouter sur le site." if graves
          else "Rien de grave : ce sont des réglages à améliorer.")
    marque = {CRITIQUE: "Grave", IMPORTANT: "Important", INFO: "À savoir", OK: "Correct"}
    puces = [f"{marque[t[2]]} : {t[3]}" for t in sorted(
        alertes, key=lambda t: {CRITIQUE: 0, IMPORTANT: 1, INFO: 2, OK: 3}[t[2]])]
    cles = sorted({t[1] for t in alertes if t[2] in (CRITIQUE, IMPORTANT)
                   and ":" not in t[1]})
    texte = "\n".join([l1, l2] + ["• " + p for p in puces[:lectures.MAX_PUCES]])
    if len(puces) > lectures.MAX_PUCES:
        texte += f"\n… et {len(puces) - lectures.MAX_PUCES} autres (détail technique)."
    risques = lectures.ce_qui_peut_se_passer(cles)
    if risques:
        texte += "\n" + lectures.TITRE_RISQUES + "\n" + "\n".join("! " + r for r in risques)
    return texte


def resumer(bloc, cible=""):
    """Ce que veut dire un bloc, en français (format de lectures.py : 2 lignes + puces)."""
    outil = bloc.get("outil") or "Autre"
    cle = outil.lower()
    contenu = bloc.get("sortie") or ""
    cible = bilan.cle_cible(cible or bloc.get("cible", ""))
    if bloc.get("image_base64") and not contenu.strip():
        return ("Capture d'écran gardée telle quelle.\nElle est jointe au rapport technique, "
                "avec son titre : Vigie ne lit pas le texte d'une image.")
    if cle in ("zap", "owasp zap"):
        return _resume_zap(contenu, cible)
    if cle == "spiderfoot" and spiderfoot.evenements(contenu):
        return spiderfoot.resumer(contenu, "", cible)
    if cle in lectures.LECTURES and lectures.comprend(outil, contenu, cible):
        return lectures.resumer(outil, contenu, cible)
    if cle in bilan.LECTEURS:
        trouve = bilan.trouvailles(bloc, cible)
        if trouve:
            par_genre = {}
            for t in trouve:
                par_genre.setdefault(t[0], set()).add(t[1])
            return (f"{outil} : {_pluriel(len(trouve), 'élément lu', 'éléments lus')}."
                    "\nIls sont réunis dans le rapport, sans doublon avec les autres outils.\n"
                    + "\n".join(f"• {bilan.GENRES[g]} : {len(v)}"
                                for g, v in par_genre.items()))
    return resume_simple(outil, contenu, cible)


# --- Le rapport -------------------------------------------------------------------------

def _lecture(bloc, cible):
    """(ligne 1, ligne 2, [clés]) de la lecture d'un outil de lectures.py, ou None."""
    lecture = lectures.LECTURES.get((bloc.get("outil") or "").lower())
    if not lecture or not (bloc.get("sortie") or "").strip():
        return None
    try:
        resultat = lecture(bloc["sortie"], cible)
    except Exception:  # noqa: BLE001
        return None
    if not resultat:
        return None
    l1, l2, _, cles = (list(resultat) + [[], []])[:4]
    return l1, l2, cles or []


def constats_lectures(liste, cible):
    """Les problèmes vus par les lectures de lectures.py (checkdmarc, SSLyze, Lighthouse,
    httpx…) pour les outils que le bilan ne lit pas : un constat par clé de
    Conséquences, pour que le rapport ait l'onglet « Conséquences » et la note."""
    sortie = []
    for bloc in liste:
        outil = bloc.get("outil") or "?"
        if outil.lower() in bilan.LECTEURS:
            continue                            # déjà lu (et recoupé) par le bilan
        lu = _lecture(bloc, cible)
        if not lu:
            continue
        l1, l2, cles = lu
        for cle in cles:
            cle, titre = cle if isinstance(cle, tuple) else (cle, "")
            info = cle in _CLES_INFO
            sortie.append(Constat(
                bloc="Exposition", niveau=INFO if info else IMPORTANT,
                titre=l1 if not titre or info else f"{titre} : {l1}",
                explication=f"{l2} Vu par : {outil}." + (
                    "" if info else " Un seul outil l'a vu : à confirmer à la relecture."),
                cle=cle, sources=[outil], hors_note=info))
    return sortie


def annexe(liste, cible):
    """Ce qui part en annexe du rapport technique : chaque bloc, sa lecture, sa capture."""
    return [{"titre": b.get("titre") or b.get("outil") or "Bloc", "outil": b.get("outil", ""),
             "quand": b.get("quand", ""), "resume": resumer(b, cible),
             "type_image": b.get("type_image", ""), "image_base64": b.get("image_base64", "")}
            for b in liste]


def faire_rapport(dossier, cible, sortie="rapports", avec_vigie=False, societe="", pdf=True):
    """Écrit le rapport de la collecte. Renvoie {"nom", "pdf": [noms], "pdf_raison"}.
    `avec_vigie` : ajouter aussi les outils lancés par Vigie sur cette cible."""
    from . import rapport
    cible_cle = bilan.cle_cible(cible)
    liste = blocs(dossier, cible)
    if not liste:
        raise CollecteImpossible("Ajoute au moins un bloc avant de faire le rapport.")
    lances = bilan.lancements(dossier, cible) if avec_vigie else liste
    regroupe = bilan.regrouper(lances, cible_cle)
    tous = bilan.constats(regroupe) + constats_lectures(lances, cible_cle)
    date = datetime.date.today().isoformat()
    autorisation = None
    if regroupe["actifs"]:
        autorisation = {"bilan": "Résultats d'outils actifs : " + " ; ".join(regroupe["actifs"]),
                        "signee": any("autorisation signée" in g for g in regroupe["actifs"])}
    brut = {"bilan": {"outils": regroupe["outils"], "phrases": regroupe["phrases"]},
            "collecte": {"blocs": annexe(liste, cible_cle)}}
    resultat = rapport.construire(societe or cible_cle, cible_cle, date, tous, brut, [],
                                  autorisation)
    nom = re.sub(r"[^a-z0-9_-]", "_", cible_cle) + f"_collecte_{date}"
    chemins = rapport.ecrire(resultat, os.path.join(sortie, nom))
    fait = {"nom": nom, "pdf": [], "pdf_raison": ""}
    if pdf:
        from . import pdf as export_pdf
        try:
            fait["pdf"] = sorted(export_pdf.ecrire_pdf(chemins))
        except export_pdf.PasDeNavigateur as raison:
            fait["pdf_raison"] = str(raison)
        except Exception:  # noqa: BLE001 — le PDF est un plus, jamais un blocage
            fait["pdf_raison"] = ("Le PDF n'a pas pu être fabriqué. Ouvre le rapport et fais "
                                  "Ctrl+P puis « Enregistrer au format PDF ».")
    return fait
