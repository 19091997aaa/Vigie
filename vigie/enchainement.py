"""Enchaîner les outils d'un combo : la sortie d'une étape devient l'entrée de la suivante.

Demande d'Anass (07/12/2026), combo « Énumération réseau » :
  1. Subfinder trouve les sous-domaines (sources publiques, passif) ;
  2. Naabu cherche les portes ouvertes sur le domaine ET ces sous-domaines ;
  3. Nmap détaille seulement les portes que Naabu a trouvées (quel logiciel, quelle
     version) : beaucoup plus rapide que ses 1 000 portes habituelles ;
  4. Nuclei cherche les failles connues sur les services trouvés (sites web en
     http/https, autres services par leur porte).

Garde-fous :
- Chaque sous-domaine passé à un outil actif est vérifié UN PAR UN comme une propre
  cible (mes_cibles.raison_refus via la fonction `propre`) : un sous-domaine qui pointe
  ailleurs (hébergeur, autre service) est écarté, avec la raison. Le domaine du combo,
  lui, a déjà été vérifié avant le lancement.
- Si une étape n'a rien donné (outil pas installé, en panne), la suivante ne s'arrête
  pas : elle repart de ce qu'on a (les noms vérifiés, ses portes habituelles).
- Un nombre maximum de machines et de services, pour que le combo finisse en temps
  raisonnable sur une petite machine.

Ce module ne lance rien : il lit des sorties et prépare des listes. Le lancement reste
lancer_seul.lancer (mêmes garde-fous qu'un outil lancé seul).
"""
import json
import re

from . import combos

# Les deux modes du combo « Énumération réseau » (demande d'Anass, 07/12/2026). Le mode se
# choisit sur la carte du combo ; il change la ligne de Naabu, Nmap et Nuclei seulement.
#   rapide  : les 1 000 portes les plus courantes ; Nmap identifie le logiciel et sa
#             version derrière chaque porte trouvée (-sV, intensité normale).
#   complet : les 65 535 portes ; Nmap essaie TOUTES ses sondes de version et lance ses
#             scripts de détection « sûrs » (catégories default ET safe : pas d'attaque,
#             pas de mot de passe essayé) ; Nuclei remonte aussi les failles faibles.
MODES = combos.MODES_RESEAU
MODE_PAR_DEFAUT = "rapide"

# Combo « Secrets exposés » (07/12/2026) : Nuclei seulement avec ses modèles
# « exposures » (fichiers de configuration, sauvegardes, journaux, clés et jetons laissés
# en ligne), toutes gravités : un .env lisible est « high », une clé d'API dans une page
# est souvent « info » mais compte quand même.
NUCLEI_EXPOSITIONS = "http/exposures/"

# Temps maximum par outil et par réglage (au-delà, l'outil est arrêté et ce qu'il a déjà
# trouvé est gardé). Sans entrée : celui de sa fiche.
DELAIS = {
    ("naabu", "rapide"): 15 * 60, ("naabu", "complet"): 60 * 60,
    ("nmap", "rapide"): 25 * 60, ("nmap", "complet"): 90 * 60,
    ("nuclei", "rapide"): 40 * 60, ("nuclei", "complet"): 90 * 60,
    ("nuclei", "secrets"): 20 * 60,
}

# Au-delà, l'enchaînement serait trop long : on garde les premiers (domaine d'abord).
MAX_HOTES = 15
MAX_SERVICES = 20

# Portes où un site web répond le plus souvent, et celles où il est chiffré.
PORTS_WEB = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 3000, 5000, 9443}
PORTS_HTTPS = {443, 8443, 9443}

# Les genres d'entrée qu'une étape peut recevoir (deuxième élément d'une étape de combo).
CHAINES = combos.CHAINES


def _jsonl(texte):
    for ligne in (texte or "").splitlines():
        ligne = ligne.strip()
        if ligne.startswith("{"):
            try:
                yield json.loads(ligne)
            except ValueError:
                continue


def hotes(domaine, sortie_subfinder):
    """Le domaine puis ses sous-domaines trouvés par Subfinder, sans doublon, triés."""
    domaine = (domaine or "").lower().strip(".")
    trouves = combos.sous_domaines(domaine, sortie_subfinder or "")
    trouves.discard(domaine)
    return [domaine] + sorted(trouves, key=lambda n: (n.count("."), n))


def portes_naabu(sortie):
    """{machine : {portes ouvertes}} d'après la sortie JSON de Naabu (une ligne par porte)."""
    vues = {}
    for enr in _jsonl(sortie):
        port = enr.get("port")
        if isinstance(port, dict):          # certaines versions : {"port": {"Port": 443}}
            port = port.get("Port") or port.get("port")
        if not isinstance(port, int):
            continue
        qui = (enr.get("host") or enr.get("ip") or "").lower().strip(".")
        if qui:
            vues.setdefault(qui, set()).add(port)
    return vues


_HOTE_XML = re.compile(r"<host\b.*?</host>", re.S)


def services_nmap(sortie):
    """[(machine, porte, service)] pour chaque porte ouverte vue par Nmap (sortie XML)."""
    if "<nmaprun" not in (sortie or ""):
        return []
    import xml.etree.ElementTree as ET
    vus = []
    for bloc in _HOTE_XML.findall(sortie):
        try:
            # Sortie de Nmap lancé par Vigie sur la machine ; ElementTree ne charge pas
            # les entités externes (Python 3.7.1+).
            hote = ET.fromstring(bloc)  # nosemgrep
        except ET.ParseError:
            continue
        etat = hote.find("status")
        if etat is not None and etat.get("state") != "up":
            continue
        nom = next((h.get("name") for h in hote.iter("hostname")), "") or next(
            (a.get("addr") for a in hote.iter("address") if a.get("addrtype") == "ipv4"), "")
        for port in hote.iter("port"):
            if port.find("state") is None or port.find("state").get("state") != "open":
                continue
            service = port.find("service")
            vus.append((nom.lower(), int(port.get("portid")),
                        (service.get("name", "") if service is not None else "").lower()))
    return vus


def _est_web(port, service=""):
    return port in PORTS_WEB or service.startswith("http") or service in ("ssl/http",
                                                                         "https-alt")


def _chiffre(port, service=""):
    return port in PORTS_HTTPS or "https" in service or service.startswith("ssl")


def adresse_service(hote, port, service=""):
    """Ce qu'on donne à Nuclei pour un service : une adresse web (http/https) pour un
    site, « machine:porte » pour un autre service (ses tests réseau)."""
    if _est_web(port, service):
        schema = "https" if _chiffre(port, service) else "http"
        par_defaut = 443 if schema == "https" else 80
        return f"{schema}://{hote}" + ("" if port == par_defaut else f":{port}")
    return f"{hote}:{port}"


def cibles_nuclei(services):
    """Les adresses à donner à Nuclei, sans doublon, sites web d'abord."""
    web, autres = [], []
    for hote, port, service in services:
        (web if _est_web(port, service) else autres).append(adresse_service(hote, port,
                                                                            service))
    return list(dict.fromkeys(web + autres))


def filtrer_propres(nom, liste, propre, domaine):
    """Garde les machines sur lesquelles l'outil actif `nom` a le droit de partir.

    `propre(nom, machine)` lève lancer_seul.Refus si la machine n'est pas une propre
    cible. Le domaine du combo est déjà vérifié. Renvoie (gardées, [(machine, raison)])."""
    from . import lancer_seul
    gardes, ecartes = [], []
    for machine in liste:
        if machine == domaine:
            gardes.append(machine)
            continue
        try:
            propre(nom, machine)
            gardes.append(machine)
        except lancer_seul.Refus as erreur:
            ecartes.append((machine, str(erreur)))
    return gardes, ecartes


def reglage_connu(nom, reglage):
    """Vrai si `reglage` (rapide, complet, secrets) change la ligne de cet outil."""
    return ((nom or "").strip().lower(), reglage) in DELAIS


def delai(nom, reglage):
    """Le temps maximum (secondes) d'un outil pour ce réglage, ou None (celui de sa fiche)."""
    return DELAIS.get(((nom or "").strip().lower(), reglage))


def portes_nmap(mode):
    """Ce que Nmap teste quand il ne reçoit pas de portes de Naabu, en français."""
    return ("toutes ses portes (65 535)" if mode == "complet"
            else "ses 1 000 portes habituelles")


def _remplacer_valeur(args, option, valeur):
    if option in args and args.index(option) + 1 < len(args):
        i = args.index(option)
        return args[:i + 1] + [valeur] + args[i + 2:]
    return args + [option, valeur]


def regler(nom, args, reglage):
    """La ligne d'un outil ajustée au réglage du combo (voir MODES et DELAIS)."""
    nom = (nom or "").strip().lower()
    args = list(args)
    if not reglage_connu(nom, reglage):
        return args
    if nom == "naabu" and reglage == "complet":
        if "-top-ports" in args:
            i = args.index("-top-ports")
            args[i:i + 2] = ["-p", "-"]
        args = _remplacer_valeur(args, "-rate", "500")
    elif nom == "nmap":
        # Services + versions : -sV à son intensité normale (plus « --version-light »,
        # qui ne tentait que les sondes les plus probables).
        args = [a for a in args if a != "--version-light"]
        if "-sV" not in args:
            args.insert(0, "-sV")
        if reglage == "complet":
            if "--top-ports" in args:              # pas de portes reçues de Naabu
                i = args.index("--top-ports")
                args[i:i + 2] = ["-p-"]
            i = args.index("-sV") + 1
            args[i:i] = ["--version-all", "--script", "default and safe"]
    elif nom == "nuclei":
        if reglage == "complet":
            args = _remplacer_valeur(args, "-severity", "low,medium,high,critical")
        elif reglage == "secrets":
            args = _remplacer_valeur(args, "-severity", "info,low,medium,high,critical")
            if "-t" not in args:
                args += ["-t", NUCLEI_EXPOSITIONS]
    return args


def entree(quoi, nom, domaine, precedentes, propre, mode=MODE_PAR_DEFAUT):
    """L'entrée d'une étape enchaînée, d'après les sorties des étapes précédentes.

    `precedentes` : {nom d'outil en minuscules : sortie} des outils qui ont RÉUSSI, plus
    « _hotes » = les machines vérifiées par l'étape d'avant. Renvoie un dict :
      {"cibles": [...] ou [] (= la cible du combo), "ports": [...] ou [],
       "ecartes": [(machine, raison)], "phrase": ce que l'étape reçoit, en français,
       "saute": raison si l'étape n'a rien à faire, sinon ""}.
    """
    res = {"cibles": [], "ports": [], "ecartes": [], "phrase": "", "saute": ""}
    if quoi == "sous_domaines":
        if "subfinder" in precedentes:
            liste = hotes(domaine, precedentes["subfinder"])
            source = "Subfinder"
        else:
            liste, source = [domaine], ""
        gardes, ecartes = filtrer_propres(nom, liste, propre, domaine)
        res["ecartes"] = ecartes
        res["cibles"] = gardes[:MAX_HOTES]
        res["phrase"] = _phrase_machines(res["cibles"], ecartes, len(gardes), source)
        return res
    if quoi == "portes_ouvertes":
        verifies = precedentes.get("_hotes") or [domaine]
        if "naabu" in precedentes:
            # Naabu n'a reçu que des machines vérifiées : tout ce qu'il a vu en fait
            # partie (il répond parfois par l'adresse IP au lieu du nom).
            vues = portes_naabu(precedentes["naabu"])
            if not vues:
                # Jamais « rien d'ouvert » sur l'avis d'un seul outil : Nmap vérifie.
                res["cibles"] = verifies
                res["phrase"] = ("Naabu n'a vu aucune porte ouverte : Nmap vérifie quand "
                                 f"même avec {portes_nmap(mode)} sur "
                                 f"{_machines(verifies)}.")
                return res
            res["cibles"] = sorted(vues, key=lambda h: (h not in verifies,
                                                         verifies.index(h) if h in verifies
                                                         else 0, h))
            res["ports"] = sorted(set().union(*vues.values()))
            res["phrase"] = (f"Reçoit de Naabu {len(res['ports'])} porte"
                             f"{'s' if len(res['ports']) > 1 else ''} ouverte"
                             f"{'s' if len(res['ports']) > 1 else ''} ("
                             + ", ".join(map(str, res["ports"][:15]))
                             + (" …" if len(res["ports"]) > 15 else "")
                             + f") sur {_machines(res['cibles'])} : il dit quel logiciel, "
                             "et quelle version, répond derrière chacune.")
        else:
            res["cibles"] = verifies
            res["phrase"] = (f"Naabu n'a rien donné : Nmap teste lui-même "
                             f"{portes_nmap(mode)} sur {_machines(verifies)}.")
        return res
    if quoi == "services":
        verifies = precedentes.get("_hotes") or [domaine]
        naabu = portes_naabu(precedentes.get("naabu", ""))
        if "<nmaprun" in precedentes.get("nmap", ""):
            services = services_nmap(precedentes["nmap"])
            source = "Nmap"
        elif naabu:
            # Seulement si Naabu a VU des portes : « rien » d'un seul outil ne suffit pas.
            services = [(h, p, "") for h, ps in naabu.items() for p in sorted(ps)]
            source = "Naabu"
        else:
            services, source = None, ""
        if services is None:
            res["cibles"] = verifies
            res["phrase"] = (f"Ni Naabu ni Nmap n'ont donné de porte ouverte lisible : "
                             f"Nuclei teste directement {_machines(verifies)}.")
            return res
        if not services:
            res["saute"] = (f"{source} n'a trouvé aucune porte ouverte : Nuclei n'a rien à "
                            "tester.")
            return res
        cibles = cibles_nuclei(services)
        res["cibles"] = cibles[:MAX_SERVICES]
        web = sum(1 for c in res["cibles"] if "://" in c)
        res["phrase"] = (f"Reçoit de {source} {len(res['cibles'])} service"
                         f"{'s' if len(res['cibles']) > 1 else ''} à tester (dont {web} "
                         f"site{'s' if web > 1 else ''} web)"
                         + (f", les {MAX_SERVICES} premiers sur {len(cibles)}"
                            if len(cibles) > MAX_SERVICES else "") + ".")
        return res
    return res


def _machines(liste):
    if len(liste) == 1:
        return liste[0]
    return f"{len(liste)} machines (" + ", ".join(liste[:5]) + (" …" if len(liste) > 5
                                                                else "") + ")"


def _phrase_machines(cibles, ecartes, total, source):
    if not source:
        phrase = f"Subfinder n'a rien donné : seul {cibles[0]} est testé."
    elif len(cibles) == 1 and not ecartes:
        phrase = f"Subfinder n'a trouvé aucun sous-domaine : seul {cibles[0]} est testé."
    else:
        phrase = f"Reçoit de Subfinder {_machines(cibles)}."
        if total > len(cibles):
            phrase += f" Limité aux {MAX_HOTES} premières sur {total}."
    if ecartes:
        phrase += (f" {len(ecartes)} écarté{'s' if len(ecartes) > 1 else ''} : "
                   + ", ".join(m for m, _ in ecartes[:5]) + (" …" if len(ecartes) > 5
                                                             else "")
                   + " (ils pointent ailleurs que chez toi, ce ne sont pas tes cibles).")
    return phrase


# Les options qui précèdent la cible (Naabu « -host », Nuclei « -u ») : répétées.
_OPTIONS_CIBLE = {"-u", "-host", "-target", "-h", "-d"}


def arguments(nom, args, cible, cibles=None, ports=None, reglage=None):
    """Les arguments d'un outil avec plusieurs cibles et/ou des portes précises.

    `args` : la ligne habituelle construite pour `cible`. Une option suivie de la cible
    (« -u cible », « -host cible ») est répétée pour chaque cible ; une cible seule à sa
    place (Nmap) est remplacée par toutes. `ports` remplace « --top-ports N » par
    « -p a,b,c » (Nmap) ou « -top-ports N » par « -p a,b,c » (Naabu). `reglage`
    (rapide, complet, secrets) ajuste ensuite la ligne (regler)."""
    sortie = []
    i = 0
    while i < len(args):
        a = args[i]
        if ports and a in ("--top-ports", "-top-ports") and i + 1 < len(args):
            sortie += ["-p", ",".join(map(str, ports))]
            i += 2
            continue
        if cibles and a == cible:
            if sortie and sortie[-1] in _OPTIONS_CIBLE:
                option = sortie.pop()
                for c in cibles:
                    sortie += [option, c]
            else:
                sortie += list(cibles)
            i += 1
            continue
        sortie.append(a)
        i += 1
    return regler(nom, sortie, reglage) if reglage else sortie
