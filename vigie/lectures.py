"""La lecture simple, en français, du résultat d'un outil lancé seul.

Demande d'Anass (30/11/2026) : « checkdmarc me sort des lignes de code », « dnstwist me
dit DNS-A, DNS-AAAA, DNS-MX » : il faut savoir en DEUX LIGNES ce qu'il y a ou pas, et
ce que ça veut dire. La sortie brute reste dans « Détail technique », en dessous.

Forme d'une lecture (texte) :
    1re ligne : ce que l'outil a trouvé (ou pas), en clair.
    2e ligne  : ce que ça veut dire pour l'entreprise.
    puis, au besoin, quelques puces « • … » (au plus 8) : les éléments principaux.

Une lecture ne recopie jamais une ligne brute de l'outil. Un outil sans lecture écrite
ici dit qu'il a écrit N lignes, à voir dans le détail technique (jamais du code à
l'écran). Règles reprises du diagnostic : ExifTool, Exiv2 et theHarvester COMPTENT les
noms et adresses, ils ne les listent jamais.

Brancher un nouvel outil : écrire une fonction `_mon_outil(sortie, cible)` qui renvoie
(ligne 1, ligne 2, [puces]) et l'ajouter à LECTURES ; et une phrase dans RIEN pour
le cas où il ne trouve rien.
"""
import json
import re
import tempfile
import os

from .modeles import CRITIQUE, IMPORTANT, INFO, OK

MAX_PUCES = 8
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _propre(texte):
    return _ANSI.sub("", texte or "")


def _lignes(texte):
    return [l.strip() for l in _propre(texte).splitlines() if l.strip()]


def _pluriel(n, mot, pluriel=None):
    return f"{n} {mot if n == 1 else (pluriel or mot + 's')}"


def _jsonl(texte):
    for ligne in _propre(texte).splitlines():
        ligne = ligne.strip()
        if ligne.startswith("{"):
            try:
                yield json.loads(ligne)
            except ValueError:
                continue


def _json(texte):
    """Le premier objet ou tableau JSON de la sortie (certains outils écrivent avant)."""
    texte = _propre(texte).strip()
    debuts = sorted(i for i in (texte.find("{"), texte.find("[")) if i >= 0)
    for i in debuts:
        try:
            return json.loads(texte[i:])
        except ValueError:
            try:
                return json.JSONDecoder().raw_decode(texte[i:])[0]
            except ValueError:
                continue
    return None


def _par_fichier(traducteur, texte, suffixe=".txt"):
    """Les traducteurs d'audit_actif et ports lisent un fichier : on leur en donne un."""
    with tempfile.NamedTemporaryFile("w", suffix=suffixe, delete=False,
                                     encoding="utf-8") as tmp:
        tmp.write(texte or "")
    try:
        return traducteur(tmp.name)
    except Exception:
        return []
    finally:
        os.unlink(tmp.name)


def _graves(lignes):
    """lignes [(niveau, texte)] -> (nb critiques, nb importants, nb autres)."""
    c = sum(1 for n, _ in lignes if n == CRITIQUE)
    i = sum(1 for n, _ in lignes if n == IMPORTANT)
    return c, i, len(lignes) - c - i


_MARQUE = {CRITIQUE: "Grave", IMPORTANT: "Important", INFO: "À savoir", OK: "Correct"}


def _puces_niveaux(lignes):
    return [f"{_MARQUE.get(n, 'À savoir')} : {t}" for n, t in lignes if n != OK]


def _verdict_niveaux(lignes, quoi):
    """Les 2 lignes d'une liste de constats traduits (audit_actif, ports)."""
    graves, importants, autres = _graves(lignes)
    problemes = [l for l in lignes if l[0] != OK]
    if not problemes:
        return (f"Aucun problème relevé ({quoi}).",
                "C'est bon signe pour ce point ; le détail est dans « Détail technique ».")
    l1 = f"{_pluriel(len(problemes), 'point relevé', 'points relevés')} ({quoi})"
    if graves or importants:
        l1 += f", dont {graves} grave{'s' if graves > 1 else ''} et " \
              f"{importants} important{'s' if importants > 1 else ''}"
    l1 += "."
    if graves:
        l2 = "Il y a au moins un problème grave : à corriger en priorité."
    elif importants:
        l2 = "Rien de grave, mais des points importants à corriger."
    else:
        l2 = "Rien de grave : ce sont des informations utiles, pas des failles."
    return l1, l2, _puces_niveaux(problemes)


# ---------------------------------------------------------------------------
# E-mails et DNS
_SPF_FIN = {"fail": "refus strict (-all)", "softfail": "refus souple (~all)",
            "neutral": "aucune consigne (?all)", "pass": "tout le monde accepté (+all)"}


# Les erreurs de connexion d'un serveur mail : on n'a pas pu tester, ce n'est pas un défaut
# (la box internet bloque souvent la porte 25 vers l'extérieur).
_MX_INJOIGNABLE = re.compile(r"timed out|refused|reset|aborted|could not connect|"
                             r"dns resolution failed|network is unreachable|no route", re.I)
_MX_CERTIFICAT = re.compile(r"certificate|ssl error|hostname mismatch|self.signed|expired",
                            re.I)


def _tls_serveurs_mail(mx):
    """(chiffrés, non chiffrés, certificat mauvais, injoignables) : noms des serveurs.
    Vide si checkdmarc n'a pas testé (lancé sans --check-mx-tls)."""
    hotes = mx.get("hosts") or []
    alertes = mx.get("warnings") or []
    bons, sans, certif, muets = [], [], [], []
    for hote in hotes:
        nom = (hote.get("hostname") or "").lower()
        if "starttls" not in hote and "tls" not in hote:
            continue
        erreurs = [a for a in alertes if a.lower().startswith(nom + ":")]
        if hote.get("starttls") or (hote.get("tls") and not erreurs):
            bons.append(nom)
        elif any(f"starttls is not supported on {nom}" in a.lower() for a in alertes) \
                and not any(_MX_INJOIGNABLE.search(a) for a in erreurs):
            sans.append(nom)
        elif any(_MX_CERTIFICAT.search(a) for a in erreurs):
            certif.append(nom)
        else:
            muets.append(nom)
    return bons, sans, certif, muets


def _checkdmarc(sortie, cible):
    """checkdmarc : SPF (fin, nombre de recherches), DMARC (consigne, rapports), MTA-STS,
    TLS-RPT, BIMI, DNSSEC, et le chiffrement des serveurs de réception (--check-mx-tls)."""
    donnees = _json(sortie)
    if isinstance(donnees, list):
        donnees = donnees[0] if donnees else None
    if not isinstance(donnees, dict):
        return None
    domaine = donnees.get("domain") or cible
    spf = donnees.get("spf") or {}
    dmarc = donnees.get("dmarc") or {}
    erreur_spf = (spf.get("error") or "").lower()
    trop_long = bool(spf.get("record")) and (
        "too many" in erreur_spf or (spf.get("dns_lookups") or 0) > 10)
    spf_ok = bool(spf.get("record")) and spf.get("valid", True) and not spf.get("error")
    fin = ((spf.get("parsed") or {}).get("all") or "") if spf.get("record") else ""
    politique, rapports = "", True
    if dmarc.get("record") and not dmarc.get("error"):
        tags = dmarc.get("tags") or {}
        p = tags.get("p")
        politique = (p.get("value") if isinstance(p, dict) else p) or ""
        rapports = bool(tags.get("rua"))
    mx = donnees.get("mx") or {}
    hotes = mx.get("hosts") or []
    puces, cles, alertes_puces = [], [], []
    # --- SPF
    if spf_ok:
        puces.append("SPF (liste des serveurs qui ont le droit d'envoyer vos e-mails) : "
                     "présent" + (f", {_SPF_FIN.get(fin, fin)}" if fin else "") + ".")
        if fin == "pass":
            cles.append(("spf_permissif", "SPF trop large (« +all ») : il autorise TOUT LE "
                                          "MONDE à envoyer des e-mails à votre nom"))
        elif fin == "neutral":
            cles.append(("spf_permissif", "SPF sans consigne (« ?all ») : les serveurs non "
                                          "autorisés ne sont pas refusés"))
        n = spf.get("dns_lookups")
        if isinstance(n, int) and n >= 9:
            alertes_puces.append(f"SPF : {n} recherches sur 10 permises, presque au maximum "
                                 "(un service d'envoi de plus et il cassera).")
    elif trop_long:
        puces.append("SPF (liste des serveurs qui ont le droit d'envoyer vos e-mails) : "
                     "présent mais trop long (plus de 10 recherches) : les messageries le "
                     "jugent invalide.")
        cles.append(("spf_trop_long", "SPF trop long (plus de 10 recherches DNS) : les "
                                      "messageries l'ignorent, comme s'il n'existait pas"))
    else:
        puces.append("SPF (liste des serveurs qui ont le droit d'envoyer vos e-mails) : "
                     "absent ou invalide.")
        cles.append("spf")
    # --- DMARC
    if politique:
        sens = {"none": "« none » = on surveille seulement, les faux e-mails passent",
                "quarantine": "« quarantine » = les faux e-mails vont en indésirables",
                "reject": "« reject » = les faux e-mails sont refusés"}.get(
                    politique.lower(), politique)
        puces.append(f"DMARC (la consigne donnée aux messageries) : présent, {sens}.")
        if not rapports:
            cles.append(("dmarc_rapports", "DMARC sans adresse de rapports : personne ne "
                                           "vous prévient si on envoie de faux e-mails à "
                                           "votre nom"))
    else:
        puces.append("DMARC (la consigne donnée aux messageries) : absent.")
    if not politique:
        cles.append(("dmarc", "DMARC absent"))
    elif politique.lower() == "none":
        cles.append(("dmarc", "DMARC en simple surveillance (p=none)"))
    elif politique.lower() == "quarantine":
        cles.append(("dmarc", "DMARC en quarantaine (p=quarantine) : les faux e-mails "
                              "arrivent en indésirables au lieu d'être refusés"))
    # --- Serveurs de réception et leur chiffrement
    bons, sans, certif, muets = _tls_serveurs_mail(mx)
    if hotes:
        if bons and not (sans or certif):
            puces.append("Chiffrement des e-mails reçus (STARTTLS) : en place sur "
                         + (f"les {len(bons)} serveurs" if len(bons) > 1 else "le serveur")
                         + " de réception, certificat valide.")
        if sans:
            cles.append(("starttls_mx", "Le serveur mail " + ", ".join(sans) + " ne chiffre "
                                        "pas les e-mails qu'il reçoit (pas de STARTTLS)"))
        if certif:
            cles.append(("certificat_mail", "Le certificat du serveur mail "
                                            + ", ".join(certif) + " n'est pas valide"))
        if muets and not (bons or sans or certif):
            alertes_puces.append(
                "Chiffrement des e-mails reçus : pas pu le tester depuis cette machine (la "
                "box internet bloque souvent la porte 25 des serveurs mail). À confirmer "
                "depuis un autre réseau.")
        elif muets:
            alertes_puces.append(f"Chiffrement : pas pu tester {', '.join(muets)} (serveur "
                                 "injoignable depuis cette machine).")
    else:
        puces.append("Serveurs qui reçoivent vos e-mails : aucun déclaré (le domaine ne "
                     "reçoit pas d'e-mail).")
    # --- MTA-STS et TLS-RPT (n'ont de sens que si le domaine reçoit des e-mails)
    mta = donnees.get("mta_sts") or {}
    if hotes and "mta_sts" in donnees:
        mode = ((mta.get("policy") or {}).get("mode") or "").lower()
        if mta.get("valid") and mode == "enforce":
            puces.append("MTA-STS (oblige les autres serveurs à vous écrire chiffré) : "
                         "en place, mode strict.")
        elif mta.get("valid") and mode == "testing":
            cles.append(("mta_sts", "MTA-STS en mode test seulement : le chiffrement "
                                    "n'est pas encore exigé"))
        else:
            cles.append(("mta_sts", "MTA-STS absent : rien n'oblige les serveurs qui vous "
                                    "écrivent à chiffrer"))
    tls_rpt = donnees.get("smtp_tls_reporting") or {}
    if hotes and "smtp_tls_reporting" in donnees:
        if tls_rpt.get("valid"):
            puces.append("TLS-RPT (rapports si le chiffrement échoue) : en place.")
        else:
            cles.append(("tls_rpt", "TLS-RPT absent : personne ne vous prévient si la "
                                    "livraison chiffrée de vos e-mails échoue"))
    # --- DNSSEC
    if "dnssec" in donnees:
        if donnees.get("dnssec"):
            puces.append("DNSSEC (signature de l'annuaire DNS) : activé.")
        else:
            cles.append(("dnssec", "DNSSEC non activé : l'annuaire DNS du domaine n'est pas "
                                   "signé"))
    # --- BIMI : facultatif, jamais un problème
    bimi = donnees.get("bimi") or {}
    if bimi.get("valid") and bimi.get("record"):
        puces.append("BIMI (votre logo affiché à côté de vos e-mails) : en place.")
    elif "bimi" in donnees:
        alertes_puces.append("BIMI (votre logo à côté de vos e-mails) : pas en place. "
                             "Facultatif, utile seulement une fois DMARC en « reject ».")
    alertes = len(spf.get("warnings") or []) + len(dmarc.get("warnings") or [])
    if alertes:
        alertes_puces.append(f"{_pluriel(alertes, 'remarque technique', 'remarques techniques')}"
                             " de l'outil (voir le détail technique).")
    puces += alertes_puces
    usurpable = not (spf_ok and fin not in ("pass", "neutral")) or not politique \
        or politique.lower() == "none"
    if not usurpable and politique.lower() == "reject":
        l1 = (f"Les e-mails de {domaine} sont bien protégés contre l'usurpation (SPF et "
              "DMARC en place, faux e-mails refusés).")
        autres = [c for c in cles if (c[0] if isinstance(c, tuple) else c) not in ("spf",)]
        l2 = ("Rien à faire sur ce point." if not autres else
              "Quelques réglages de plus renforceraient encore la messagerie (voir plus bas).")
        return l1, l2, puces, cles
    if not usurpable and politique.lower() == "quarantine":
        return (f"Les e-mails de {domaine} sont protégés en partie : les faux e-mails "
                "finissent en indésirables, mais ne sont pas refusés.",
                "Passer DMARC en « reject » fermerait complètement la porte.", puces, cles)
    manque = []
    if not spf_ok:
        manque.append("SPF" if not trop_long else "un SPF valide")
    elif fin in ("pass", "neutral"):
        manque.append("un SPF qui refuse les inconnus")
    if not politique:
        manque.append("DMARC")
    trou = (" et ".join(manque) + (" manquent" if len(manque) > 1 else " manque")) \
        if manque else "DMARC est en mode « surveillance seulement »"
    return (f"N'importe qui peut envoyer de faux e-mails au nom de {domaine} : {trou}.",
            "Un escroc peut se faire passer pour l'entreprise (fausse facture, faux RIB) : "
            "à corriger dans les réglages DNS.", puces, cles)


def _vigie_mail(sortie, cible):
    """Le contrôle de Vigie (messagerie.py) : signature DKIM et listes noires."""
    donnees = _json(sortie)
    if not isinstance(donnees, dict) or "dkim" not in donnees:
        return None
    domaine = donnees.get("domaine") or cible
    dkim = donnees.get("dkim") or {}
    noires = donnees.get("listes_noires") or {}
    puces, cles, lignes = [], [], []
    actives = [c for c in dkim.get("trouves") or [] if not c.get("revoquee")]
    if dkim.get("erreur"):
        puces.append("DKIM (signature des e-mails) : pas pu vérifier (DNS injoignable).")
    elif actives:
        noms = ", ".join(c["selecteur"] for c in actives)
        puces.append(f"DKIM (signature des e-mails) : présent ({noms}).")
        faibles = [c for c in actives if c.get("bits") and c["bits"] <= 1024]
        if faibles:
            bits = min(c["bits"] for c in faibles)
            cles.append(("dkim_faible", f"Signature DKIM trop courte (clé de {bits} bits, "
                                        "2048 recommandés) : plus facile à contrefaire"))
        lignes.append("vos e-mails sont signés (DKIM)")
    else:
        puces.append(f"DKIM (signature des e-mails) : pas trouvé sous les "
                     f"{dkim.get('essayes', 0)} noms courants. Il peut exister sous un autre "
                     "nom : à confirmer sur l'en-tête d'un vrai e-mail de la société.")
        cles.append(("dkim", "Signature DKIM pas trouvée sous les noms courants (à confirmer "
                             "sur un vrai e-mail)"))
    listes = noires.get("listes") or []
    verifiees = [l for l in listes if l.get("etat") != "inconnu"]
    listees = [l for l in listes if l.get("etat") == "listee"]
    if noires.get("erreur"):
        puces.append("Listes noires de spam : pas pu vérifier (DNS injoignable).")
    elif not (noires.get("serveurs") or {}):
        puces.append("Listes noires de spam : rien à vérifier (aucun serveur mail déclaré).")
    elif not any((noires.get("serveurs") or {}).values()):
        puces.append("Listes noires de spam : pas pu vérifier (adresse des serveurs mail "
                     "introuvable).")
    else:
        for l in listees:
            cles.append(("liste_noire", f"Serveur mail sur la liste noire {l['nom']} "
                                        f"({', '.join(l['listees'])}) : vos e-mails peuvent "
                                        "être refusés ou classés en spam"))
        if verifiees and not listees:
            puces.append(f"Listes noires de spam : serveurs mail propres sur les "
                         f"{len(verifiees)} listes vérifiées "
                         f"({', '.join(l['nom'] for l in verifiees)}).")
            lignes.append("vos serveurs mail ne sont sur aucune liste noire")
        inconnues = [l["nom"] for l in listes if l.get("etat") == "inconnu"]
        if inconnues:
            puces.append(f"Listes noires : pas pu vérifier {', '.join(inconnues)} depuis "
                         "cette machine (la liste refuse ou ne répond pas).")
    if listees:
        l1 = (f"Au moins un serveur mail de {domaine} est sur une liste noire de spam "
              f"({', '.join(l['nom'] for l in listees)}).")
        l2 = ("Vos e-mails peuvent être refusés chez vos clients, et c'est parfois le signe "
              "qu'un compte de messagerie a été piraté pour envoyer du spam.")
    elif lignes:
        l1 = f"Pour {domaine} : " + " et ".join(lignes) + "."
        l2 = ("Rien à faire sur ce point." if not cles else
              "Un point à améliorer, voir plus bas.")
    else:
        l1 = f"Vigie n'a pas pu tout vérifier sur les e-mails de {domaine}."
        l2 = "Le détail est juste en dessous."
    return l1, l2, puces, cles


_FUZZERS = {
    "addition": "lettre ajoutée", "bitsquatting": "lettre voisine (erreur de mémoire)",
    "cyrillic": "lettres d'un autre alphabet qui se ressemblent",
    "homoglyph": "lettres qui se ressemblent (l/1, o/0…)", "hyphenation": "tiret ajouté",
    "insertion": "faute de frappe", "omission": "lettre oubliée",
    "repetition": "lettre doublée", "replacement": "lettre remplacée",
    "subdomain": "point ajouté", "transposition": "lettres inversées",
    "vowel-swap": "voyelle changée", "dictionary": "mot ajouté",
    "tld-swap": "même nom, autre extension", "various": "variante",
    "plural": "pluriel", "addition-tld": "autre extension",
}


def _vrai(valeurs):
    """dnstwist note « !ServFail » ou « !NXDOMAIN » quand il n'y a pas de vraie réponse."""
    return [v for v in (valeurs or []) if isinstance(v, str) and v and not v.startswith("!")]


def _dnstwist(sortie, cible):
    donnees = _json(sortie)
    if not isinstance(donnees, list):
        return None
    imitations = [d for d in donnees if isinstance(d, dict)
                  and d.get("fuzzer") != "*original"
                  and (d.get("domain") or d.get("domain-name") or "").lower() != cible]
    if not imitations:
        return (f"Aucun domaine ressemblant à {cible} n'est enregistré.",
                "Personne ne semble imiter votre nom de domaine pour l'instant.", [])
    site = [d for d in imitations if _vrai(d.get("dns_a")) or _vrai(d.get("dns_aaaa"))]
    mail = [d for d in imitations if _vrai(d.get("dns_mx"))]
    l1 = (f"{_pluriel(len(imitations), 'domaine')} qui {'ressemblent' if len(imitations) > 1 else 'ressemble'} "
          f"à {cible} {'sont déjà enregistrés' if len(imitations) > 1 else 'est déjà enregistré'} "
          f"par quelqu'un : {len(site)} avec un site actif, {len(mail)} qui "
          f"{'peuvent' if len(mail) > 1 else 'peut'} envoyer ou recevoir des e-mails.")
    if mail:
        l2 = ("Ceux qui ont un serveur mail sont les plus à surveiller : ils peuvent "
              "servir à envoyer de faux e-mails (hameçonnage) qui ont l'air de venir de vous.")
    elif site:
        l2 = ("Ils ont un site mais pas de serveur mail : à surveiller (faux site possible), "
              "pas de faux e-mails possibles pour l'instant.")
    else:
        l2 = ("Ils sont réservés mais ne servent à rien pour l'instant (ni site, ni e-mail) : "
              "simple veille à garder.")

    def poids(d):
        return (bool(_vrai(d.get("dns_mx"))), bool(_vrai(d.get("dns_a")) or
                                                    _vrai(d.get("dns_aaaa"))))
    puces = []
    for d in sorted(imitations, key=poids, reverse=True):
        nom = (d.get("domain") or d.get("domain-name") or "").lower()
        quoi = []
        if _vrai(d.get("dns_a")) or _vrai(d.get("dns_aaaa")):
            quoi.append("site actif")
        if _vrai(d.get("dns_mx")):
            quoi.append("e-mails possibles")
        if not quoi:
            quoi.append("réservé, sans site ni e-mail")
        comment = _FUZZERS.get((d.get("fuzzer") or "").lower())
        puces.append(f"{nom} : {', '.join(quoi)}" + (f" ({comment})" if comment else ""))
    cle = ("domaines_imitateurs", "Domaines imitateurs qui peuvent recevoir du courrier") \
        if mail else "domaines_imitateurs"
    return l1, l2, puces, [cle]


_TYPES_DNS = {"A": "adresse du site (IPv4)", "AAAA": "adresse du site (IPv6)",
              "MX": "serveur qui reçoit les e-mails", "NS": "serveur d'annuaire (DNS)",
              "TXT": "note publique (SPF, vérifications…)", "SOA": "fiche d'identité du domaine",
              "CNAME": "renvoi vers un autre nom", "SRV": "service annoncé",
              "PTR": "nom inverse d'une adresse", "CAA": "qui a le droit de faire le certificat"}


def _compter_types(trouves):
    puces = []
    for t in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SRV", "CAA", "SOA", "PTR"):
        if trouves.get(t):
            puces.append(f"{_TYPES_DNS[t]} : {trouves[t]}")
    return puces


def _dnsrecon(sortie, cible):
    trouves = {}
    for ligne in _lignes(sortie):
        m = re.match(r"^\[\*\]\s+(A|AAAA|MX|NS|TXT|SOA|CNAME|SRV|PTR|CAA)\s", ligne)
        if m:
            trouves[m.group(1)] = trouves.get(m.group(1), 0) + 1
    if not trouves:
        return None
    sans_dnssec = "dnssec is not configured" in _propre(sortie).lower()
    l1 = (f"L'annuaire public (DNS) de {cible} a été lu : "
          f"{_pluriel(sum(trouves.values()), 'réglage')} trouvé{'s' if sum(trouves.values()) > 1 else ''}.")
    l2 = ("Ce sont des informations publiques normales (adresse du site, serveurs mail…). "
          + ("DNSSEC n'est pas activé : l'annuaire n'est pas signé." if sans_dnssec
             else "Rien d'anormal à signaler ici."))
    return l1, l2, _compter_types(trouves)


def _dnsx(sortie, cible):
    trouves, noms = {}, set()
    for ligne in _lignes(sortie):
        m = re.match(r"^(\S+)\s+\[([A-Z]+)\]", ligne)
        if m:
            noms.add(m.group(1).lower())
            trouves[m.group(2)] = trouves.get(m.group(2), 0) + 1
        elif re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", ligne, re.I):
            noms.add(ligne.lower())
    if not noms:
        return None
    l1 = f"{_pluriel(len(noms), 'nom')} de {cible} {'répondent' if len(noms) > 1 else 'répond'} vraiment sur Internet."
    l2 = "Ce sont les adresses publiques de l'entreprise : chacune doit être connue et entretenue."
    return l1, l2, _compter_types(trouves) or sorted(noms)[:MAX_PUCES]


# ---------------------------------------------------------------------------
# Sous-domaines, pages, adresses
_NOM = re.compile(r"(?<![\w.-])((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})"
                  r"(?![\w-])", re.I)


def _sous_domaines_de(sortie, cible):
    noms = set()
    for nom in _NOM.findall(_propre(sortie)):
        nom = nom.lower().strip(".")
        if nom.endswith("." + cible) and nom != cible:
            noms.add(nom)
    return sorted(noms)


# Sous-domaines « normaux » (le site, la messagerie) : ce n'est pas une porte oubliée.
_SD_COURANTS = {"www", "mail", "webmail", "smtp", "imap", "pop", "mx", "autodiscover",
             "autoconfig", "cpanel", "webdisk", "ftp", "ns1", "ns2"}
# Sous-domaines qui font souvent un site oublié, de test ou d'administration.
_SD_SENSIBLES = ("admin", "dev", "test", "staging", "preprod", "recette", "demo", "old",
              "backup", "vpn", "intranet", "extranet", "beta", "api", "git", "jenkins",
              "phpmyadmin", "db", "sql")


def _sous_domaines(sortie, cible):
    noms = _sous_domaines_de(sortie, cible)
    if not noms:
        return None
    tete = lambda n: n[: -len(cible) - 1]                      # « www » de www.x.fr
    courants = [n for n in noms if tete(n) in _SD_COURANTS]
    autres = [n for n in noms if n not in courants]
    a_voir = [n for n in autres if any(m in tete(n).split(".")[0] for m in _SD_SENSIBLES)]
    l1 = (f"L'outil a cherché les adresses rattachées à {cible} (sous-domaines) dans les "
          f"sources publiques : il en a trouvé {len(noms)}.")
    if not autres:
        l2 = (f"{'Seule' if len(noms) == 1 else 'Seules'} {' et '.join(courants)} "
              f"{'est connue' if len(noms) == 1 else 'sont connues'} : c'est l'adresse "
              "normale du site (ou de la messagerie). Aucune porte d'entrée oubliée : "
              "c'est bon signe.")
        return l1, l2, [], []
    l2 = (f"Chaque adresse est une porte d'entrée possible. {_pluriel(len(a_voir), 'semble', 'semblent')} "
          "être un site d'essai ou d'administration : à vérifier en priorité."
          if a_voir else
          "Chaque adresse est une porte d'entrée possible : vérifier qu'aucune n'est "
          "oubliée, abandonnée ou mal protégée.")
    puces = ([f"À vérifier en priorité : {n}" for n in a_voir]
             + [n for n in autres if n not in a_voir]
             + [f"{n} (adresse normale)" for n in courants])
    return l1, l2, puces, ["sous_domaines"]


_INTERESSANT = (("admin", "page d'administration"), ("login", "page de connexion"),
                ("wp-admin", "administration WordPress"), (".bak", "sauvegarde oubliée"),
                (".sql", "copie de base de données"), (".zip", "archive"),
                (".env", "fichier de réglages"), (".pdf", "document PDF"),
                (".doc", "document Word"), (".xls", "tableur Excel"), ("?", "page avec paramètres"))


def _urls(sortie):
    vues = []
    for ligne in _lignes(sortie):
        for url in re.findall(r"https?://[^\s\"'<>]+", ligne):
            if url not in vues:
                vues.append(url)
    return vues


def _classer_urls(urls):
    compte = {}
    for url in urls:
        bas = url.lower()
        for motif, quoi in _INTERESSANT:
            if motif in bas:
                compte[quoi] = compte.get(quoi, 0) + 1
                break
    return [f"{quoi} : {n}" for quoi, n in sorted(compte.items(), key=lambda x: -x[1])]


def _gau(sortie, cible):
    urls = _urls(sortie)
    if not urls:
        return None
    puces = _classer_urls(urls)
    sensibles = [p for p in puces if p.split(" :")[0] in ("sauvegarde oubliée",
                                                          "copie de base de données",
                                                          "fichier de réglages", "archive")]
    l1 = (f"{_pluriel(len(urls), 'ancienne adresse', 'anciennes adresses')} de pages de "
          f"{cible} {'sont gardées' if len(urls) > 1 else 'est gardée'} dans les archives d'Internet.")
    l2 = ("Attention : parmi elles, des fichiers qui ne devraient pas être publics "
          "(sauvegardes, réglages…) : vérifier qu'ils ne sont plus en ligne." if sensibles
          else "C'est normal pour un site qui existe depuis un moment : rien de sensible "
               "repéré dans les adresses.")
    return l1, l2, puces, (["archives_sensibles"] if sensibles else [])


def _katana_ou_liste(sortie, cible):
    urls = _urls(sortie)
    if not urls:
        return None
    return (f"{_pluriel(len(urls), 'page')} du site {'ont été trouvées' if len(urls) > 1 else 'a été trouvée'} en le parcourant.",
            "C'est la carte du site : les pages avec formulaire ou paramètres sont celles "
            "qu'un attaquant essaierait en premier.", _classer_urls(urls))


# Katana (30/11/2026, Anass : « le résumé me dit timestamp, request, méthode GET… j'ai
# pas l'impression qu'il a bien tourné ») : chaque ligne JSON = une adresse visitée.
_FICHIERS_TECHNIQUES = re.compile(r"\.(?:js|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|"
                                  r"map|xml|txt|json)(?:\?|$)", re.I)
_CONNEXION = re.compile(r"wp-login|wp-admin|/admin\b|/login|/connexion|/user/login|"
                        r"xmlrpc\.php|/administrator", re.I)


def _chemin_url(url):
    from urllib.parse import urlsplit
    morceaux = urlsplit(url)
    return (morceaux.path or "/") + (("?" + morceaux.query) if morceaux.query else "")


def _katana(sortie, cible):
    enregistrements = [e for e in _jsonl(sortie) if isinstance(e, dict)]
    if not enregistrements:
        return _katana_ou_liste(sortie, cible)
    pages, fichiers, connexion, parametres, formulaires, erreurs_http = [], [], [], [], [], 0
    for e in enregistrements:
        demande = e.get("request") or {}
        reponse = e.get("response") or {}
        url = demande.get("endpoint") or e.get("endpoint") or e.get("url") or ""
        if not url:
            continue
        if (reponse.get("status_code") or 200) >= 400:
            erreurs_http += 1
            continue
        chemin = _chemin_url(url)
        if _FICHIERS_TECHNIQUES.search(chemin):
            if chemin not in fichiers:
                fichiers.append(chemin)
            continue
        if chemin not in pages:
            pages.append(chemin)
        if _CONNEXION.search(chemin) and chemin not in connexion:
            connexion.append(chemin)
        if "?" in chemin and chemin not in parametres:
            parametres.append(chemin)
        for f in reponse.get("forms") or []:
            action = _chemin_url(f.get("action") or url)
            champs = ", ".join((f.get("parameters") or [])[:6])
            texte = f"{action}" + (f" (champs : {champs})" if champs else "")
            if texte not in formulaires:
                formulaires.append(texte)
    if not pages and not fichiers:
        return None
    if len(pages) <= 1:
        l1 = ("Katana a bien parcouru le site, mais n'a trouvé que la page d'accueil"
              + (f" (et {_pluriel(len(fichiers), 'fichier technique', 'fichiers techniques')} : "
                 "scripts, images…)." if fichiers else "."))
        l2 = ("Le site a très peu de liens visibles, ou ses menus sont fabriqués par "
              "JavaScript, ou il freine les robots. Ce n'est pas une faille.")
    else:
        l1 = (f"Katana a parcouru le site : {_pluriel(len(pages), 'page trouvée', 'pages trouvées')}"
              + (f", plus {_pluriel(len(fichiers), 'fichier technique', 'fichiers techniques')} "
                 "(scripts, images…)" if fichiers else "") + ".")
        portes = []
        if formulaires:
            portes.append(_pluriel(len(formulaires), "formulaire"))
        if connexion:
            portes.append(_pluriel(len(connexion), "page de connexion", "pages de connexion"))
        if parametres:
            portes.append(_pluriel(len(parametres), "page avec paramètre",
                                   "pages avec paramètre"))
        l2 = ("C'est la carte du site, comme un attaquant la voit. Les portes d'entrée à "
              "protéger en priorité : " + ", ".join(portes) + "." if portes else
              "C'est la carte du site, comme un attaquant la voit. Aucun formulaire ni "
              "page de connexion visible : peu de portes d'entrée.")
    puces = [f"Page de connexion : {c}" for c in connexion[:5]]
    puces += [f"Formulaire : {f}" for f in formulaires[:5]]
    puces += [f"Page avec paramètre : {p}" for p in parametres[:5]]
    deja = set(connexion) | set(parametres)
    autres = [p for p in pages if p not in deja]
    puces += [f"Page : {p}" for p in autres[:12]]
    if len(autres) > 12:
        puces.append(f"… et {len(autres) - 12} autres pages (liste complète dans « Détail "
                     "technique »).")
    if erreurs_http:
        puces.append(f"{_pluriel(erreurs_http, 'lien cassé ou refusé', 'liens cassés ou refusés')} "
                     "pendant le parcours (pages en erreur).")
    return l1, l2, puces


def _nikto(sortie, cible):
    """Nikto : ce qu'il a vu sur le serveur web, rangé en protections absentes, logiciels
    périmés et points à vérifier. Une sortie de panne est traitée par panne_silencieuse."""
    from . import audit_actif
    if not (sortie or "").strip():
        return None
    lignes = _par_fichier(audit_actif.traduire_nikto, sortie, ".txt")
    problemes = [(n, t) for n, t in lignes if n != OK]
    if not problemes:
        return ("Nikto a testé le serveur web et n'a rien relevé de notable.",
                "C'est bon signe : pas de fichier dangereux ni de logiciel périmé visible.",
                [])
    textes = [t for _, t in problemes]
    protections = sum(1 for t in textes if t.startswith("Protection absente"))
    perimes = sum(1 for t in textes if t.startswith("Logiciel périmé"))
    a_verifier = sum(1 for t in textes if t.startswith("Peut-être"))
    autres = sum(1 for n, t in problemes if n != INFO) - protections - perimes - a_verifier
    morceaux = []
    if protections:
        morceaux.append(_pluriel(protections, "protection absente", "protections absentes"))
    if perimes:
        morceaux.append(_pluriel(perimes, "logiciel périmé", "logiciels périmés"))
    if autres > 0:
        morceaux.append(_pluriel(autres, "autre point", "autres points"))
    if a_verifier:
        morceaux.append(_pluriel(a_verifier, "alerte douteuse à vérifier",
                                 "alertes douteuses à vérifier"))
    l1 = ("Nikto a testé le serveur web : " + ", ".join(morceaux) + "." if morceaux else
          "Nikto a testé le serveur web : seulement des informations, aucun problème.")
    graves = [t for n, t in problemes if n == CRITIQUE]
    if graves:
        l2 = "Au moins un point sérieux (logiciel périmé ou fichier exposé) : à corriger en priorité."
    elif protections:
        l2 = ("Rien de grave : surtout des protections à ajouter dans les réglages du site "
              "(l'hébergeur ou un module de sécurité WordPress le fait en quelques minutes).")
    else:
        l2 = "Rien de grave : des informations utiles, pas des failles."
    bas = " ".join(textes).lower()
    cles = [cle for cle, mot in (("hsts", "hsts"), ("csp", "csp ("), ("nosniff", "x-content-type"),
                                 ("cadre", "x-frame-options (empêche"),
                                 ("versions_visibles", "logiciel périmé")) if mot in bas]
    return l1, l2, _puces_niveaux(problemes), cles


def panne_silencieuse(nom, sortie, erreurs=""):
    """Certains outils répondent « fini, tout va bien » (code 0) alors qu'ils n'ont rien
    pu faire. La raison en français, ou "" (Nikto en 0 s, VM du 30/11/2026)."""
    nom = (nom or "").strip().lower()
    texte = (sortie or "") + "\n" + (erreurs or "")
    if nom == "nikto":
        from . import audit_actif
        return audit_actif.nikto_panne(texte)
    if nom == "katana" and re.search(r"invalid value .* for flag|flag provided but not "
                                     r"defined", texte):
        return ("Katana n'a pas compris sa ligne de lancement (réglage refusé) : c'est à "
                "corriger dans Vigie, pas ta cible. Montre le détail technique à Claude.")
    if nom == "nuclei" and re.search(r"no templates (?:provided|found)|Could not find "
                                     r"template", texte, re.I):
        return ("Nuclei n'a pas sa liste de failles à tester (ses « modèles »). Relance "
                "l'installeur de Vigie : il les télécharge (outil « Nuclei Templates »).")
    return ""


def _httpx(sortie, cible):
    """httpx ouvre le site comme un navigateur et note ce qu'il voit (réponse, titre,
    serveur, logiciels). Sortie JSON (-json) ; repli sur l'ancienne sortie (adresse seule)."""
    from .modules import technos
    sites = technos.lire_sortie(_propre(sortie))
    if not sites:
        urls = _urls(sortie)
        if not urls:
            return None
        return (f"Le site {urls[0]} est en ligne : il répond quand on l'ouvre.",
                "httpx vérifie qu'un site répond et relève ce qu'il montre de lui-même "
                "(serveur, logiciels). Ici, il n'a relevé que l'adresse.", [])
    s0 = sites[0]
    technos_vues = sorted({t for s in sites for t in s["technos"]})
    versions = [t.replace(":", " ") for t in technos_vues if re.search(r":\d", t)]
    chiffre = all(s["chiffre"] for s in sites)
    l1 = (f"Le site {technos._hote(s0['finale']) or cible} est en ligne"
          + (" et protégé par une connexion chiffrée (https)." if chiffre
             else ", mais sans connexion chiffrée (http) : à vérifier."))
    if versions:
        l2 = ("httpx ouvre le site comme un visiteur et note ce qu'il montre de lui : ici, "
              "la version exacte de ses logiciels est visible, ce qui aide un attaquant à "
              "chercher leurs failles connues.")
    elif technos_vues:
        l2 = ("httpx ouvre le site comme un visiteur et note ce qu'il montre de lui : les "
              "logiciels sont reconnus, mais pas leur version. C'est correct.")
    else:
        l2 = ("httpx ouvre le site comme un visiteur et note ce qu'il montre de lui : rien "
              "de particulier n'est affiché. C'est bon signe.")
    puces = []
    for s in sites[:3]:
        if s["titre"]:
            puces.append(f"Titre de la page : « {s['titre']} »")
        if s["serveur"]:
            puces.append(f"Serveur : {s['serveur']}")
    if technos_vues:
        puces.append("Logiciels reconnus : " + ", ".join(t.replace(":", " ")
                                                       for t in technos_vues[:8]))
    cles = (["versions_visibles"] if versions else []) + ([] if chiffre else ["https"])
    return l1, l2, puces, cles


_UN = {"adresses e-mail": "adresse e-mail", "sous-domaines": "sous-domaine",
       "adresses IP": "adresse IP"}


def _theharvester(sortie, cible):
    from . import fournisseurs
    texte = _propre(sortie)
    if fournisseurs.fournisseur(cible):
        # Ancien lancement sur gmail.com, outlook.com… : les machines du fournisseur.
        return (f"theHarvester a regardé tout {fournisseurs.domaine(cible)} : ce sont les "
                f"machines de {fournisseurs.fournisseur(cible)}, pas celles d'une personne "
                "ou d'une société.",
                "Bruit technique : ce résultat ne dit rien sur l'adresse vérifiée. Vigie "
                "ne s'en sert pas (et ne lance plus theHarvester sur ces domaines).", [], [])
    nb = {}
    for quoi, motif in (("adresses e-mail", r"Emails found:\s*(\d+)"),
                        ("sous-domaines", r"Hosts found:\s*(\d+)"),
                        ("adresses IP", r"IPs found:\s*(\d+)")):
        m = re.search(motif, texte, re.I)
        nb[quoi] = int(m.group(1)) if m else 0
    if not any(nb.values()):
        if re.search(r"No (emails|hosts|IPs) found", texte, re.I):
            return (f"theHarvester a cherché dans les moteurs et annuaires publics ce qui "
                    f"traîne en ligne sur {cible} (adresses e-mail, sous-domaines) : il "
                    "n'a rien trouvé.",
                    "Peu d'informations sur la société sont exposées : moins de prise pour "
                    "les faux e-mails ciblés. C'est bon signe.", [])
        return None
    l1 = (f"theHarvester a cherché ce qui traîne en ligne sur {cible} : "
          + ", ".join(_pluriel(n, _UN[quoi], quoi) for quoi, n in nb.items() if n) + ".")
    l2 = ("Les adresses e-mail publiques sont celles que visent les faux e-mails "
          "(hameçonnage) : Vigie les compte, il ne les affiche pas." if nb["adresses e-mail"]
          else "Aucune adresse e-mail publique : moins de prise pour les faux e-mails "
               "ciblés. Les sous-domaines sont des portes d'entrée à garder à jour.")
    hotes = [n for n in _sous_domaines_de(texte, cible)]
    puces = [f"{quoi} : {n}" for quoi, n in nb.items() if n] + hotes[:5]
    return l1, l2, puces, (["adresses_publiques"] if nb["adresses e-mail"] else [])


def _metagoofil(sortie, cible):
    docs = [u for u in _urls(sortie)
            if re.search(r"\.(pdf|docx?|xlsx?|pptx?)(\?|$)", u, re.I)]
    if not docs:
        # « [*] Results: 0 .pdf files found » : la recherche a bien eu lieu, mais Google
        # bloque souvent les recherches automatiques -> 0 ne prouve pas qu'il n'y a rien.
        types = re.findall(r"Results: 0 \.(\w+) files found", _propre(sortie))
        if not types:
            return None
        return (f"Google n'a renvoyé aucun document public ({', '.join(types)}) pour "
                f"{cible}.", "Attention : Google freine souvent ce genre de recherche "
                "automatique, donc « aucun » n'est pas une preuve. Pour vérifier à la main, "
                f"tape dans Google : site:{cible} filetype:pdf", [])
    return (f"{_pluriel(len(docs), 'document public', 'documents publics')} (PDF, Word, Excel) "
            f"{'sont téléchargeables' if len(docs) > 1 else 'est téléchargeable'} sur {cible}.",
            "Leurs informations cachées (auteur, logiciel) peuvent renseigner un attaquant : "
            "à passer dans ExifTool.", [u.rsplit("/", 1)[-1][:80] for u in docs],
            ["documents_google"])


# ---------------------------------------------------------------------------
# Site web
_VIEUX_TLS = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1")


def _sslyze(sortie, cible):
    texte = _propre(sortie)
    if "SCAN" not in texte.upper() and "Cipher Suites" not in texte:
        return None
    acceptes = []
    morceaux = re.split(r"\* (SSL 2\.0|SSL 3\.0|TLS 1\.[0-3]) Cipher Suites:", texte)
    for version, section in zip(morceaux[1::2], morceaux[2::2]):
        section = section.split("\n *")[0].lower()
        if "server accepted" in section and "rejected all" not in section:
            acceptes.append(version)
    ordre = ["SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"]
    acceptes.sort(key=ordre.index)
    vieux = [v for v in acceptes if v in _VIEUX_TLS]
    fin = re.search(r"Not After:\s*([0-9-]+)", texte)
    puces = [f"Versions du chiffrement acceptées : {', '.join(acceptes) or 'inconnues'}."]
    if fin:
        puces.append(f"Le certificat (cadenas) est valable jusqu'au {fin.group(1)}.")
    pas_confiance = "not trusted" in texte.lower()
    if pas_confiance:
        puces.append("Le certificat n'est pas reconnu par au moins un magasin de "
                     "confiance (navigateur, téléphone) : voir le détail.")
    raisons = _mozilla(texte)
    if raisons:
        puces.append("Ne suit pas toutes les recommandations de Mozilla : "
                     + "; ".join(raisons) + ".")
    faibles = ["chiffrements_faibles"] if "chiffrements trop faibles acceptés" in raisons \
        else []
    if vieux:
        return (f"Le site accepte encore des chiffrements dépassés ({', '.join(vieux)}).",
                "Un attaquant bien placé pourrait lire les échanges : à désactiver chez "
                "l'hébergeur.", puces, ["protocoles_anciens"] + faibles)
    if raisons:
        return ("Le chiffrement du site (le cadenas HTTPS) est solide : aucune version "
                "dépassée acceptée.", "Quelques réglages fins ne suivent pas les "
                "recommandations de Mozilla : rien d'urgent, à voir avec l'hébergeur.",
                puces, faibles)
    return ("Le chiffrement du site (le cadenas HTTPS) est à jour : aucune version "
            "dépassée acceptée.", "Rien à faire sur ce point.", puces)


_MOZILLA = {"tls_versions": "vieilles versions du chiffrement acceptées",
            "ciphers": "chiffrements trop faibles acceptés",
            "tls_curves": "courbes de chiffrement non recommandées",
            "certificate_types": "type de certificat non recommandé",
            "certificate_curves": "type de certificat non recommandé",
            "certificate_signatures": "signature du certificat non recommandée",
            "maximum_certificate_lifespan": "certificat valable trop longtemps",
            "ocsp_stapling": "vérification rapide du certificat (OCSP) absente",
            "hsts": "connexion chiffrée non imposée (HSTS)"}


def _mozilla(texte):
    """SSLyze 5+ compare le site aux recommandations de Mozilla et répond « erreur » s'il
    n'est pas conforme : ce n'est pas une panne, ce sont des remarques."""
    if "not compliant" not in texte.lower():
        return []
    raisons = []
    for cle in re.findall(r"\*\s*([a-z_]+):", texte.split("MOZILLA")[-1]):
        quoi = _MOZILLA.get(cle, "réglage " + cle.replace("_", " "))
        if quoi not in raisons:
            raisons.append(quoi)
    return raisons or ["réglages fins"]


def _whatweb(sortie, cible):
    from . import bilan
    technos = []
    for _, cle, _, texte in bilan._whatweb(sortie, cible):
        if texte not in technos:
            technos.append(texte.replace("Serveur web : ", "serveur "))
    if not technos:
        return None
    versions = [t for t in technos if re.search(r"\d+\.\d+", t)]
    return (f"Technologies reconnues sur le site : {', '.join(technos[:6])}"
            + (" …" if len(technos) > 6 else "") + ".",
            ("Le site affiche des numéros de version : un attaquant sait quelles failles "
             "connues essayer. Mieux vaut les masquer." if versions
             else "Aucun numéro de version visible : c'est bien."), technos,
            ["versions_visibles"] if versions else [])


# Lighthouse : les protections lues dans le DÉTAIL (champ « severity »), jamais la note
# (règle apprise le 21/11/2026, voir modules/qualite_site.py).
_CLES_LH = {"has-hsts": "hsts", "csp-xss": "csp", "clickjacking-mitigation": "cadre",
            "origin-isolation": "coop"}
_PROTECTIONS_LH = {
    "has-hsts": ("connexion chiffrée imposée (HSTS)",
                 "sur un Wi-Fi public, un pirate peut ramener les visiteurs vers une version "
                 "non chiffrée du site"),
    "csp-xss": ("filet contre l'injection de code dans les pages (CSP)",
                "si une faille laisse passer du code, rien ne l'empêche de s'exécuter chez "
                "les visiteurs"),
    "clickjacking-mitigation": ("protection contre l'affichage du site dans une page "
                                "piégée", "un autre site peut afficher le vôtre en dessous "
                                "et faire cliquer les visiteurs à leur insu"),
    "origin-isolation": ("isolation des fenêtres ouvertes (COOP)",
                         "une page piégée ouverte depuis le site peut interagir avec lui"),
}


def _lighthouse(sortie, cible):
    donnees = _json(sortie)
    if not isinstance(donnees, dict) or ("categories" not in donnees
                                         and "audits" not in donnees):
        return None
    audits = donnees.get("audits") or {}
    presentes, manquantes, cles_lh = [], [], []
    for nom, (quoi, risque) in _PROTECTIONS_LH.items():
        if nom not in audits:
            continue
        items = ((audits[nom].get("details") or {}).get("items") or [])
        if any(item.get("severity") == "High" for item in items):
            manquantes.append((quoi, risque))
            cles_lh.append(_CLES_LH[nom])
        else:
            presentes.append(quoi)
    https = (audits.get("is-on-https") or {}).get("score")
    if https == 0:
        cles_lh.insert(0, "contenu_mixte")
        manquantes.insert(0, ("tout le contenu chiffré (https)",
                              "certaines images ou scripts arrivent en clair : un pirate "
                              "sur le même Wi-Fi peut les remplacer"))
    elif https is not None:
        presentes.insert(0, "tout le contenu chiffré (https)")
    noms = {"performance": "vitesse", "accessibility": "accessibilité",
            "best-practices": "bonnes pratiques", "seo": "référencement Google"}
    notes = {}
    for cle, nom in noms.items():
        cat = (donnees.get("categories") or {}).get(cle) or {}
        if isinstance(cat.get("score"), (int, float)):
            notes[nom] = round(cat["score"] * 100)
    affichage = (audits.get("largest-contentful-paint") or {}).get("numericValue")
    puces = [f"En place : {q}." for q in presentes]
    puces += [f"Manque : {q}. Risque : {r}." for q, r in manquantes]
    if affichage:
        puces.append(f"La page d'accueil met {affichage / 1000:.1f} s à s'afficher"
                     + (" (lent : des visiteurs partent avant)." if affichage > 4000
                        else " (correct)."))
    if notes:
        puces.append("Notes de Google sur 100 : "
                      + ", ".join(f"{n} {v}" for n, v in notes.items()) + ".")
    if not presentes and not manquantes:
        if not notes:
            return None
        faibles = [n for n, v in notes.items() if v < 50]
        return ("Notes du site sur 100 : " + ", ".join(f"{n} {v}" for n, v in notes.items())
                + ".", (f"À améliorer : {', '.join(faibles)} (moins de 50)." if faibles
                        else "Aucune note sous 50 : le site est correct."), puces)
    total = len(presentes) + len(manquantes)
    if not manquantes:
        return (f"Votre site est bien protégé : les {total} protections vérifiées par Chrome "
                "sont en place.", "Rien à corriger côté protections ; "
                + ("la vitesse est à surveiller." if affichage and affichage > 4000
                   else "le site s'affiche correctement."), puces)
    return (f"Votre site n'est pas complètement protégé : il lui manque "
            f"{_pluriel(len(manquantes), 'protection')} sur {total}.",
            f"Concrètement : {manquantes[0][1]}. Ce sont des réglages du serveur, à faire "
            "ajouter par l'hébergeur ou le prestataire du site.", puces, cles_lh)


def _pa11y(sortie, cible):
    texte = _propre(sortie)
    if "No issues found" in texte:
        return ("Aucun problème d'accessibilité trouvé sur la page.",
                "Le site est utilisable par les personnes handicapées sur les points testés.",
                [])
    erreurs = len(re.findall(r"^\s*•\s*Error", texte, re.M))
    m = re.search(r"(\d+)\s+Errors?", texte)
    erreurs = int(m.group(1)) if m else erreurs
    if not erreurs:
        return None
    return (f"{_pluriel(erreurs, 'problème')} d'accessibilité sur la page.",
            "Ça gêne les personnes malvoyantes ou handicapées ; ce n'est pas une faille de "
            "sécurité.", [])


# LinkChecker parle la langue de la machine : en anglais « That's it. 3 links in 3 URLs
# checked. 0 warnings found. 1 error found. », en français (VM d'Anass, 15/12/2026)
# « Fin. 1 link in 1 URL checked. 0 avertissements trouvées.. 1 erreur trouvée.. ».
_LC_BILAN = re.compile(r"(\d+) links? in (\d+) URLs?\s+checked\.?.*?(\d+) (?:warnings?|"
                       r"avertissements?) (?:found|trouv).*?(\d+) (?:errors?|erreurs?) "
                       r"(?:found|trouv)", re.I | re.S)
_LC_URL = re.compile(r"^URL\s+`(.*)'\s*$")
_LC_PARENT = re.compile(r"^(?:Parent URL|URL parente)\s", re.I)
_LC_ERREUR = re.compile(r"^(?:Result|Résultat)\s+(?:Error|Erreur)\s*:\s*(.*)$", re.I)
# Ce que le site a répondu, en clair. Les codes « temporaires » ne sont pas des liens
# cassés : la page existe, le serveur n'a pas voulu ou pas pu répondre à ce moment-là.
CODES_HTTP = {
    "503": "« indisponible pour le moment » (erreur 503)",
    "502": "« passerelle en panne » (erreur 502)",
    "504": "« serveur trop lent à répondre » (erreur 504)",
    "500": "« erreur interne du serveur » (erreur 500)",
    "429": "« trop de demandes, ralentissez » (erreur 429)",
    "403": "« accès refusé » (erreur 403)",
    "401": "« identification demandée » (erreur 401)",
    "404": "« page introuvable » (erreur 404)",
}
_LC_TEMPORAIRES = {"429", "500", "502", "503", "504"}


def _linkchecker_erreurs(texte):
    """[(adresse, code ou "", message, page_de_depart)] des liens en erreur."""
    trouve, url, parent = [], "", False
    for ligne in texte.splitlines():
        ligne = ligne.strip()
        m = _LC_URL.match(ligne)
        if m:
            url, parent = m.group(1), False
            continue
        if _LC_PARENT.match(ligne):
            parent = True
            continue
        m = _LC_ERREUR.match(ligne)
        if m and url:
            message = m.group(1).strip()
            code = re.match(r"(\d{3})\b", message)
            trouve.append((url, code.group(1) if code else "", message, not parent))
    return trouve


def _linkchecker(sortie, cible):
    texte = _propre(sortie)
    m = _LC_BILAN.search(texte)
    if not m:
        return None
    liens, _, avert, err = (int(x) for x in m.groups())
    erreurs = _linkchecker_erreurs(texte)
    depart = next((e for e in erreurs if e[3]), None)
    if depart:
        # La page de départ elle-même n'a pas répondu : LinkChecker n'a rien pu vérifier.
        # Ce n'est ni un lien cassé, ni une panne de l'outil (lamigo.fr, 15/12/2026).
        _, code, message, _ = depart
        quoi = CODES_HTTP.get(code) or f"« {message} »"
        if code == "503":
            sens = ("Le serveur du site est surchargé, en maintenance, ou une protection "
                    "anti-robots (pare-feu) bloque l'outil. Ce n'est pas un lien cassé ni une "
                    "faille : réessaie plus tard. Si le site s'ouvre normalement dans ton "
                    "navigateur, c'est la protection anti-robots qui a dit non.")
        elif code in _LC_TEMPORAIRES:
            sens = ("Le serveur du site n'a pas pu répondre à ce moment-là (surchargé, en "
                    "panne passagère, ou une protection anti-robots qui freine l'outil). "
                    "Réessaie plus tard.")
        elif code in ("401", "403"):
            sens = ("Le site refuse l'outil : souvent une protection anti-robots, ou un site "
                    "fermé au public. Si le site s'ouvre dans ton navigateur, c'est la "
                    "protection anti-robots.")
        else:
            sens = ("Vérifie l'adresse tapée et ouvre-la dans ton navigateur : si elle "
                    "s'affiche, réessaie plus tard.")
        return (f"Le site a répondu {quoi} dès la page de départ : aucun lien n'a pu être "
                "vérifié.", sens + " Rien n'est compté comme problème du site.", [], [])
    temporaires = [e for e in erreurs if e[1] in _LC_TEMPORAIRES]
    casses = max(err - len(temporaires), 0)
    puces = []
    if temporaires:
        n = len(temporaires)
        puces.append(f"{_pluriel(n, 'page')} n'{'a' if n == 1 else 'ont'} pas répondu sur "
                     "le moment (serveur surchargé ou protection anti-robots) : pas "
                     f"{'comptée comme cassée' if n == 1 else 'comptées comme cassées'}, à "
                     "revérifier plus tard.")
    return (f"{_pluriel(liens, 'lien')} {'vérifiés' if liens > 1 else 'vérifié'} : "
            f"{_pluriel(casses, 'lien cassé', 'liens cassés')}, {_pluriel(avert, 'avertissement')}.",
            ("Des liens cassés donnent une image négligée et peuvent être repris par un "
             "pirate s'ils pointent vers un site disparu." if casses
             else "Aucun lien cassé : le site est bien entretenu."), puces,
            ["liens_casses"] if casses else [])


def pas_verifie(nom, sortie):
    """L'outil a bien tourné, mais la cible ne l'a pas laissé faire sa vérification
    (LinkChecker : page de départ en 503). La raison en français, ou ""."""
    if (nom or "").strip().lower() != "linkchecker":
        return ""
    depart = next((e for e in _linkchecker_erreurs(_propre(sortie)) if e[3]), None)
    if not depart:
        return ""
    quoi = CODES_HTTP.get(depart[1]) or f"« {depart[2]} »"
    return (f"LinkChecker a bien tourné, mais le site lui a répondu {quoi} : il n'a pas pu "
            "vérifier les liens. Ce n'est pas une panne de l'outil ni de Vigie.")


def _gowitness(sortie, cible):
    return (f"Capture d'écran de {cible} prise.",
            "Elle montre ce que voit un visiteur ; elle est rangée dans le dossier de "
            "travail de Vigie.", [])


def _wpprobe(sortie, cible):
    texte = _propre(sortie)
    cves = sorted(set(re.findall(r"CVE-\d{4}-\d+", texte)))
    extensions = set(re.findall(r"(?:plugin|theme)[s]?\W+([a-z0-9-]{3,})", texte, re.I))
    if not cves and not extensions:
        return None
    if cves:
        return (f"{_pluriel(len(cves), 'faille connue', 'failles connues')} sur les extensions "
                "WordPress du site.",
                "Une extension à jour suffit souvent à fermer ces failles : mettre à jour.",
                cves)
    return (f"{_pluriel(len(extensions), 'extension')} WordPress reconnue(s), aucune faille "
            "connue.", "Garder les extensions à jour.", sorted(extensions))


# ---------------------------------------------------------------------------
# Pseudos, e-mails, téléphones
# Sites connus de tout le monde : on dit clairement où le pseudo est absent aussi.
CONNUS = ("Facebook", "Instagram", "LinkedIn", "X", "Twitter", "TikTok", "YouTube",
          "GitHub", "Reddit", "Pinterest", "Snapchat", "Twitch", "Telegram", "Discord",
          "Spotify", "Medium", "Tumblr", "Vimeo", "SoundCloud", "Steam")
_PROFIL = re.compile(r"^\[\+\]\s*([^:]{1,60}):\s*(https?://\S+)")
# Sherlock « [-] Site: Not Found! » = pas de compte. Les autres « [-] » (« Blocked by bot
# detection », « Error Connecting », « Timeout Error »…) = on ne sait pas.
# Blackbird : « ✔️  [GitHub] https://github.com/… » = un compte (le reste n'est pas un
# compte : « ❌ Error in Async HTTP Request [GET] https://… » est une erreur de réseau).
_BLACKBIRD = re.compile(r"^(?:✔️?|✅)\s*\[([^\]]{1,60})\]\s+(https?://\S+)")
_ABSENT_SHERLOCK = re.compile(r"^\[-\]\s*([^:]{1,60}):\s*(?:Not Found|Illegal)", re.I)
_MUET_SHERLOCK = re.compile(r"^\[-\]\s*([^:]{1,60}):\s*(.+)$")
# user-scanner : « [✔] GitHub [https://…] (pseudo): Found » / « [✘] … : Not Found »,
# « [!] … : Error (raison) », « [~] … : Skipped (raison) ».
_USER_SCANNER = re.compile(r"^\[(✔|✘|!|~)\]\s+(.+?)(?:\s+\[(https?://[^\]]+)\])?\s+"
                           r"(?:\([^)]*\))?:\s*(Found|Not Found|Registered|Not Registered|"
                           r"Error|Skipped)(?:\s*\((.*)\))?")
# Un site « Skipped » sans autre raison = sauté EXPRÈS par user-scanner : le tester
# enverrait un e-mail « mot de passe oublié » à la personne (Vigie ne met jamais
# --allow-loud). Ce n'est pas une panne : jamais relancé, compté à part.
_EXPRES = re.compile(r"notif|forgot|password|e-?mail", re.I)
# Pourquoi un site n'a pas répondu, d'après la raison écrite par l'outil.
RAISONS_MUET = (
    ("bloque les robots", re.compile(r"bot|captcha|cloudflare|403|429|forbidden|blocked|"
                                     r"rate.?limit|too many", re.I)),
    ("trop lent", re.compile(r"time.?out|timed out|délai", re.I)),
)
EN_PANNE = "en panne ou injoignable"


def raison_muet(texte):
    for nom, motif in RAISONS_MUET:
        if motif.search(texte or ""):
            return nom
    return EN_PANNE


def presence_detail(sortie):
    """Où l'on voit le pseudo, où il n'est pas, les sites muets (avec leur raison) et
    ceux sautés exprès. Renvoie {"trouves": {site: url}, "absents": [...],
    "muets": {site: raison}, "expres": [...]}.

    Une même sortie peut contenir deux passages de user-scanner (Vigie relance une fois
    les sites qui n'ont pas répondu, lancer_seul._relancer_user_scanner) : la DERNIÈRE
    réponse claire d'un site l'emporte sur une erreur du premier passage.
    Seule une ligne « trouvé » donne un compte : jamais l'adresse d'une ligne d'erreur."""
    trouves, absents, muets, expres = {}, [], {}, []
    for ligne in _lignes(sortie):
        m = _PROFIL.match(ligne) or _BLACKBIRD.match(ligne)
        if m:
            site = m.group(1).strip()
            trouves.setdefault(site, m.group(2).rstrip(".,;"))
            muets.pop(site, None)
            continue
        m = _ABSENT_SHERLOCK.match(ligne)
        if m:
            absents.append(m.group(1).strip())
            muets.pop(m.group(1).strip(), None)
            continue
        m = _MUET_SHERLOCK.match(ligne)
        if m:
            site = m.group(1).strip()
            if site not in trouves and site not in absents:
                muets[site] = raison_muet(m.group(2))
            continue
        m = _USER_SCANNER.match(ligne)
        if m:
            signe, site, url, etat, pourquoi = m.groups()
            site = site.strip()
            if etat in ("Found", "Registered"):
                trouves.setdefault(site, url or "")
                muets.pop(site, None)
            elif etat in ("Not Found", "Not Registered"):
                absents.append(site)
                muets.pop(site, None)
            elif site in trouves or site in absents:
                continue
            elif etat == "Skipped" and (not pourquoi or _EXPRES.search(pourquoi)):
                if site not in expres:
                    expres.append(site)
            else:
                muets[site] = raison_muet(pourquoi)
    return {"trouves": trouves, "absents": absents, "muets": muets,
            "expres": [s for s in expres if s not in trouves and s not in absents]}


def presence(sortie):
    """({site: adresse} où le pseudo est, [sites où il n'est pas], nb sans réponse)."""
    d = presence_detail(sortie)
    return d["trouves"], d["absents"], len(d["muets"])


def user_scanner_muets(sortie):
    """Les modules user-scanner à relancer : les sites en erreur ou trop lents, jamais
    ceux qui ont répondu ni ceux sautés exprès. Module = nom du site en minuscules,
    « . » -> « _ »."""
    modules = []
    for site in presence_detail(sortie)["muets"]:
        module = "x" if site.lower().startswith("x (") else site.lower().replace(".", "_")
        if re.match(r"^[a-z0-9_]+$", module) and module not in modules:
            modules.append(module)
    return modules


def pas_de_reponse(muets, expres):
    """Les puces « on ne sait pas », classées par raison, et les sites sautés exprès."""
    puces = []
    par_raison = {}
    for raison in muets.values():
        par_raison[raison] = par_raison.get(raison, 0) + 1
    if par_raison:
        detail = ", ".join(f"{n} {r}" for r, n in sorted(par_raison.items(),
                                                          key=lambda x: -x[1]))
        total = sum(par_raison.values())
        puces.append(f"{_pluriel(total, 'site')} n'{'ont' if total > 1 else 'a'} pas "
                     f"répondu ({detail}) : on ne sait pas. Les sites qui bloquent les "
                     "robots resteront muets ; dans le combo, les autres outils en "
                     "vérifient une partie.")
    if expres:
        puces.append(f"{_pluriel(len(expres), 'site')} non testé{'s' if len(expres) > 1 else ''}"
                     " exprès : les vérifier enverrait un e-mail « mot de passe oublié » "
                     "à la personne.")
    return puces


def _ressemble_user_scanner(sortie):
    return any(_USER_SCANNER.match(l) or _MUET_SHERLOCK.match(l) for l in _lignes(sortie))


def comptes_trouves(sortie):
    """{site: adresse} des comptes VRAIMENT trouvés (lignes « trouvé » seulement ; repli
    sur les adresses de la sortie uniquement pour un format inconnu)."""
    from . import combos, consensus
    if consensus.ressemble(sortie):
        # Consensus : seulement les comptes qu'il donne pour sûrs (les « à vérifier » sont
        # dits à part, jamais comptés comme des comptes).
        return consensus.comptes_surs(sortie)
    d = presence_detail(sortie)
    if d["trouves"] or d["absents"] or d["muets"] or d["expres"] \
            or _ressemble_user_scanner(sortie):
        return d["trouves"]
    return combos.profils(sortie)


def _profils(sortie, cible):
    """Sherlock, Maigret, user-scanner : où l'on voit ce pseudo, et où on ne le voit pas
    (Anass, 30/11/2026 : « ton nom est là, ton nom est là… », simple et agréable)."""
    from . import combos
    d = presence_detail(sortie)
    trouves, absents, muets = d["trouves"], d["absents"], d["muets"]
    # Repli sur les adresses de la sortie SEULEMENT pour un outil au format inconnu :
    # jamais pour Sherlock / user-scanner, dont les lignes d'erreur portent aussi une
    # adresse (« [!] Flylitchi [https://…] : Error » n'est pas un compte).
    if not trouves and not absents and not muets and not d["expres"] \
            and not _ressemble_user_scanner(sortie):
        trouves = combos.profils(sortie)
    if not trouves and not absents:
        if muets:
            return (f"Aucun des {_pluriel(len(muets), 'site')} interrogés n'a répondu "
                    f"pour le pseudo « {cible} » : on ne sait pas.",
                    "Ce n'est pas une bonne nouvelle, c'est une absence de réponse : "
                    "relance plus tard ou depuis une autre connexion.",
                    pas_de_reponse(muets, d["expres"]), [])
        return None
    noms = sorted(trouves, key=str.lower)
    if not noms:
        return (f"On ne voit le pseudo « {cible} » sur aucun des "
                f"{_pluriel(len(absents), 'site vérifié', 'sites vérifiés')}.",
                "Personne ne peut retrouver de compte public à ce nom : c'est discret.",
                pas_de_reponse(muets, d["expres"]), [])
    apercu = ", ".join(noms[:6]) + (" …" if len(noms) > 6 else "")
    connus_absents = [c for c in CONNUS if c.lower() in {a.lower() for a in absents}
                      and c.lower() not in {n.lower() for n in noms}]
    if absents:
        l2 = (f"On ne le voit pas sur {_pluriel(len(absents), 'autre site vérifié', 'autres sites vérifiés')}"
              + (f", dont {', '.join(connus_absents[:6])}" if connus_absents else "")
              + ". Attention : un même pseudo peut appartenir à quelqu'un d'autre, ouvre "
                "chaque lien pour vérifier.")
    else:
        l2 = ("Sur les autres sites vérifiés, on ne le voit pas. Attention : un même pseudo "
              "peut appartenir à quelqu'un d'autre, ouvre chaque lien pour vérifier.")
    puces = [f"Ton pseudo est là : {n}" + (f" ({trouves[n]})" if trouves[n] else "")
             for n in noms]
    puces += pas_de_reponse(muets, d["expres"])
    return (f"Ton pseudo « {cible} » est visible sur {_pluriel(len(noms), 'site')} : {apercu}.",
            l2, puces, ["comptes_pseudo"])


def _consensus(sortie, cible):
    from . import consensus
    return consensus.lecture(sortie, cible)


def _joli(domaine):
    """« spotify.com » -> « Spotify »."""
    nom = domaine.split(".")[-2] if domaine.count(".") >= 1 else domaine
    return nom.capitalize()


def comptes_adresse(sortie):
    """Les sites où une ADRESSE a un compte (Holehe « [+] site », Blackbird « ✔️ [Site] »,
    Consensus : ses comptes sûrs), noms jolis (« Spotify »). Jamais l'adresse ni les
    morceaux de secours."""
    from . import consensus
    if consensus.ressemble(sortie):
        return list(consensus.comptes_surs(sortie))
    noms = []
    for ligne in _lignes(sortie):
        m = re.match(r"^\[\+\]\s+([a-z0-9.-]+\.[a-z]{2,})\b", ligne, re.I)
        if m and m.group(1).lower() != "email":
            noms.append(_joli(m.group(1).lower()))
            continue
        m = _BLACKBIRD.match(ligne)
        if m:
            noms.append(m.group(1).strip())
    return noms


_HOLEHE = re.compile(r"^\[([+\-x])\]\s+([a-z0-9.-]+\.[a-z]{2,})\b", re.I)
_RANG_HOLEHE = {"+": 0, "-": 1, "x": 2}


def _holehe_sites(sortie):
    """{site: signe} d'une sortie Holehe, dans l'ordre (« email » n'est pas un site)."""
    sites = {}
    for ligne in _lignes(sortie):
        m = _HOLEHE.match(ligne)
        if m and m.group(2).lower() != "email":
            sites.setdefault(m.group(2).lower(), m.group(1).lower())
    return sites


def holehe_muets(sortie):
    """Les sites qui n'ont pas répondu à Holehe (« [x] »)."""
    return [s for s, signe in _holehe_sites(sortie).items() if signe == "x"]


def fusionner_holehe(sorties):
    """Plusieurs passages de Holehe réunis : pour chaque site, la réponse la plus claire
    (compte trouvé, puis pas de compte, puis muet). Rendu au format de Holehe."""
    meilleur = {}
    for sortie in sorties:
        for site, signe in _holehe_sites(sortie).items():
            if site not in meilleur or _RANG_HOLEHE[signe] < _RANG_HOLEHE[meilleur[site]]:
                meilleur[site] = signe
    if len(sorties) == 1 or not meilleur:
        return sorties[0] if sorties else ""
    lignes = [f"[{signe}] {site}" for site, signe in meilleur.items()]
    lignes.append(f"{len(meilleur)} websites checked ({len(sorties)} passages réunis par "
                  "Vigie)")
    return "\n".join(lignes)


def _holehe(sortie, cible):
    """Holehe : « [+] site » = un compte existe, « [-] » = pas de compte, « [x] » = le
    site a refusé de répondre. Les morceaux d'adresse ou de téléphone de secours que
    Holehe ajoute ne sont jamais recopiés. Plusieurs passages (lancer_seul._relancer_holehe)
    arrivent déjà réunis : un site = une ligne."""
    sites = _holehe_sites(sortie)
    oui = [d for d, signe in sites.items() if signe == "+"]
    non = sum(1 for signe in sites.values() if signe == "-")
    muets = sum(1 for signe in sites.values() if signe == "x")
    total = re.search(r"(\d+)\s+websites? checked", _propre(sortie))
    if not oui and not non and not total:
        return None
    puces_muets = []
    if muets:
        passages = re.search(r"\((\d+) passages réunis", sortie or "")
        essais = int(passages.group(1)) - 1 if passages else 0
        puces_muets.append(
            f"{_pluriel(muets, 'site')} n'{'ont' if muets > 1 else 'a'} pas voulu répondre "
            "(trop de questions d'un coup)"
            + (f", même après {essais} nouvel{'s' if essais > 1 else ''} "
               f"essai{'s' if essais > 1 else ''} avec une pause" if essais else "")
            + " : on ne sait pas.")
    vus = len(sites) or (int(total.group(1)) if total else 0)
    if not oui:
        if muets:
            return (f"L'adresse {cible} n'a de compte sur aucun des {non} sites qui ont "
                    f"répondu (sur {vus} vérifiés).",
                    "Les autres n'ont pas répondu : on ne peut rien dire pour eux.",
                    puces_muets, [])
        return (f"L'adresse {cible} n'a de compte sur aucun des {vus or non} sites vérifiés.",
                "Peu de traces en ligne pour cette adresse : c'est discret.", [], [])
    noms = [_joli(d) for d in oui]
    puces = [f"Un compte existe sur : {_joli(d)} ({d})" for d in oui]
    if non:
        puces.append(f"Pas de compte sur {_pluriel(non, 'autre site', 'autres sites')}.")
    puces += puces_muets
    return (f"L'adresse {cible} a un compte sur {_pluriel(len(oui), 'site')} : "
            + ", ".join(noms[:6]) + (" …" if len(noms) > 6 else "") + ".",
            (f"Sur {_pluriel(non, 'autre site vérifié', 'autres sites vérifiés')}, elle n'a "
             "pas de compte. " if non else "")
            + "Chaque compte est une porte d'entrée si le même mot de passe sert ailleurs.",
            puces, ["comptes_mail"])


def _blackbird(sortie, cible):
    """Blackbird (adresse e-mail) : « ✔️ [Site] adresse » = un compte existe ; « No accounts
    were found » = aucun ; « Check completed … (N sites) » = combien de sites vérifiés.
    Les lignes d'erreur de réseau ne sont jamais des comptes."""
    texte = _propre(sortie)
    trouves = {}
    for ligne in _lignes(sortie):
        m = _BLACKBIRD.match(ligne)
        if m:
            trouves.setdefault(m.group(1).strip(), m.group(2).rstrip(".,;"))
    total = re.search(r"Check completed in [\d.]+ seconds \((\d+) sites?\)", texte)
    rien = re.search(r"No accounts were found", texte, re.I)
    erreurs = len(re.findall(r"Error in (?:Async |Sync )?HTTP Request", texte))
    if not trouves and not rien and not total:
        return None
    nb = total.group(1) if total else "?"
    puces = [f"Un compte existe sur : {site}" for site in sorted(trouves, key=str.lower)]
    if erreurs:
        puces.append(f"{_pluriel(erreurs, 'site')} n'{'ont' if erreurs > 1 else 'a'} pas "
                     "répondu (réseau ou protection anti-robots) : on ne sait pas.")
    if not trouves:
        return (f"Blackbird ne voit l'adresse {cible} sur aucun des {nb} sites vérifiés.",
                "Pour une adresse, Blackbird ne connaît qu'une quinzaine de sites (c'est "
                "toute sa liste) : Holehe et Consensus en vérifient bien plus.", puces, [])
    noms = sorted(trouves, key=str.lower)
    return (f"L'adresse {cible} a un compte sur {_pluriel(len(noms), 'site')} : "
            + ", ".join(noms[:6]) + (" …" if len(noms) > 6 else "") + ".",
            f"Sur les autres sites vérifiés ({nb} en tout), on ne la voit pas. Chaque compte "
            "est une porte d'entrée si le même mot de passe sert ailleurs.",
            puces, ["comptes_mail"])


def _quand(date):
    """« 2019-05-14 » -> « mai 2019 »."""
    mois = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août",
            "septembre", "octobre", "novembre", "décembre"]
    m = re.match(r"(\d{4})-(\d{2})", date or "")
    return f"{mois[int(m.group(2)) - 1]} {m.group(1)}" if m else "date inconnue"


def _hibp(sortie, cible):
    """Have I Been Pwned (vigie/fuites.py, JSON). Jamais une donnée de la fuite : le nom,
    la date et le genre de données perdues seulement."""
    donnees = _json(sortie)
    if not isinstance(donnees, dict) or "genre" not in donnees and "erreur" not in donnees:
        return None
    qui = donnees.get("cible") or cible
    adresse = donnees.get("genre") == "adresse"
    if donnees.get("sans_cle"):
        from . import fuites as _fuites
        return (f"Fuites de l'adresse {qui} : pas vérifié (une clé API Have I Been Pwned "
                "est nécessaire).",
                "Ce n'est pas un défaut de l'adresse : la vérification n'a simplement pas "
                "été faite. Le reste du combo est valable.",
                [f"{_fuites.SANS_CLE} {_fuites.COMMENT_AJOUTER}"], [])
    if donnees.get("erreur"):
        quoi = f"l'adresse {qui}" if adresse else f"le domaine {qui}"
        return (f"Fuites de données pour {quoi} : pas pu vérifier.",
                f"Raison : {donnees['erreur']}.",
                [f"Fuites de données : pas pu vérifier ({donnees['erreur']})."], [])
    fuites = donnees.get("fuites") or []
    if not fuites:
        if adresse:
            return (f"L'adresse {qui} n'apparaît dans aucune fuite de données connue de "
                    "Have I Been Pwned.",
                    "Bonne nouvelle : aucun mot de passe de cette adresse n'a été publié "
                    "dans les fuites connues.",
                    [], [])
        return (f"Le site {qui} ne figure dans aucune fuite de données connue.",
                "Have I Been Pwned ne connaît aucun piratage de ce site dont les données "
                "auraient été publiées.",
                [], [])
    puces = []
    for f in fuites[:6]:
        detail = ", ".join(f.get("donnees") or []) or "données non précisées"
        comptes = (", " + f"{f['comptes']:,}".replace(",", " ") + " comptes"
                   if isinstance(f.get("comptes"), int) and not adresse else "")
        puces.append(f"{f.get('nom')} ({_quand(f.get('date'))}{comptes}) : {detail}.")
    graves = [f for f in fuites if f.get("mots_de_passe")]
    puces.append("Source : surface web (Have I Been Pwned).")
    if adresse:
        cle = ("fuite_adresse", "L'adresse est dans " + _pluriel(len(fuites), "fuite")
               + " de données" + (" avec des mots de passe" if graves else ""))
        return (f"L'adresse {qui} apparaît dans {_pluriel(len(fuites), 'fuite')} de données "
                "connue" + ("s" if len(fuites) > 1 else "") + ".",
                ("Des mots de passe ont fuité avec elle : s'il sert encore quelque part, un "
                 "escroc peut entrer dans ce compte." if graves else
                 "Elle est connue des escrocs : elle recevra plus de faux e-mails ciblés."),
                puces, [cle])
    cle = ("fuite_site", f"Le site a été piraté : {_pluriel(len(fuites), 'fuite')} de "
                         "données publiée" + ("s" if len(fuites) > 1 else ""))
    return (f"Le site {qui} a été piraté : {_pluriel(len(fuites), 'fuite')} de données "
            "connue" + ("s" if len(fuites) > 1 else "") + " (Have I Been Pwned).",
            "Les données des clients ou des inscrits de ce site circulent : les personnes "
            "concernées doivent changer leur mot de passe.", puces, [cle])


def _darkweb(sortie, cible):
    """Robin / Darkdump (vigie/darkweb.py, JSON déjà filtré : aucune donnée volée). Une
    page qui ne cite pas la cible est comptée, jamais montée en problème."""
    donnees = _json(sortie)
    if not isinstance(donnees, dict) or donnees.get("source") != "dark web (Robin/Darkdump)":
        return None
    outil = (donnees.get("outil") or "").replace(" (dark web)", "")
    qui = donnees.get("cible") or cible
    source = "Source : dark web (Robin/Darkdump)."
    if donnees.get("erreur"):
        return (f"Recherche dark web ({outil}) sur {qui} : pas pu la faire.",
                f"Raison : {donnees['erreur']}. Ce n'est ni bon ni mauvais signe : la "
                "recherche n'a pas eu lieu.",
                [f"Recherche dark web ({outil}) : pas pu vérifier ({donnees['erreur']})."], [])
    mentions = donnees.get("mentions") or []
    citent = [m for m in mentions if m.get("cite_la_cible")]
    if outil == "Robin":
        citent = mentions          # Robin : l'IA n'a gardé que les pages sur le sujet
    if not citent:
        detail = donnees.get("statut") or (
            f"{_pluriel(len(mentions), 'page trouvée', 'pages trouvées')}, aucune ne cite "
            f"{qui}" if mentions else "aucune page trouvée")
        return (f"{outil} n'a trouvé aucune page du dark web qui cite {qui} ({detail}).",
                "Bonne nouvelle, avec prudence : le dark web est mal indexé, une recherche "
                "limitée ne voit pas tout. " + source, [source], [])
    graves = [m for m in citent if m.get("gravite") in ("grave", "important")]
    genres = {}
    for m in citent:
        genres[m.get("genre") or "autre page"] = genres.get(m.get("genre") or "autre page",
                                                            0) + 1
    puces = [f"{titre} ({m.get('genre')})" for m in citent[:6]
             for titre in [m.get("titre") or "(sans titre)"]]
    puces += [f"{genre} : {n}" for genre, n in genres.items()]
    indices = sum(m.get("indices") or 0 for m in citent)
    if indices:
        puces.append(f"{indices} indice{'s' if indices > 1 else ''} (adresses, empreintes "
                     "de mots de passe) : comptés, jamais recopiés par Vigie.")
    if donnees.get("resume"):
        puces.append("Résumé de l'IA (masqué) : " + donnees["resume"][:400])
    puces.append(source)
    titre = (f"{qui} est cité sur {_pluriel(len(citent), 'page')} du dark web"
             + ("" if graves else " (à vérifier)") + " — " + source.rstrip("."))
    return (f"{outil} a trouvé {_pluriel(len(citent), 'page')} du dark web qui cite"
            f"{'nt' if len(citent) > 1 else ''} {qui}.",
            ("Des pages du dark web parlent de fuites qui citent la cible : des adresses ou "
             "des mots de passe peuvent y circuler." if graves else
             "La cible est citée, sans signe clair de fuite : à faire vérifier par un "
             "professionnel avant d'en tirer une conclusion.") + " " + source,
            puces, [("fuite_darkweb", titre)])


def _phoneinfoga(sortie, cible):
    texte = _propre(sortie)
    pays = re.search(r"Country:\s*(\S+)", texte)
    operateur = re.search(r"Carrier:\s*(.+)", texte)
    ligne = re.search(r"Line ?type:\s*(.+)", texte, re.I)
    if not (pays or operateur):
        return None
    puces = []
    if pays:
        puces.append(f"Pays : {pays.group(1)}")
    if operateur and operateur.group(1).strip():
        puces.append(f"Opérateur : {operateur.group(1).strip()}")
    if ligne and ligne.group(1).strip():
        puces.append(f"Type de ligne : {ligne.group(1).strip()}")
    return (f"Le numéro {cible} est reconnu" + (f" (pays : {pays.group(1)})" if pays else "")
            + ".", "Ce sont des informations publiques de base, sans risque à elles seules.",
            puces)


def _instaloader(sortie, cible):
    texte = _propre(sortie)
    if re.search(r"does not exist", texte, re.I):
        return (f"Aucun compte Instagram ne s'appelle « {cible} ».",
                "Rien de public à récupérer sous ce nom : vérifie l'orthographe du pseudo.",
                [])
    if re.search(r"login required|401 unauthorized|please wait a few minutes|"
                 r"redirected to login", texte, re.I):
        return ("Instagram a refusé de répondre sans être connecté à un compte.",
                "Ce n'est pas une panne de Vigie : Instagram limite les visiteurs "
                "anonymes. Réessaie plus tard ; le compte n'a pas pu être lu.", [])
    if re.search(r"private", texte, re.I):
        return (f"Le compte Instagram « {cible} » est privé.",
                "Seules les infos de base sont publiques : c'est bien protégé.", [])
    fichiers = [l for l in _lignes(texte) if re.search(r"\.(jpg|mp4|json|txt)", l)]
    if not fichiers:
        return None
    return (f"Compte Instagram « {cible} » public : {_pluriel(len(fichiers), 'élément')} "
            "téléchargé(s).", "Tout ce qui est public peut être réutilisé (photos, lieux, "
            "entourage) : à garder en tête.", [], ["instagram"])


# ---------------------------------------------------------------------------
# Fichiers (ExifTool, Exiv2) : on COMPTE, on ne recopie pas les noms.
_SENSIBLES = (("position GPS (le lieu où la photo a été prise)", ("gps",)),
              ("nom de l'auteur ou du propriétaire", ("author", "artist", "creator",
                                                      "last modified by", "owner", "copyright")),
              ("logiciel utilisé", ("software", "creator tool", "producer", "application")),
              ("appareil photo ou téléphone", ("camera", "make", "model")),
              ("date de création", ("create date", "date/time original", "timestamp",
                                    "creation date")))


# Ce que l'outil dit du fichier lui-même (nom, taille, droits…) : pas une info cachée.
_TECHNIQUES = ("file ", "exiftool", "directory", "mime", "image size", "image width",
               "image height", "megapixels")


def _metadonnees(sortie, cible):
    texte = _propre(sortie)
    if re.search(r"no exif data|no metadata", texte, re.I):
        return ("Ce fichier ne contient aucune information cachée.", "Rien à craindre : "
                "il peut être publié tel quel.", [])
    champs = []
    for ligne in _lignes(texte):
        if ":" in ligne:
            cle = ligne.split(":", 1)[0].strip().lower()
            valeur = ligne.split(":", 1)[1].strip()
            if cle and valeur and not cle.startswith(_TECHNIQUES):
                champs.append(cle)
    if not champs:
        if any(":" in l for l in _lignes(texte)):
            return ("Ce fichier ne contient aucune information cachée (seulement son nom, "
                    "sa taille, son format).", "Rien à craindre : il peut être publié tel "
                    "quel.", [])
        return None
    trouves = [quoi for quoi, mots in _SENSIBLES
               if any(any(m in c for m in mots) for c in champs)]
    l1 = (f"Ce fichier contient {_pluriel(len(champs), 'information cachée', 'informations cachées')} "
          "(métadonnées).")
    if any("gps" in quoi.lower() for quoi in trouves):
        l2 = ("Attention : il révèle le lieu exact où il a été pris. À effacer avant de le "
              "publier.")
    elif any("auteur" in quoi for quoi in trouves):
        l2 = ("Il révèle un nom de personne (Vigie ne l'affiche pas) : utile à un escroc. "
              "À effacer avant de publier.")
    elif trouves:
        l2 = "Rien de très sensible : pas de lieu GPS ni de nom de personne."
    else:
        l2 = "Rien de sensible : ce sont des informations techniques (taille, format…)."
    cles = (["gps"] if any("gps" in q.lower() for q in trouves) else []) + \
        (["noms_documents"] if any("auteur" in q for q in trouves) else [])
    return l1, l2, [f"Présent : {quoi}" for quoi in trouves], cles


# ---------------------------------------------------------------------------
# Outils actifs (sur tes propres cibles) : traducteurs existants réutilisés.
def _par_traducteur(nom, suffixe=".txt", quoi=""):
    def lire(sortie, cible):
        from . import audit_actif
        lignes = _par_fichier(audit_actif.TRADUCTEURS[nom], sortie, suffixe)
        if not lignes and not (sortie or "").strip():
            return None
        return _verdict_niveaux(lignes, quoi)
    return lire


def _nmap(sortie, cible):
    from . import ports
    if "<nmaprun" not in (sortie or ""):
        return None
    appareils = _par_fichier(ports.lire_nmap, sortie, ".xml")
    portes = [(a["nom"] or a["ip"], p) for a in appareils for p in a["ports"]]
    if not appareils:
        return ("La machine n'a pas répondu.",
                "Elle est éteinte, ou elle bloque tout : rien de visible depuis Internet.", [])
    from . import bilan
    lignes = []
    for qui, p in portes:
        _, _, niveau, texte = bilan._porte(qui, p["port"], cible, p["produit"])
        lignes.append((niveau, texte))
    if not portes:
        return ("Aucune porte ouverte parmi celles testées.",
                "Rien n'est exposé sur Internet : c'est très bien.", [])
    graves, importants, _ = _graves(lignes)
    machines = {qui for qui, _ in portes}
    if len(machines) > 1:
        # Plusieurs machines (combo « Énumération réseau ») : on dit laquelle a quoi.
        # Compté comme la conclusion : une porte = un numéro, quelles que soient les
        # machines (Anass, 13/12/2026 : « 2 portes » pour la seule porte 80 de 2 machines).
        numeros = sorted({p["port"] for _, p in portes})
        l1 = (f"{_pluriel(len(numeros), 'porte ouverte', 'portes ouvertes')} ("
              + ", ".join(map(str, numeros[:12])) + (" …" if len(numeros) > 12 else "")
              + f") sur {len(machines)} machines : "
              + ", ".join(sorted(machines)[:5]) + (" …" if len(machines) > 5 else "") + ".")
    else:
        l1 = (f"{_pluriel(len(portes), 'porte ouverte', 'portes ouvertes')} : "
              + ", ".join(str(p["port"]) for _, p in portes[:10]) + ".")
    l2 = ("Au moins une est dangereuse ouverte à tout Internet : à fermer en priorité."
          if graves else "Certaines méritent d'être vérifiées." if importants
          else "Ce sont des portes normales pour un site (web, e-mail).")
    # Services + versions (Anass, 07/12/2026) : ce qui répond derrière chaque porte.
    return l1, l2, _puces_niveaux(lignes) + _services_versions(portes)


def _services_versions(portes):
    """« exemple.fr, porte 80 : Apache httpd 2.4.58 (web) » pour chaque porte ouverte."""
    puces = []
    for qui, p in portes:
        service = SERVICES_FR.get(p.get("service", ""), p.get("service", ""))
        if p.get("produit"):
            quoi = p["produit"] + (f" ({service})" if service else "")
        elif service:
            quoi = f"{service}, logiciel et version non dits"
        else:
            quoi = "logiciel non identifié"
        puces.append(f"Derrière {qui}, porte {p['port']} : {quoi}")
    return puces


# Le nom d'un service Nmap en français simple (sinon le nom de Nmap tel quel).
SERVICES_FR = {"http": "web", "https": "web chiffré", "ssl/http": "web chiffré",
               "http-proxy": "web (relais)", "ssh": "accès à distance SSH",
               "ftp": "transfert de fichiers FTP", "smtp": "envoi d'e-mails",
               "submission": "envoi d'e-mails", "imap": "boîte mail", "imaps": "boîte mail",
               "pop3": "boîte mail", "pop3s": "boîte mail", "mysql": "base de données",
               "postgresql": "base de données", "ms-sql-s": "base de données",
               "domain": "DNS", "ms-wbt-server": "bureau à distance (RDP)",
               "microsoft-ds": "partage de fichiers Windows", "telnet": "accès à distance "
               "non chiffré (Telnet)", "vnc": "prise de main à distance (VNC)"}


def _nuclei(sortie, cible):
    from . import audit_actif
    lignes = []
    for res in _jsonl(sortie):
        info = res.get("info") or {}
        niveau = audit_actif.GRAVITE.get((info.get("severity") or "unknown").lower(), INFO)
        lignes.append((niveau, info.get("name") or res.get("template-id") or "point relevé"))
    if not lignes:
        return None
    return _verdict_niveaux(lignes, "failles connues")


def _trufflehog(sortie, cible):
    """TruffleHog sur les fichiers publics du site (secrets_site.py) : jamais la valeur."""
    from . import secrets_site
    donnees = secrets_site.lire(sortie)
    if donnees is None:
        return None
    pages, fichiers = donnees.get("pages", 0), donnees.get("fichiers", 0)
    lu = (f"TruffleHog a fouillé {_pluriel(fichiers, 'fichier public', 'fichiers publics')}"
          f" du site ({_pluriel(pages, 'page')} et leurs scripts)")
    secrets = donnees.get("secrets") or []
    if not fichiers:
        return (f"Vigie n'a pu lire aucun fichier public de {cible}.",
                "TruffleHog n'avait rien à fouiller : on ne peut pas conclure.", [])
    if not secrets:
        return (lu + " : aucune clé ni aucun mot de passe oublié.",
                "Rien de secret ne traîne dans ce que voit un visiteur : c'est bon signe.",
                [])
    genres = sorted({s["genre"] for s in secrets})
    puces = [f"{s['genre']} dans {s['url']}" + (f", ligne {s['ligne']}" if s.get("ligne")
                                                 else "") for s in secrets]
    return (lu + f" : {_pluriel(len(secrets), 'secret trouvé', 'secrets trouvés')} ("
            + ", ".join(genres[:6]) + ").",
            "N'importe quel visiteur peut le lire et s'en servir. Vigie ne garde pas sa "
            "valeur et ne l'a pas essayé : il faut le changer chez le service concerné, "
            "puis le retirer du site.", puces, [])


def _semgrep(sortie, cible):
    m = re.search(r"(\d+)\s+findings?", _propre(sortie))
    if not m:
        return None
    n = int(m.group(1))
    return ((f"{_pluriel(n, 'défaut')} de sécurité dans le code." if n
             else "Aucun défaut de sécurité trouvé dans le code."),
            ("Chacun est à relire par la personne qui a écrit le code." if n
             else "Le code passe les règles de base."), [])


def _lynis(sortie, cible):
    texte = _propre(sortie)
    note = re.search(r"Hardening index\s*:\s*(\d+)", texte)
    avert = re.search(r"Warnings \((\d+)\)", texte)
    conseils = re.search(r"Suggestions \((\d+)\)", texte)
    if not note:
        return None
    n = int(note.group(1))
    return (f"Note de sécurité de cet ordinateur : {n}/100"
            + (f", {avert.group(1)} alerte(s)" if avert else "")
            + (f", {conseils.group(1)} conseil(s)" if conseils else "") + ".",
            "Correct (65 ou plus)." if n >= 65 else "À renforcer (moins de 65) : suivre "
            "les alertes d'abord.", [])


def _sqlmap(sortie, cible):
    texte = _propre(sortie).lower()
    if "is vulnerable" in texte or "injectable" in texte and "not" not in texte.split("injectable")[0][-20:]:
        return ("La page est vulnérable à l'injection SQL.",
                "Grave : un attaquant peut lire ou modifier la base de données. À corriger "
                "tout de suite.", [])
    if "do not appear to be injectable" in texte:
        return ("Aucune injection SQL trouvée sur cette page.", "Rien à faire sur ce point.",
                [])
    if "no parameter(s) found" in texte:
        return ("La page n'a aucun paramètre à tester.",
                "Donne-lui une adresse avec « ?id=… » pour un vrai test.", [])
    return None


def _xss(sortie, cible):
    texte = _propre(sortie)
    if re.search(r"\[POC\]\[V\]|Vulnerable webpage|Payload:", texte):
        return ("La page est vulnérable à l'injection de script (XSS).",
                "Un attaquant peut piéger un lien du site pour voler les sessions des "
                "visiteurs : à corriger.", [])
    if re.search(r"No parameters to test|no parameter", texte, re.I):
        return ("La page n'a aucun paramètre à tester.",
                "Donne-lui une adresse avec « ?q=… » pour un vrai test.", [])
    if re.search(r"\[POC\]\[R\]", texte):
        return ("La page renvoie ce qu'on lui envoie, sans faille confirmée.",
                "À surveiller, pas d'urgence.", [])
    if re.search(r"finish|completed|done", texte, re.I):
        return ("Aucune injection de script (XSS) trouvée.", "Rien à faire sur ce point.",
                [])
    return None


def _dirsearch(sortie, cible):
    trouves = []
    for ligne in _lignes(sortie):
        m = re.search(r"\b(200|301|302|401|403)\b\s+-\s+\S+\s+-\s+(\S+)", ligne)
        if m:
            trouves.append((m.group(1), m.group(2)))
    if not trouves:
        return None
    ouverts = [c for s, c in trouves if s == "200"]
    return (f"{_pluriel(len(trouves), 'dossier ou fichier caché', 'dossiers ou fichiers cachés')} "
            f"trouvé(s), dont {len(ouverts)} lisible(s) par tous.",
            "Vérifier qu'aucun n'est une page d'administration ou une sauvegarde oubliée.",
            ouverts or [c for _, c in trouves])


def _arjun(sortie, cible):
    texte = _propre(sortie)
    m = re.search(r"Parameters? found:\s*(.+)", texte, re.I)
    if m:
        params = [p.strip() for p in m.group(1).split(",") if p.strip()]
        return (f"{_pluriel(len(params), 'paramètre caché', 'paramètres cachés')} accepté(s) par la page.",
                "Ce sont des entrées oubliées : à tester avec un outil de failles.", params)
    if re.search(r"No parameters were discovered", texte, re.I):
        return ("Aucun paramètre caché trouvé.", "Rien à faire sur ce point.", [])
    return None


def _cewl(sortie, cible):
    mots = [l for l in _lignes(sortie) if re.fullmatch(r"[\wÀ-ÿ'-]{3,}", l)]
    if not mots:
        return None
    return (f"Liste de {_pluriel(len(mots), 'mot')} construite à partir du site.",
            "Elle sert à vérifier que les mots de passe de l'entreprise ne sont pas tirés "
            "de son propre site.", mots[:MAX_PUCES])


def _clamav(sortie, cible):
    m = re.search(r"Infected files:\s*(\d+)", _propre(sortie))
    if not m:
        return None
    n = int(m.group(1))
    vus = re.search(r"Scanned files:\s*(\d+)", _propre(sortie))
    return ((f"{_pluriel(n, 'fichier infecté', 'fichiers infectés')}" if n else
             "Aucun virus trouvé")
            + (f" sur {vus.group(1)} fichiers analysés." if vus else "."),
            "À isoler et supprimer tout de suite." if n else "Rien à faire.",
            [l.split(":")[0] for l in _lignes(sortie) if l.endswith("FOUND")])


def _fls(sortie, cible):
    lignes = [l for l in _lignes(sortie) if re.match(r"^[+ ]*[rd-]/[rd-]", l)]
    if not lignes:
        return None
    effaces = sum(1 for l in lignes if "*" in l.split(":")[0])
    return (f"{_pluriel(len(lignes), 'fichier')} dans cette image de disque, dont "
            f"{effaces} effacé(s) mais encore récupérable(s).",
            "Utile pour une enquête après incident : le détail est dans « Détail technique ».",
            [])


def _wapiti(sortie, cible):
    texte = _propre(sortie)
    rapport = re.search(r"report has been generated", texte, re.I)
    failles = re.findall(r"^(?:---\s*)?([A-Z][\w ]+?) in\s", texte, re.M)
    if failles:
        return (f"{_pluriel(len(failles), 'faille web possible', 'failles web possibles')} "
                "trouvée(s).", "À vérifier et corriger, en commençant par les injections.",
                sorted(set(failles))[:MAX_PUCES])
    if rapport:
        return ("Aucune faille web trouvée par Wapiti.", "Rien à faire sur ce point.", [])
    return None


# nom de l'outil (minuscules) -> lecture
LECTURES = {
    "checkdmarc": _checkdmarc, "vigie e-mails": _vigie_mail, "dnstwist": _dnstwist, "dnsrecon": _dnsrecon,
    "dnsx": _dnsx, "subfinder": _sous_domaines, "owasp amass": _sous_domaines,
    "gau": _gau, "httpx": _httpx,
    "theharvester": _theharvester, "metagoofil": _metagoofil, "sslyze": _sslyze,
    "whatweb": _whatweb, "lighthouse": _lighthouse, "pa11y": _pa11y,
    "linkchecker": _linkchecker, "gowitness": _gowitness, "wpprobe": _wpprobe,
    "consensus": _consensus, "sherlock": _profils, "maigret": _profils, "social analyzer": _profils,
    "user-scanner": _profils, "holehe": _holehe, "blackbird": _blackbird,
    "have i been pwned": _hibp, "have i been pwned (adresse)": _hibp, "phoneinfoga": _phoneinfoga,
    "robin (dark web)": _darkweb, "darkdump (dark web)": _darkweb,
    "instaloader": _instaloader, "exiftool": _metadonnees, "exiv2": _metadonnees,
    "nmap": _nmap, "nuclei": _nuclei,
    "naabu": _par_traducteur("naabu", ".json", "portes ouvertes"),
    "nikto": _nikto,
    "tlsx": _par_traducteur("tlsx", ".json", "certificat"),
    "sslscan": _par_traducteur("sslscan", ".xml", "chiffrement"),
    "semgrep": _semgrep, "lynis": _lynis, "sqlmap": _sqlmap, "xsstrike": _xss,
    "dalfox": _xss, "dirsearch": _dirsearch, "arjun": _arjun, "cewl": _cewl,
    "clamav": _clamav, "the sleuth kit": _fls, "wapiti": _wapiti,
    "trufflehog": _trufflehog,
}
LECTURES["katana"] = _katana


def _ghunt(sortie, cible):
    from . import ghunt
    return ghunt.lecture(sortie, cible)


LECTURES["ghunt"] = _ghunt


# Outils qui n'écrivent RIEN tant qu'ils ne trouvent rien : arrêtés au temps maximum
# sans sortie, ce n'est pas une panne. Ce que ça veut dire (VM, 30/11/2026 : Nuclei).
SILENCIEUX = {
    "nuclei": "Nuclei n'écrit une ligne que quand il trouve une faille : pendant tout ce "
              "temps, il n'en a trouvé AUCUNE (moyenne, haute ou critique). Mais il n'a pas "
              "fini sa liste : le résultat est incomplet. Le site répond peut-être "
              "lentement ; relance-le à un autre moment pour aller jusqu'au bout.",
}


# Ce que veut dire « l'outil n'a rien trouvé », outil par outil (Anass, 30/11/2026 :
# « gau a tourné jusqu'au bout mais n'a rien trouvé… c'est normal ? »).
RIEN = {
    "gau": "Aucune ancienne page de ce site n'est gardée dans les archives d'Internet "
           "(Wayback Machine, Common Crawl…). C'est normal pour un site récent ou peu "
           "visité : ce n'est pas un problème.",
    "subfinder": "Aucun sous-domaine public connu : c'est plutôt bon signe (moins de "
                 "portes d'entrée).",
    "owasp amass": "Aucun sous-domaine public connu : c'est plutôt bon signe.",
    "dnstwist": "Aucun domaine ressemblant n'est enregistré : personne ne semble imiter "
                "ce nom pour l'instant.",
    "httpx": "Le site ne répond pas à cette adresse (éteint, ou bloque les robots). "
             "Vérifie l'adresse dans un navigateur.",
    "dnsx": "Aucun nom de ce domaine ne répond : vérifie l'orthographe du domaine.",
    "consensus": "Consensus n'a trouvé ce pseudo ou cette adresse sur aucun des sites "
                 "vérifiés (il réunit les listes de 19 outils, dont Holehe) : personne ne "
                 "peut retrouver de compte public.",
    "sherlock": "Ce pseudo n'a été trouvé sur aucun des sites vérifiés.",
    "maigret": "Ce pseudo n'a été trouvé sur aucun des sites vérifiés.",
    "social analyzer": "Ce pseudo n'a été trouvé sur aucun réseau social vérifié.",
    "user-scanner": "Ce pseudo n'est pris sur aucun des sites vérifiés.",
    "holehe": "Cette adresse n'a servi à créer aucun compte sur les sites vérifiés.",
    "metagoofil": "Aucun document public (PDF, Word, Excel) trouvé sur ce domaine : "
                  "rien qui puisse trahir des informations cachées.",
    "theharvester": "Aucune adresse e-mail ni sous-domaine public trouvé : c'est plutôt "
                    "bon signe.",
    "katana": "Aucune page trouvée : le site bloque peut-être les robots.",
    "nuclei": "Aucune faille connue (moyenne, haute ou critique) trouvée : c'est bon signe.",
    "naabu": "Aucune porte ouverte trouvée sur les 1 000 testées.",
    "dirsearch": "Aucun dossier ou fichier caché trouvé : c'est bon signe.",
    "exiftool": "Ce fichier ne contient aucune information cachée.",
    "exiv2": "Cette photo ne contient aucune information cachée (pas de date, d'appareil "
             "ni de lieu GPS).",
    "cewl": "Aucun mot n'a pu être tiré du site (page vide ou protégée).",
    "clamav": "Aucun virus trouvé.",
    "wpprobe": "Aucune extension WordPress reconnue (le site n'est peut-être pas un "
               "WordPress).",
}


def rien(nom):
    """La phrase qui dit ce que veut dire « rien trouvé » pour cet outil, ou ""."""
    return RIEN.get((nom or "").strip().lower(), "")


def comprend(nom, sortie, cible=""):
    """Vrai si Vigie sait lire cette sortie (une lecture écrite et qui a abouti)."""
    lecture = LECTURES.get((nom or "").strip().lower())
    if not lecture or not _lignes(sortie):
        return False
    try:
        return bool(lecture(sortie, (cible or "").strip().lower()))
    except Exception:
        return False


def resumer(nom, sortie, cible=""):
    """La lecture simple d'une sortie (texte : 2 lignes + puces), jamais de code brut."""
    lignes = _lignes(sortie)
    if not lignes:
        return rien(nom) or "L'outil n'a rien renvoyé sur cette cible."
    lecture = LECTURES.get((nom or "").strip().lower())
    resultat = None
    if lecture:
        try:
            resultat = lecture(sortie, (cible or "").strip().lower())
        except Exception:
            resultat = None
    if not resultat:
        return (f"L'outil a écrit {_pluriel(len(lignes), 'ligne')} de résultat. Vigie ne "
                "sait pas encore les lire en français.\nTout est dans « Détail technique », "
                "juste en dessous.")
    l1, l2, puces, cles = (list(resultat) + [[], []])[:4]
    texte = f"{l1}\n{l2}"
    puces = [p for p in (puces or []) if p]
    if puces:
        texte += "\n" + "\n".join("• " + p for p in puces[:MAX_PUCES])
        if len(puces) > MAX_PUCES:
            texte += f"\n… et {len(puces) - MAX_PUCES} autres (détail technique)."
    risques = ce_qui_peut_se_passer(cles)
    if risques:
        texte += "\n" + TITRE_RISQUES + "\n" + "\n".join("! " + r for r in risques)
    return texte


TITRE_RISQUES = "Ce qui peut se passer"


def ce_qui_peut_se_passer(cles):
    """Pour chaque problème trouvé, ce qu'un attaquant PEUT en faire et ce que ça peut
    coûter, tiré de la table des Conséquences (consequences.py : mêmes clés que les
    constats du rapport, mêmes règles : toujours « peut », jamais de montant).
    `cles` : des clés, ou des couples (clé, titre) quand le texte dépend de la situation
    (DMARC absent ≠ DMARC en surveillance)."""
    from . import consequences
    from .modeles import IMPORTANT
    phrases, scenarios = [], []
    for cle in cles or []:
        cle, titre = cle if isinstance(cle, tuple) else (cle, "")
        fiche = consequences.pour({"cle": cle, "titre": titre, "niveau": IMPORTANT})
        for rubrique in ("attaquant", "entreprise"):
            texte = fiche.get(rubrique)
            if texte and texte not in phrases:
                phrases.append(texte)
        # Le scénario métier de la base de connaissances (connaissances.py), un par problème.
        for scenario in fiche.get("scenarios", [])[:1]:
            texte = f"Scénario possible : {scenario['titre']}. {scenario['resume']}"
            if texte not in scenarios:
                scenarios.append(texte)
    return phrases + scenarios[:MAX_SCENARIOS]


MAX_SCENARIOS = 2


def en_html(texte):
    """La lecture en HTML : phrases en paragraphes, puces en liste (pas de bloc de code)."""
    import html
    morceaux, puces = [], []
    texte, _, risques = (texte or "").partition("\n" + TITRE_RISQUES + "\n")
    for ligne in texte.splitlines():
        if ligne.startswith("• "):
            puces.append(f"<li>{html.escape(ligne[2:])}</li>")
            continue
        if puces:
            morceaux.append("<ul>" + "".join(puces) + "</ul>")
            puces = []
        if ligne.strip():
            morceaux.append(f"<p>{html.escape(ligne)}</p>")
    if puces:
        morceaux.append("<ul>" + "".join(puces) + "</ul>")
    bloc = ""
    lignes = [l[2:] for l in risques.splitlines() if l.startswith("! ")]
    if lignes:
        bloc = (f"<div class='risques'><p class='risques-titre'>{TITRE_RISQUES}</p><ul>"
                + "".join(f"<li>{html.escape(l)}</li>" for l in lignes) + "</ul></div>")
    return "<div class='lecture'>" + "".join(morceaux) + "</div>" + bloc
