"""Les messageries grand public (Gmail, Outlook, Orange…).

Demande d'Anass (07/12/2026) : le combo « Une adresse e-mail » lancé sur une adresse Gmail
envoyait theHarvester sur TOUT gmail.com : 570 sous-domaines et 244 adresses IP de Google,
qui ne disent rien sur la personne et noient le rapport. Quand le domaine d'une adresse
est celui d'un fournisseur grand public, les outils qui fouillent le domaine entier ne
sont pas lancés (et leurs vieux résultats sont mis de côté comme « bruit technique »).
"""

# domaine -> nom du fournisseur, tel qu'on le dit à un dirigeant.
MESSAGERIES = {
    "gmail.com": "Google", "googlemail.com": "Google",
    "outlook.com": "Microsoft", "outlook.fr": "Microsoft", "hotmail.com": "Microsoft",
    "hotmail.fr": "Microsoft", "live.com": "Microsoft", "live.fr": "Microsoft",
    "msn.com": "Microsoft",
    "yahoo.com": "Yahoo", "yahoo.fr": "Yahoo", "ymail.com": "Yahoo",
    "icloud.com": "Apple", "me.com": "Apple", "mac.com": "Apple",
    "aol.com": "AOL", "aol.fr": "AOL",
    "protonmail.com": "Proton", "protonmail.ch": "Proton", "proton.me": "Proton",
    "pm.me": "Proton",
    "tutanota.com": "Tuta", "tuta.io": "Tuta", "tutanota.de": "Tuta",
    "gmx.com": "GMX", "gmx.fr": "GMX", "gmx.de": "GMX", "gmx.net": "GMX",
    "web.de": "Web.de", "mail.com": "Mail.com", "zoho.com": "Zoho",
    "yandex.com": "Yandex", "yandex.ru": "Yandex", "mail.ru": "Mail.ru",
    "laposte.net": "La Poste", "orange.fr": "Orange", "wanadoo.fr": "Orange",
    "free.fr": "Free", "sfr.fr": "SFR", "neuf.fr": "SFR", "bbox.fr": "Bouygues Telecom",
    "numericable.fr": "SFR", "skynet.be": "Proximus", "libero.it": "Libero",
    "qq.com": "Tencent", "163.com": "NetEase",
}

# Les outils qui fouillent un domaine entier : inutiles sur le domaine d'un fournisseur.
TOUT_LE_DOMAINE = {"theharvester"}


def domaine(cible):
    """Le domaine d'une adresse (ou le domaine lui-même), en minuscules."""
    cible = (cible or "").strip().lower().rstrip(".")
    return cible.rsplit("@", 1)[-1]


def fournisseur(cible):
    """« Google » si l'adresse ou le domaine est celui d'une messagerie grand public, sinon ""."""
    return MESSAGERIES.get(domaine(cible), "")


def raison_sautee(outil, cible):
    """Pourquoi l'outil n'est pas lancé sur cette cible (texte en français), ou ""."""
    qui = fournisseur(cible)
    if not qui or (outil or "").strip().lower() not in TOUT_LE_DOMAINE:
        return ""
    nom = domaine(cible)
    return (f"{nom} est une messagerie grand public ({qui}) : inutile de la scanner. "
            f"{outil} fouillerait tout {nom} (des centaines de machines de {qui}), ce qui ne "
            "dit rien sur cette adresse et noierait le rapport. Vigie ne le lance pas.")


def bruit(outil, cible):
    """La phrase « bruit technique » pour un vieux résultat de cet outil, ou ""."""
    qui = fournisseur(cible)
    if not qui or (outil or "").strip().lower() not in TOUT_LE_DOMAINE:
        return ""
    nom = domaine(cible)
    return (f"{outil} a regardé tout {nom} : ce sont les machines de {qui}, pas celles de "
            "cette adresse. Bruit technique, mis de côté.")
