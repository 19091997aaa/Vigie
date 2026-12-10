"""La clé d'IA d'Anass, gardée une fois pour tous les outils d'IA.

Demande d'Anass (28/11/2026) : « je vois pas où Vigie me propose d'entrer une clé. On me
demande la clé, je la rentre. » PentestGPT, Strix, Shannon, ARTEX, PentAGI et RedAmon
lisent tous une clé d'IA dans l'environnement. Vigie la demande UNE fois (onglet
« Ouvrir un outil », partie « Ta clé d'IA »), la garde sur cette machine et la donne à
chaque outil d'IA qu'il ouvre.

Serveurs compatibles OpenAI (10/12/2026, demande d'Anass : « donner à mon logiciel une
API avec les tokens le moins cher possible ») : en plus de Claude, ChatGPT, Gemini et
DeepSeek, Vigie accepte
- Inferway (modèles non censurés, 1,5 M de tokens gratuits par jour sur Qwen4 35B et
  Qwen 3.8 27B, puis paiement au token) ;
- l'IA locale d'Anass (Ollama sur cette machine, aucune clé, rien ne sort) ;
- n'importe quel autre serveur qui parle le format OpenAI (NanoGPT, serveur loué…) :
  adresse + clé + modèle.
Ces trois-là passent par OPENAI_API_KEY + OPENAI_BASE_URL (et les noms que lisent Strix
et les anciennes bibliothèques : OPENAI_API_BASE, LLM_API_BASE).

Où : ~/.config/vigie/cles-ia.env (droits 600 : lisible par ton compte seulement),
JAMAIS dans le dossier de Vigie ni sur GitHub. La clé n'est jamais réaffichée en entier
(seulement ses 4 derniers caractères) ni écrite dans un journal.
"""
import os
import re
import urllib.parse

# Fournisseur -> (nom affiché, variable lue par les outils, préfixe du modèle pour Strix).
FOURNISSEURS = {
    "anthropic": ("Anthropic (Claude)", "ANTHROPIC_API_KEY", "anthropic"),
    "openai": ("OpenAI (ChatGPT)", "OPENAI_API_KEY", "openai"),
    "gemini": ("Google (Gemini)", "GEMINI_API_KEY", "gemini"),
    "deepseek": ("DeepSeek", "DEEPSEEK_API_KEY", "deepseek"),
    "inferway": ("Inferway (non censuré, gratuit jusqu'à 1,5 M de tokens par jour)",
                 "OPENAI_API_KEY", "openai"),
    "ollama": ("Mon IA locale (Ollama, sur cette machine)", "OPENAI_API_KEY", "openai"),
    "compatible": ("Autre serveur compatible OpenAI (NanoGPT, serveur loué…)",
                   "OPENAI_API_KEY", "openai"),
}

# Les serveurs au format OpenAI : adresse fixe (None = Anass la donne) et modèle par
# défaut (None = Anass doit le donner).
COMPATIBLES = {
    "inferway": ("https://api.inferway.ai/v1", "qwen/qwen4-35b-a3b-uncensored"),
    "ollama": ("http://127.0.0.1:11434/v1", None),
    "compatible": (None, None),
}

# Ollama n'a pas de clé, mais les outils en exigent une non vide : Vigie en met une fausse.
CLE_OLLAMA = "ollama-local-sans-cle"

# Une clé, c'est des lettres, chiffres, tirets, points, soulignés. Rien d'autre : le
# fichier est lu par bash (« source »), un guillemet ou un « $ » y serait dangereux.
_CLE = re.compile(r"[A-Za-z0-9_.\-]{16,300}")
_MODELE = re.compile(r"[A-Za-z0-9_.:/\-]{1,120}")
# Même règle pour l'adresse : rien qui puisse casser le fichier lu par bash.
_URL = re.compile(r"https?://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._~/\-]*)?")
_LOCAUX = ("127.0.0.1", "localhost", "::1")


class Refus(Exception):
    """La clé ou le réglage n'est pas accepté : raison en français."""


def fichier():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "vigie", "cles-ia.env")


def lire():
    """{"fournisseur", "cle", "modele", "url"} ou None si aucune clé n'est enregistrée."""
    try:
        with open(fichier(), encoding="utf-8") as f:
            texte = f.read()
    except OSError:
        return None
    valeurs = dict(re.findall(r"^export (\w+)='([^']*)'$", texte, re.M))
    fournisseur = valeurs.get("VIGIE_IA_FOURNISSEUR", "")
    if fournisseur not in FOURNISSEURS:
        return None
    cle = valeurs.get(FOURNISSEURS[fournisseur][1], "")
    if not cle:
        return None
    return {"fournisseur": fournisseur, "cle": cle,
            "modele": valeurs.get("VIGIE_IA_MODELE", ""),
            "url": valeurs.get("VIGIE_IA_URL", "")}


def _verifier_url(url):
    """Une adresse sûre pour bash. https obligatoire, sauf sur cette machine."""
    if not _URL.fullmatch(url):
        raise Refus("L'adresse du serveur doit ressembler à https://exemple.com/v1 (sans "
                    "espace ni guillemet).")
    hote = urllib.parse.urlsplit(url).hostname or ""
    if url.startswith("http://") and hote not in _LOCAUX:
        raise Refus("L'adresse doit commencer par https:// : en http, ta clé passerait en "
                    "clair sur Internet. Seul un serveur sur cette machine (127.0.0.1) "
                    "peut rester en http.")
    return url.rstrip("/")


def enregistrer(fournisseur, cle, modele="", url=""):
    """Garde la clé (remplace l'ancienne). Lève Refus si elle n'a pas l'air d'une clé."""
    cle = (cle or "").strip()
    modele = (modele or "").strip()
    url = (url or "").strip()
    if fournisseur not in FOURNISSEURS:
        raise Refus("Choisis le fournisseur de ta clé dans la liste.")
    if fournisseur == "ollama" and not cle:
        cle = CLE_OLLAMA
    if not _CLE.fullmatch(cle):
        raise Refus("Ça ne ressemble pas à une clé d'IA. Copie-la en entier depuis le site "
                    "du fournisseur (sans espace ni guillemet), puis colle-la ici.")
    if modele and not _MODELE.fullmatch(modele):
        raise Refus("Le nom du modèle ne doit contenir que des lettres, des chiffres et "
                    "les signes - . / :")
    nom, variable, prefixe = FOURNISSEURS[fournisseur]
    lignes = ["# Clé d'IA enregistrée par Vigie (onglet « Ouvrir un outil »). Ne pas "
              "partager.",
              f"export VIGIE_IA_FOURNISSEUR='{fournisseur}'",
              f"export {variable}='{cle}'",
              # Strix lit LLM_API_KEY + STRIX_LLM.
              f"export LLM_API_KEY='{cle}'"]
    if fournisseur in COMPATIBLES:
        url_fixe, modele_defaut = COMPATIBLES[fournisseur]
        if url_fixe:
            url = url_fixe
        elif url:
            url = _verifier_url(url)
        else:
            raise Refus("Donne l'adresse du serveur (elle finit souvent par /v1), par "
                        "exemple https://nano-gpt.com/api/v1.")
        modele = modele or modele_defaut or ""
        if not modele:
            raise Refus("Donne le nom du modèle à utiliser (par exemple "
                        "huihui_ai/qwen3.5-abliterated:9b pour Ollama).")
        # Le modèle part tel quel au serveur ; Strix (LiteLLM) veut « openai/<modèle> »
        # pour savoir qu'il parle à un serveur au format OpenAI.
        lignes += [f"export VIGIE_IA_URL='{url}'",
                   f"export OPENAI_BASE_URL='{url}'", f"export OPENAI_API_BASE='{url}'",
                   f"export LLM_API_BASE='{url}'",
                   f"export VIGIE_IA_MODELE='{modele}'", f"export OPENAI_MODEL='{modele}'",
                   f"export STRIX_LLM='openai/{modele}'"]
    elif modele:
        if "/" not in modele:
            modele = f"{prefixe}/{modele}"
        lignes += [f"export VIGIE_IA_MODELE='{modele}'", f"export STRIX_LLM='{modele}'"]
    chemin = fichier()
    os.makedirs(os.path.dirname(chemin), mode=0o700, exist_ok=True)
    descripteur = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descripteur, "w", encoding="utf-8") as f:
        f.write("\n".join(lignes) + "\n")
    os.chmod(chemin, 0o600)
    if fournisseur == "ollama":
        return (f"Ton IA locale est réglée (modèle {modele}). Les outils d'IA s'en "
                "servent, rien ne sort de cette machine.")
    return f"Clé {nom} enregistrée (finit par …{cle[-4:]}). Les outils d'IA s'en servent."


def effacer():
    try:
        os.remove(fichier())
        return "Clé d'IA effacée de cette machine."
    except FileNotFoundError:
        return "Aucune clé d'IA n'était enregistrée."


def environnement():
    """Les variables à donner aux outils d'IA (vide sans clé)."""
    cle = lire()
    if not cle:
        return {}
    variables = {FOURNISSEURS[cle["fournisseur"]][1]: cle["cle"], "LLM_API_KEY": cle["cle"]}
    if cle["fournisseur"] in COMPATIBLES:
        variables.update(OPENAI_BASE_URL=cle["url"], OPENAI_API_BASE=cle["url"],
                         LLM_API_BASE=cle["url"], OPENAI_MODEL=cle["modele"],
                         STRIX_LLM=f"openai/{cle['modele']}")
    elif cle["modele"]:
        variables["STRIX_LLM"] = cle["modele"]
    return variables


def resume():
    """Une ligne pour l'écran : quelle clé est enregistrée (sans la montrer)."""
    cle = lire()
    if not cle:
        return ""
    nom = FOURNISSEURS[cle["fournisseur"]][0]
    if cle["fournisseur"] == "ollama":
        texte = nom
    else:
        texte = f"{nom}, finit par …{cle['cle'][-4:]}"
    if cle["fournisseur"] == "compatible" and cle["url"]:
        texte += f", serveur {urllib.parse.urlsplit(cle['url']).hostname}"
    if cle["modele"]:
        texte += f", modèle {cle['modele']}"
    return texte
