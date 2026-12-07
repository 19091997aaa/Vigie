"""GHunt depuis Vigie : relier GHunt à un compte Google, puis lire ses résultats en français.

GHunt (github.com/mxrch/GHunt) dit ce que Google montre publiquement sur une adresse
e-mail rattachée à un compte Google : photo de profil, services utilisés, avis et photos
laissés sur Google Maps, agenda public, profil de jeux… Il ne marche qu'une fois RELIÉ à
un compte Google (sa commande « ghunt login ») : c'est ce que ce fichier rend simple.

Règles (demande d'Anass, 01/12/2026 : « quand j'appuie dessus, rien ne se passe ») :
  - la connexion se fait UNE fois, depuis la page « Relier GHunt à Google » (/ghunt),
    jamais en ligne de commande ;
  - on conseille un compte Google JETABLE, créé pour ça : GHunt garde sur cet ordinateur
    une clé qui ouvre ce compte (son fichier ~/.malfrats/ghunt/creds.m, droits 600).
    Vigie ne la recopie nulle part : ni dans son dossier, ni dans le dépôt, ni à l'écran ;
  - ce que GHunt écrit pendant la connexion contient cette clé : Vigie ne l'affiche
    jamais, même dans « Détail technique » (seulement le nom du compte relié) ;
  - GHunt cherche des informations sur une PERSONNE : il ne part qu'avec la case
    « j'ai son accord écrit (ou c'est moi) » cochée, notée au journal. Jamais dans le
    diagnostic gratuit à froid ni en automatique (règles d'or).

On lit la sortie TEXTE de GHunt, pas son option --json : en version 2.3.4, --json plante
à la fin (variables « photos » et « reviews » jamais définies dans son module email).
"""
import base64
import binascii
import datetime
import json
import os
import re
import shutil
import subprocess
import threading

from . import outils

COMMANDE = "ghunt"
# Là où GHunt range sa connexion (objects/base.py de GHunt : ~/.malfrats/ghunt/creds.m).
FICHIER = "~/.malfrats/ghunt/creds.m"
# Ce que Vigie note de la connexion : le nom et l'adresse du compte relié, la date.
# Rien de secret (aucune clé).
NOTE = "~/.config/vigie/ghunt.json"

ACCORD = ("J'ai l'accord écrit de la personne à qui appartient cette adresse (ou c'est la "
          "mienne) pour chercher ce que Google montre d'elle.")

LIEN_EXTENSION = "https://github.com/mxrch/ghunt_companion"
LIEN_COMPTE = "https://accounts.google.com/signup"

# L'extension a quelques minutes pour envoyer la connexion en « mode écoute ».
ATTENTE_EXTENSION = 10 * 60


class Refus(outils.ControleImpossible):
    """La connexion ou le lancement ne peut pas se faire, raison en français."""


def _chemin(chemin):
    return os.path.expanduser(chemin)


# ---------------------------------------------------------------------------
# Où en est la connexion

def connecte(fichier=None):
    """True si GHunt a une connexion enregistrée et complète sur cet ordinateur.
    (Elle peut avoir expiré chez Google : on le saura au lancement.)"""
    chemin = _chemin(fichier or FICHIER)
    try:
        with open(chemin, encoding="utf-8") as lu:
            donnees = json.loads(base64.b64decode(lu.read()).decode())
    except (OSError, ValueError, binascii.Error, UnicodeDecodeError):
        return False
    return bool(isinstance(donnees, dict) and donnees.get("cookies") and donnees.get("osids")
                and (donnees.get("android") or {}).get("master_token"))


def compte_relie(note=None):
    """{"nom", "email", "depuis"} du compte relié (noté par Vigie), ou {}."""
    try:
        with open(_chemin(note or NOTE), encoding="utf-8") as lu:
            donnees = json.load(lu)
        return donnees if isinstance(donnees, dict) else {}
    except (OSError, ValueError):
        return {}


def _noter(nom, email, note=None):
    chemin = _chemin(note or NOTE)
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    with open(chemin, "w", encoding="utf-8") as fichier:
        json.dump({"nom": nom, "email": email,
                   "depuis": datetime.date.today().strftime("%d/%m/%Y")},
                  fichier, ensure_ascii=False)


def _proteger(fichier=None):
    """La connexion de GHunt ouvre le compte Google : lisible par ce compte seulement."""
    chemin = _chemin(fichier or FICHIER)
    try:
        os.chmod(os.path.dirname(chemin), 0o700)
        os.chmod(chemin, 0o600)
    except OSError:
        pass


def commande():
    """Le chemin de GHunt sur cette machine, ou None."""
    return shutil.which(COMMANDE, path=outils.chemin_recherche())


# ---------------------------------------------------------------------------
# Relier GHunt à un compte Google

_SECRETS = re.compile(r"(oauth2_4/|aas_et/|ya29\.)[\w./=+-]+|[A-Za-z0-9+/=_-]{60,}")


def cacher_secrets(texte):
    """Retire de la sortie de « ghunt login » tout ce qui ressemble à une clé."""
    return _SECRETS.sub("[caché par Vigie]", texte or "")


def verifier_texte(texte):
    """Le long texte copié depuis l'extension GHunt Companion. Renvoie le texte nettoyé ;
    lève Refus (en français) si ce n'est pas lui."""
    texte = re.sub(r"\s+", "", texte or "")
    if not texte:
        raise Refus("Colle d'abord le long texte copié depuis l'extension GHunt Companion.")
    if len(texte) > 20000:
        raise Refus("Ce texte est beaucoup trop long : ce n'est pas celui de l'extension "
                    "GHunt Companion.")
    try:
        donnees = json.loads(base64.b64decode(texte, validate=True).decode())
    except (ValueError, binascii.Error, UnicodeDecodeError):
        raise Refus("Ce texte n'est pas celui de l'extension GHunt Companion. Dans "
                    "l'extension, copie le texte de connexion en entier (il est long, "
                    "c'est normal), puis colle-le ici.") from None
    if not isinstance(donnees, dict) or not donnees.get("oauth_token"):
        raise Refus("Ce texte vient bien d'une extension, mais il ne contient pas la "
                    "connexion Google attendue. Reconnecte-toi au compte Google jetable "
                    "dans le navigateur, puis recopie le texte depuis l'extension.")
    return texte


def _sauver_ancienne(fichier=None):
    chemin = _chemin(fichier or FICHIER)
    copie = chemin + ".vigie-avant"
    if os.path.isfile(chemin):
        shutil.copy2(chemin, copie)
        return copie
    return None


def _remettre_ancienne(copie, fichier=None):
    """Une nouvelle connexion a raté : on remet l'ancienne, pour ne rien perdre."""
    if copie and os.path.isfile(copie):
        shutil.move(copie, _chemin(fichier or FICHIER))
        _proteger(fichier)


def _oublier_copie(copie):
    if copie and os.path.isfile(copie):
        os.remove(copie)


def _effacer(programme, delai=60):
    """« ghunt login --clean » : GHunt efface lui-même sa connexion."""
    subprocess.run([programme, "login", "--clean"], capture_output=True, text=True,
                   timeout=delai, stdin=subprocess.DEVNULL, env=_environnement())


def _environnement():
    return {**os.environ, "PATH": outils.chemin_recherche(), "PYTHONUNBUFFERED": "1",
            "NO_COLOR": "1", "TERM": "dumb"}


def lire_connexion(sortie):
    """Ce que dit « ghunt login » à la fin. Renvoie (réussi, nom, email, raison)."""
    texte = outils.sans_couleurs(sortie or "")
    nom = re.search(r"^Name\s*:\s*(.+)$", texte, re.M)
    email = re.search(r"^Email\s*:\s*(\S+)$", texte, re.M)
    reussi = bool(re.search(r"Creds have been saved|Cookies and osids generated", texte))
    return (reussi, nom.group(1).strip() if nom else "",
            email.group(1).strip() if email else "", "" if reussi else raison_echec(texte))


def raison_echec(texte):
    """Pourquoi « ghunt login » a raté, en français."""
    texte = texte or ""
    if re.search(r"BadAuthentication|invalid_grant|oauth.*(expired|invalid)|"
                 r"NeedsBrowser|Error\s*=?\s*BadAuth", texte, re.I):
        return ("Google a refusé la connexion : le texte de l'extension n'est valable que "
                "quelques minutes. Recopie-le depuis l'extension et colle-le tout de suite.")
    if re.search(r"Temporary failure in name resolution|ConnectError|Network is unreachable|"
                 r"timed out", texte, re.I):
        return ("GHunt n'a pas réussi à joindre Google. Vérifie qu'Internet marche sur cet "
                "ordinateur, puis recommence.")
    if re.search(r"Address already in use", texte, re.I):
        return ("Une autre attente de l'extension tourne déjà sur cet ordinateur. Attends "
                "une minute, puis recommence.")
    from . import erreurs
    # « ghunt login » commence toujours par « No stored session found » (normal, Vigie
    # vient d'effacer l'ancienne) : ce n'est pas la raison de l'échec.
    texte = re.sub(r"^.*(No stored session found|Stored session is).*$", "", texte,
                   flags=re.M)
    connues = erreurs.expliquer(texte)
    if connues:
        return " ".join(connues)
    cle = cacher_secrets(erreurs.message_cle(texte))
    return ("GHunt n'a pas pu enregistrer la connexion."
            + (f" Son message (en anglais) : « {cle} »." if cle else ""))


def relier(texte, programme=None, fichier=None, note=None, delai=120):
    """Relie GHunt au compte Google avec le texte copié depuis l'extension (choix 2 de
    « ghunt login »). Le texte part par l'entrée de GHunt, jamais sur une ligne de
    commande ni dans un fichier de Vigie. Renvoie la phrase de réussite ; lève Refus."""
    texte = verifier_texte(texte)
    programme = programme or commande()
    if not programme:
        raise Refus("GHunt n'est pas installé sur cet ordinateur. Relance l'installeur de "
                    "Vigie (le fichier « installer-… » à double-cliquer).")
    copie = _sauver_ancienne(fichier)
    try:
        _effacer(programme)
        fini = subprocess.run([programme, "login"], input=f"2\n{texte}\n",
                              capture_output=True, text=True, timeout=delai,
                              env=_environnement())
        sortie = (fini.stdout or "") + "\n" + (fini.stderr or "")
    except subprocess.TimeoutExpired:
        _remettre_ancienne(copie, fichier)
        raise Refus("GHunt n'a pas fini de se connecter à temps (2 minutes). Vérifie "
                    "Internet, puis recommence.") from None
    except OSError as erreur:
        _remettre_ancienne(copie, fichier)
        raise Refus(f"GHunt n'a pas pu démarrer ({erreur.strerror or erreur}).") from None
    return _conclure(sortie, copie, fichier, note)


def _conclure(sortie, copie, fichier=None, note=None):
    reussi, nom, email, raison = lire_connexion(sortie)
    if not reussi or not connecte(fichier):
        _remettre_ancienne(copie, fichier)
        raise Refus(raison or "GHunt n'a pas pu enregistrer la connexion.")
    _oublier_copie(copie)
    _proteger(fichier)
    _noter(nom, email, note)
    qui = " ".join(x for x in (nom, f"({email})" if email else "") if x)
    return ("C'est fait : GHunt est relié au compte Google " + (qui or "choisi")
            + ". Tu n'auras plus à le refaire, sauf si Google coupe la connexion (Vigie te "
            "le dira).")


# Attente de l'extension en « mode écoute » (choix 1 de « ghunt login ») : GHunt ouvre
# une petite porte sur cet ordinateur seulement (127.0.0.1:60067) et attend que
# l'extension lui envoie la connexion. Une seule attente à la fois.
ECOUTE = {"etat": "", "message": "", "processus": None}
_VERROU = threading.Lock()


def ecouter(programme=None, fichier=None, note=None, delai=ATTENTE_EXTENSION):
    """Démarre l'attente de l'extension en arrière-plan. Lève Refus."""
    programme = programme or commande()
    if not programme:
        raise Refus("GHunt n'est pas installé sur cet ordinateur. Relance l'installeur de "
                    "Vigie (le fichier « installer-… » à double-cliquer).")
    with _VERROU:
        if ECOUTE["etat"] == "attente":
            return
        ECOUTE.update(etat="attente", message="", processus=None)
    copie = _sauver_ancienne(fichier)
    try:
        _effacer(programme)
        processus = subprocess.Popen([programme, "login"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, env=_environnement())
        processus.stdin.write("1\n")
        processus.stdin.flush()
    except OSError as erreur:
        _remettre_ancienne(copie, fichier)
        with _VERROU:
            ECOUTE.update(etat="rate", message=f"GHunt n'a pas pu démarrer ({erreur}).")
        raise Refus(ECOUTE["message"]) from None
    ECOUTE["processus"] = processus

    def attendre():
        try:
            sortie, _ = processus.communicate(timeout=delai)
        except subprocess.TimeoutExpired:
            processus.kill()
            processus.communicate()
            _remettre_ancienne(copie, fichier)
            with _VERROU:
                if ECOUTE["etat"] == "attente":
                    ECOUTE.update(etat="rate", message=(
                        "L'extension n'a rien envoyé en 10 minutes. Recommence : clique sur "
                        "« Attendre l'extension », puis tout de suite sur le bouton de "
                        "l'extension."))
            return
        if ECOUTE["etat"] == "annule":
            _remettre_ancienne(copie, fichier)
            return
        try:
            phrase = _conclure(sortie, copie, fichier, note)
            with _VERROU:
                ECOUTE.update(etat="fait", message=phrase)
        except Refus as erreur:
            with _VERROU:
                ECOUTE.update(etat="rate", message=str(erreur))
    threading.Thread(target=attendre, daemon=True).start()


def annuler_ecoute():
    with _VERROU:
        processus = ECOUTE.get("processus")
        if ECOUTE["etat"] != "attente" or processus is None:
            return
        ECOUTE.update(etat="annule", message="Attente arrêtée. Rien n'a changé.")
    try:
        processus.kill()
    except OSError:
        pass


def delier(programme=None, note=None):
    """Efface la connexion de GHunt (et la note de Vigie)."""
    programme = programme or commande()
    if programme:
        try:
            _effacer(programme)
        except (OSError, subprocess.TimeoutExpired):
            pass
    try:
        os.remove(_chemin(note or NOTE))
    except OSError:
        pass
    return ("GHunt n'est plus relié à aucun compte Google. Pense aussi à supprimer le "
            "compte jetable si tu ne t'en sers plus.")


# ---------------------------------------------------------------------------
# Lire ce que GHunt a trouvé

_SERVICES = {"youtube": "YouTube", "maps": "Google Maps", "photos": "Google Photos",
             "calendar": "Agenda Google", "drive": "Google Drive", "meet": "Google Meet",
             "chat": "Google Chat", "gmail": "Gmail", "play": "Google Play",
             "playgames": "Google Play Jeux", "news": "Google Actualités"}
_STATS = {"reviews": "avis", "ratings": "notes", "photos": "photos", "answers": "réponses",
          "edits": "modifications de lieux", "places added": "lieux ajoutés",
          "videos": "vidéos", "q&a": "questions-réponses"}


def lire(sortie):
    """Les faits de la sortie de « ghunt email », ou None si ce n'est pas une sortie de
    GHunt. Ne garde jamais l'adresse ni les liens des photos."""
    texte = outils.sans_couleurs(sortie or "")
    if re.search(r"The target wasn't found|does not match a public Google Account", texte):
        return {"trouve": False}
    if not re.search(r"Gaia ID\s*:|Google Account data", texte):
        return None
    faits = {"trouve": True}
    faits["photo"] = bool(re.search(r"Custom profile picture", texte))
    faits["couverture"] = bool(re.search(r"Custom cover picture", texte))
    edition = re.search(r"Last profile edit\s*:\s*(\d{4})/(\d{2})/(\d{2})", texte)
    if edition:
        faits["modifie"] = f"{edition.group(3)}/{edition.group(2)}/{edition.group(1)}"
    faits["entreprise"] = bool(re.search(r"Entreprise User\s*:\s*True", texte)
                               or re.search(r"GOOGLE_APPS_USER", texte))
    services = []
    bloc = re.search(r"Activated Google services\s*:\s*\n((?:\s*-\s*.+\n?)+)", texte)
    if bloc:
        for ligne in bloc.group(1).splitlines():
            nom = ligne.strip().lstrip("-").strip()
            if nom:
                services.append(_SERVICES.get(nom.lower().replace(" ", ""), nom))
    faits["services"] = services
    faits["jeux"] = bool(re.search(r"Found player profile", texte))
    faits["jeux_public"] = bool(re.search(r"Profile is public", texte))
    faits["ip_bloquee"] = bool(re.search(r"Your IP has been blocked by Google", texte))
    stats = {}
    bloc = re.search(r"\[Statistics\]\s*\n((?:[^\n:]+ : \d+\n?)+)", texte)
    if bloc:
        for nom, nombre in re.findall(r"^([^\n:]+?) : (\d+)$", bloc.group(1), re.M):
            if int(nombre):
                stats[_STATS.get(nom.strip().lower(), nom.strip().lower())] = int(nombre)
    faits["maps"] = stats
    faits["avis_prives"] = bool(re.search(r"Reviews are private", texte))
    faits["agenda"] = bool(re.search(r"Public Google Calendar found", texte))
    evenements = re.search(r"(\d+) events? dumped", texte)
    faits["evenements"] = int(evenements.group(1)) if evenements else 0
    return faits


def session_perdue(texte):
    """True si GHunt dit que sa connexion à Google n'est plus bonne."""
    return bool(re.search(r"ghunt login|No stored session found|Stored session is "
                          r"(corrupted|incomplete)|GHuntInvalidSession", texte or ""))


PHRASE_SESSION = ("La connexion de GHunt à Google n'est plus valable (Google la coupe de "
                  "temps en temps). Refais l'étape « Relier GHunt à un compte Google » : "
                  "clique sur GHunt dans la liste des outils, puis sur ce lien.")


def lecture(sortie, cible):
    """La lecture simple pour lectures.LECTURES : (ligne 1, ligne 2, puces, clés)."""
    faits = lire(sortie)
    if faits is None:
        return None
    if not faits["trouve"]:
        return (f"Aucun compte Google public n'est rattaché à {cible}.",
                "Google ne montre rien de cette adresse : il n'y a rien à corriger ici.",
                [], [])
    montre, cles = [], []
    if faits["photo"]:
        montre.append("une photo de profil (visible par n'importe qui)")
        cles.append("google_photo")
    if faits["maps"]:
        detail = ", ".join(f"{n} {quoi}" for quoi, n in faits["maps"].items())
        montre.append(f"son activité sur Google Maps ({detail})")
        cles.append("google_avis")
    if faits["agenda"]:
        montre.append("un agenda public"
                      + (f" ({faits['evenements']} rendez-vous lisibles)"
                         if faits["evenements"] else ""))
        cles.append("google_agenda")
    if faits["jeux"]:
        montre.append("un profil de jeux Google Play"
                      + (" public" if faits["jeux_public"] else ""))
    puces = []
    if faits["services"]:
        puces.append("Services Google utilisés : " + ", ".join(faits["services"]) + ".")
    if faits.get("modifie"):
        puces.append(f"Profil modifié pour la dernière fois le {faits['modifie']}.")
    if faits["entreprise"]:
        puces.append("C'est un compte professionnel (Google Workspace) : l'adresse est "
                     "gérée par une entreprise.")
    if faits["photo"]:
        puces.append("Photo de profil personnalisée : elle permet de reconnaître la "
                     "personne (lien dans « Détail technique »).")
    if faits["maps"]:
        puces.append("Avis et photos Google Maps publics : ils montrent les lieux où la "
                     "personne est allée (page « contrib » dans « Détail technique »).")
    elif faits["avis_prives"]:
        puces.append("Ses avis Google Maps sont privés : bien.")
    if faits["agenda"]:
        puces.append("Agenda public : n'importe qui peut lire ses rendez-vous.")
    if faits["ip_bloquee"]:
        puces.append("Google a freiné la lecture de Google Maps (trop de demandes) : cette "
                     "partie n'a pas pu être vérifiée. Réessaie dans une heure.")
    cles.insert(0, "google_dirigeant")
    if montre:
        return (f"Un compte Google est rattaché à {cible}, et Google en montre : "
                + "; ".join(montre) + ".",
                "Un inconnu peut s'en servir pour connaître la personne (visage, lieux "
                "fréquentés, emploi du temps) et rendre une arnaque plus crédible.",
                puces, cles)
    return (f"Un compte Google est rattaché à {cible}, mais Google n'en montre presque rien.",
            "Pas de photo, pas d'avis Maps, pas d'agenda public : ce compte est discret. "
            "Il reste une cible de faux mails « Google ».", puces, cles)
