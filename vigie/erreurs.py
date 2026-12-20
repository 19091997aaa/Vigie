"""Traduire en français simple les messages d'erreur (en anglais) des outils.

Les outils parlent anglais et technique (« Temporary failure in name resolution »,
« ModuleNotFoundError »…). Ici on reconnaît les messages les plus courants et on dit,
en une ou deux phrases, ce que ça veut dire et quoi faire. La sortie brute reste
toujours visible en dessous, pour qui veut le détail.

Deux usages :
  - expliquer(sortie)              : quand un outil lancé a échoué ;
  - expliquer_installation(raison) : quand l'installation d'un outil a raté
                                     (raison notée dans ~/vigie-installation.json).
"""
import re

# (motif, explication). L'ordre compte : du plus précis au plus général.
MOTIFS = [
    # --- Outils précis (avant les motifs généraux) ----------------------------
    (r"Please generate a new session by doing => ghunt login|GHuntInvalidSession",
     "La connexion de GHunt à Google n'est plus valable (Google la coupe de temps en "
     "temps). Refais l'étape « Relier GHunt à un compte Google » : clique sur GHunt dans "
     "la liste des outils, puis sur ce lien."),
    (r"permission denied while trying to connect to the docker",
     "Ton compte n'a pas encore le droit de se servir de Docker. Relance l'installeur de "
     "Vigie (il te donne ce droit), puis redémarre la machine."),
    (r"Cannot connect to the Docker daemon|Is the docker daemon running",
     "Docker est arrêté. Redémarre la machine (Docker démarre avec elle), puis réessaie."),
    (r"Please set \w+ in \.env",
     "L'outil attend un fichier de réglages (.env). Vigie le crée tout seul au prochain "
     "essai : réessaie."),
    (r"docker: '?compose'? is not a docker command|unknown (?:shorthand )?flag.*compose",
     "Le module « docker compose » manque. Relance l'installeur de Vigie : il l'ajoute."),
    (r"missing DNSPython",
     "dnstwist a été installé sans son module DNS (dnspython). Relancer l'installeur de "
     "Vigie : il l'ajoute tout seul. En attendant, Vigie le fait passer par le DNS de la "
     "machine, plus lent."),
    (r"undefined method [`']exists\?'",
     "Cette version de l'outil est trop ancienne pour le Ruby installé sur la machine "
     "(Ruby 3.2 et plus). Il faut une version plus récente de l'outil."),
    (r"Skipped .* due to errors|URL doesn't seem to be a webpage",
     "Arjun a renoncé : il n'a pas réussi à obtenir une réponse régulière de la page "
     "pendant son test de départ. En général, la cible a répondu trop lentement, a "
     "renvoyé une page qui change à chaque fois, ou bloque les robots. On peut "
     "réessayer : si ça recommence, viser une page précise du site (par exemple se "
     "terminant par « .php » ou « /api ») plutôt que l'accueil."),
    (r"Could not update TLD list",
     "SpiderFoot n'a pas pu démarrer : au début de chaque scan, il télécharge la liste "
     "officielle des extensions de domaines (.fr, .com…) sur publicsuffix.org, et ça n'a "
     "pas marché. Vérifie qu'Internet marche sur cet ordinateur, puis relance."),
    (r"'URLError' object has no attribute 'code'",
     "Metagoofil n'a pas réussi à joindre Google (Internet coupé, ou réseau qui bloque "
     "Google) et a planté au lieu de le dire. Vérifie qu'une recherche Google s'ouvre "
     "dans le navigateur, puis relance."),
    (r"Google is blocking you|HTTP Error 429|google\.com/sorry",
     "Google a bloqué la recherche automatique (trop de demandes venant de cet "
     "ordinateur). Attends une heure avant de relancer. En attendant, la même recherche "
     "se fait à la main dans Google : « site:ton-domaine.fr filetype:pdf »."),
    (r"require_relative.*cannot load such file -- /usr/(?:local/)?bin/lib/|"
     r"cannot load such file -- /usr/(?:local/)?bin/lib/",
     "Cet outil (souvent le WhatWeb d'Ubuntu) est mal installé : le paquet a posé le "
     "programme sans le dossier de ses morceaux (« lib »). Relance l'installeur de Vigie : "
     "il pose la version officielle complète."),
    (r"cannot load such file -- (?!/usr/(?:local/)?bin/lib/)",
     "Il manque à cet outil (écrit en Ruby) un morceau dont il a besoin. Relance "
     "l'installeur de Vigie : il le pose."),
    (r"Required module not found|Can't locate \S+\.pm in @INC",
     "Il manque à cet outil (écrit en Perl, comme Nikto) un morceau dont il a besoin. "
     "Relance l'installeur de Vigie : il pose les modules Perl manquants."),
    (r"invalid value \S+ for flag|flag provided but not defined",
     "L'outil n'a pas compris un réglage de sa ligne de lancement : c'est à corriger dans "
     "Vigie, pas ta cible. Montre le détail technique à Claude."),
    (r"has no attribute '?FancyURLopener|FancyURLopener",
     "Cet outil (souvent le dnsrecon d'Ubuntu) est trop ancien pour la version de Python "
     "de la machine : il utilise une fonction que Python 3.14 a retirée. Relance "
     "l'installeur de Vigie : il pose la version à jour depuis le dépôt officiel."),
    (r"Could not find (?:Chrome|Chromium|expected browser)|Failed to launch the browser|"
     r"Browser was not found|Run `?npx puppeteer browsers install",
     "L'outil ouvre le site dans Google Chrome (ou Chromium) et ne le trouve pas. "
     "Firefox ne convient pas : ces outils ne savent piloter que Chrome. Installe "
     "Google Chrome sur la machine (site officiel google.com/chrome), puis relance."),
    (r"No module named '?social[-_]analyzer|No module named '?([\w-]+-[\w-]+)'?",
     "La ligne de lancement appelait l'outil sous un nom de module Python impossible "
     "(avec un tiret). Ce n'est pas l'installation : la ligne est corrigée dans Vigie, "
     "mets Vigie à jour et relance."),
    # --- Réseau -----------------------------------------------------------
    (r"temporary failure in name resolution|could not resolve host|name or service not "
     r"known|nodename nor servname|getaddrinfo failed|no such host|NXDOMAIN|"
     r"failed to resolve|name resolution",
     "L'ordinateur n'arrive pas à traduire les noms de sites en adresses (problème de "
     "DNS). Soit Internet est coupé, soit le serveur DNS de la machine ne répond pas. "
     "Vérifie qu'un site s'ouvre dans le navigateur."),
    (r"network is unreachable|no route to host",
     "L'ordinateur n'a pas d'accès à Internet en ce moment (réseau injoignable)."),
    (r"connection refused|ECONNREFUSED",
     "Le site ou le service visé a refusé la connexion : il est éteint, ou il n'écoute "
     "pas à cet endroit."),
    (r"timed? ?out|ETIMEDOUT|deadline exceeded",
     "La cible a mis trop de temps à répondre. Elle est peut-être lente, protégée, ou "
     "Internet est lent. On peut réessayer plus tard."),
    (r"certificate verify failed|SSL: CERTIFICATE|x509: certificate|self[- ]signed certificate|certificate (?:has )?expired|CERTIFICATE_VERIFY_FAILED",
     "Le certificat de sécurité (le cadenas HTTPS) n'a pas pu être vérifié : il est "
     "expiré, mal posé, ou un appareil du réseau intercepte la connexion."),
    (r"\b429\b|too many requests|rate[- ]?limit",
     "Le site interrogé a dit « trop de demandes » : il limite le nombre de questions. "
     "Il faut attendre un peu avant de relancer."),
    (r"(?:HTTP|status|code|error|response)\D{0,15}\b(?:401|403)\b|\b(?:401|403) (?:Unauthori[sz]ed|Forbidden)|unauthori[sz]ed|forbidden|access denied",
     "Accès refusé par le site ou le service interrogé : il faut un compte, une clé, ou "
     "il bloque les robots."),
    (r"api[ _-]?key|apikey|api token|no token|missing (?:key|token)|credentials? "
     r"(?:not found|missing|required)",
     "L'outil demande une clé d'accès (clé API) à un service en ligne, qui n'est pas "
     "réglée. Sans elle, cette partie de l'outil ne marche pas."),
    # --- Droits, fichiers ---------------------------------------------------
    (r"must be run as root|requires root|run as root|operation not permitted|"
     r"you don't have permission|are you root",
     "L'outil demande les droits administrateur (root). Vigie ne les lui donne pas "
     "automatiquement, par sécurité."),
    (r"permission denied",
     "Permission refusée : l'outil n'a pas le droit de lire ou d'écrire à cet endroit."),
    (r"given phone number is not valid|invalid country code|not a number",
     "Le numéro n'est pas compris : tape-le au format international, avec l'indicatif "
     "du pays (par exemple +33612345678), ou un numéro français complet à 10 chiffres "
     "(06 12 34 56 78) : Vigie le convertit tout seul."),
    (r"Profile \S+ does not exist",
     "Aucun compte Instagram ne porte ce nom : vérifie l'orthographe du pseudo."),
    (r"user_agents\.txt",
     "Metagoofil cherche sa liste de navigateurs (user_agents.txt) hors de son dossier : "
     "Vigie lui en donne un désormais, relance-le."),
    (r"no such file or directory|file not found|FileNotFoundError|cannot open "
     r"(?:file|directory|the file|['\"/])|\b(?:file|directory|folder|path)\b[^\n]{0,80}"
     r"(?:does not exist|doesn't exist)",
     "L'outil cherche un fichier ou un dossier qui n'existe pas (sa configuration, ses "
     "règles, ou le fichier donné)."),
    (r"no space left on device",
     "Le disque est plein : il faut faire de la place avant de relancer."),
    (r"\bkilled\b|out of memory|MemoryError|cannot allocate memory|mémoire pleine",
     "L'ordinateur a manqué de mémoire vive et l'outil a été arrêté."),
    # --- Outil mal installé ------------------------------------------------
    (r"(?:ModuleNotFoundError: )?No module named '?[\w.]+'?(?![\w-])|ImportError",
     "L'outil est installé, mais il lui manque un morceau Python dont il a besoin. "
     "Il faut le réinstaller (relancer l'installeur de Vigie)."),
    (r"command not found|not found in \$?PATH|executable file not found",
     "L'outil essaie d'utiliser un autre programme qui n'est pas installé sur "
     "l'ordinateur."),
    (r"No Chrome installations found|CHROME_PATH|(?:chrome|chromium)[^\n]{0,60}"
     r"(?:not found|no such|could not|unable|failed to launch|cannot find)|"
     r"puppeteer[^\n]{0,60}(?:not found|failed)|browser[^\n]{0,30}(?:not found|launch)",
     "L'outil a besoin du navigateur Google Chrome (ou Chromium) pour fonctionner, et "
     "ne l'a pas trouvé."),
    # --- Mauvaise utilisation ------------------------------------------------
    (r"archivebox init|not a valid archivebox|no archivebox|archivebox.*(index|collection)",
     "ArchiveBox a besoin d'un dossier d'archives préparé avant tout (commande "
     "« archivebox init » dans un dossier vide). Et il archive des pages web : il "
     "attend une adresse de site complète, pas un pseudo."),
    (r"unrecognized arguments?|unknown (?:flag|option|command|shorthand)|invalid "
     r"(?:option|argument|choice)|no such option|error: argument|usage:",
     "L'outil n'a pas compris la façon dont il a été appelé (la ligne de lancement ne "
     "lui convient pas). Ce n'est pas ta cible qui est en cause : la ligne devinée par "
     "Vigie est à corriger."),
    (r"undefined method [`'](?:exists\?|untaint|taint)'",
     "L'outil est trop ancien pour la version de Ruby de la machine : il appelle une "
     "fonction que Ruby a retirée (cas de WhatWeb installé par apt sous Ubuntu). Vigie "
     "le relance avec un correctif ; sinon, installer la version du dépôt GitHub."),
    (r"wrong version number|handshake (?:failure|failed)|SSLError|SSLEOFError|"
     r"EOF occurred in violation|tlsv1 alert|ssl3_read_bytes",
     "La connexion chiffrée (HTTPS) avec le site a échoué pendant la mise en route. Le "
     "site parle peut-être un vieux chiffrement, ou un pare-feu coupe la connexion."),
    (r"connection reset|reset by peer|RemoteDisconnected|Connection aborted|"
     r"ECONNRESET|broken pipe",
     "Le site a coupé la connexion en plein milieu : protection contre les robots, ou "
     "serveur surchargé. On peut réessayer plus tard."),
    (r"captcha|bot detection|cloudflare|are you a robot|unusual traffic",
     "Le site interrogé a reconnu un robot et a bloqué la demande (page anti-robots). "
     "Ce n'est pas une panne de Vigie : il faut réessayer plus tard, ou vérifier à la main."),
    (r"ProxyError|proxy error|Unable to connect to proxy|Tunnel connection failed",
     "La connexion passe par un relais (proxy) qui a refusé ou qui ne répond pas. "
     "Vérifie les réglages réseau de la machine."),
    (r"HTTP Error 503|\b503 Service (?:Temporarily )?Unavailable|(?:Error|Erreur)\s*:\s*503\b",
     "Le site a répondu « indisponible pour le moment » (erreur 503) : son serveur est "
     "surchargé, en maintenance, ou une protection anti-robots (pare-feu) bloque l'outil. "
     "Ce n'est pas une panne de Vigie ni de l'outil : réessaie plus tard. Si le site "
     "s'ouvre normalement dans ton navigateur, c'est la protection anti-robots qui a dit "
     "non."),
    (r"HTTP Error 5(?!03)\d\d|\b5\d\d (?:Internal Server Error|Bad Gateway|"
     r"Gateway Time-?out)",
     "Le site ou le service interrogé est en panne de son côté (erreur 500). Rien à "
     "corriger chez toi : réessaie plus tard."),
    (r"HTTP Error 404|\b404 Not Found",
     "L'adresse demandée n'existe pas sur le site (erreur 404). Vérifie l'adresse tapée."),
    (r"JSONDecodeError|Expecting value: line|Unexpected token .* in JSON|invalid JSON",
     "L'outil a reçu une réponse qu'il n'a pas su lire (le site ou le service a renvoyé "
     "autre chose que prévu, souvent une page de blocage ou d'erreur)."),
    (r"SyntaxError|requires? (?:python|node(?:\.js)?) ?(?:>=? ?)?\d|unsupported "
     r"(?:python|node)|engine \"node\" is incompatible",
     "L'outil ne fonctionne pas avec la version de Python ou de Node installée sur "
     "l'ordinateur (trop récente ou trop ancienne). Relance l'installeur de Vigie."),
    (r"^panic:|goroutine \d+ \[|Segmentation fault|core dumped|SIGSEGV",
     "L'outil a planté net (erreur interne du programme). Ce n'est pas ta cible : "
     "réessaie une fois ; si ça recommence, montre le détail technique à Claude."),
    (r"not a valid (?:domain|url|host|target|hostname|ip|email|username)|invalid "
     r"(?:url|domain|host|hostname|target|input|ip address|email|username)",
     "L'outil refuse la cible qu'on lui a donnée : elle n'a pas le format qu'il attend. "
     "Vérifie son type (nom de domaine, adresse de site, pseudo, e-mail, numéro…)."),
    (r"Traceback \(most recent call last\)|^\s*from \S+:\d+:in [`']<main>'",
     "L'outil a planté pendant son travail (erreur interne du programme)."),
]

# Messages propres à l'INSTALLATION (rapport ~/vigie-installation.json).
MOTIFS_INSTALL = [
    (r"could not get lock|dpkg.*lock|unable to acquire the dpkg|lock-frontend",
     "Ubuntu était déjà en train d'installer ou de mettre à jour autre chose (mise à jour "
     "automatique) : l'installation a dû attendre son tour et a abandonné. Il suffit de "
     "relancer l'installeur un peu plus tard."),
    (r"\bbrew absent|brew: (?:command )?not found",
     "Homebrew (« brew ») est l'outil d'installation du Mac : il n'existe pas sur Ubuntu. "
     "C'est normal, ce n'est pas un vrai échec : sous Linux, Vigie passe par d'autres "
     "méthodes."),
    (r"\bpipx absent|pipx: (?:command )?not found",
     "pipx (qui installe les outils écrits en Python) n'est pas installé sur la machine."),
    (r"\bgo absent|go: (?:command )?not found",
     "Go (qui installe les outils écrits en langage Go) n'est pas installé sur la machine."),
    (r"\bnpm absent|npm: (?:command )?not found",
     "npm (qui installe les outils écrits en JavaScript) n'est pas installé sur la "
     "machine."),
    (r"\bsudo absent|a terminal is required|a password is required|sudo:.*password",
     "L'installation par apt demande le mot de passe administrateur, qui n'a pas pu être "
     "donné."),
    (r"ENOTEMPTY|EEXIST",
     "npm a trouvé le reste d'une installation précédente qui avait été coupée. Vigie "
     "retire ce reste et réessaie tout seul ; si ça recommence, relancer l'installeur."),
    (r"npm ERR!|npm error|ERESOLVE|EACCES",
     "npm (l'installeur des outils JavaScript) a échoué : version de Node trop ancienne, "
     "droits insuffisants ou paquet cassé."),
    (r"neither 'setup\.py' nor 'pyproject\.toml'|does not appear to be a python project|"
     r"not a valid editable requirement|no matching distribution|could not find a version",
     "Vigie a essayé d'installer l'outil comme un programme Python, mais ce n'en est pas "
     "un (ou pas sous cette forme). Cet outil s'installe autrement : voir sa "
     "documentation."),
    (r"no go files|go\.mod file not found|cannot find main module|is not a main package|"
     r"module .* found, but does not contain package|invalid version|unknown revision",
     "Vigie a essayé d'installer l'outil comme un programme Go, mais ce n'en est pas un "
     "(ou pas sous cette forme). Cet outil s'installe autrement : voir sa documentation."),
    (r"unable to locate package|has no installation candidate|E: Package",
     "Ce paquet n'existe pas dans les dépôts d'Ubuntu (il existe parfois seulement sur "
     "Kali Linux)."),
    (r"externally-managed-environment",
     "Ubuntu interdit d'installer des outils Python « en vrac » dans le système : il "
     "faut passer par pipx."),
    (r"à installer à la main",
     "Cet outil ne s'installe pas tout seul (serveur, outil Windows, paquet Kali, "
     "Kubernetes…). Ce n'est pas une panne : la raison exacte est écrite juste à côté."),
    (r"bibliothèque Python|No apps associated",
     "Ce paquet Python est une bibliothèque (une brique pour d'autres programmes) : il "
     "n'apporte aucune commande à lancer."),
    (r"Cannot determine package name|Check package spec",
     "L'outil est un simple script Python, pas un paquet installable par pipx : il faut "
     "le copier depuis son dépôt et le lancer depuis son dossier."),
    (r"pkg_resources",
     "Il manque au programme un module ancien (setuptools) que les versions récentes de "
     "Python ne fournissent plus d'office."),
    (r"aucune commande trouvée",
     "L'installation n'a laissé aucune commande à lancer : souvent le reste d'une "
     "installation coupée. Vigie retire ce reste et réinstalle l'outil tout seul."),
    (r"réinstallation avec Python [\d.]+ ratée",
     "Vigie a retiré l'installation en panne et a essayé de la refaire avec un Python 3.12 "
     "à part, sans succès : la raison est écrite juste à côté."),
    (r"lib(?:EGL|GL|xcb[\w-]*|xkbcommon[\w-]*)\.so|cannot open shared object file",
     "Il manque au programme une bibliothèque du système, souvent celle de l'affichage "
     "(appli à fenêtres comme Nebula). Elle est fournie avec Ubuntu « bureau » ; sans "
     "bureau, l'outil ne peut pas s'ouvrir."),
    (r"refusé par le processeur",
     "Le programme demande un processeur plus récent que celui de la machine (ou de la "
     "machine virtuelle) : il ne peut pas tourner ici."),
    (r"s'arrête sans aucun message",
     "Le programme s'arrête aussitôt sans rien dire : il attend sans doute une "
     "configuration (voir sa documentation)."),
    (r"Python 3\.12(?! ratée)",
     "Vigie a dû utiliser un Python 3.12 à part (celui de la machine est trop récent pour "
     "cet outil). C'est normal et sans risque pour le système."),
    (r"pas de dépôt|pas de méthode",
     "Vigie ne connaît aucune méthode d'installation automatique et sûre pour cet outil "
     "(pas de commande dans sa documentation). Il s'installe à la main."),
    (r"ne démarre pas",
     "L'installation a réussi, mais le programme ne démarre pas (il lui manque sans "
     "doute quelque chose)."),
    (r"dépassement",
     "L'installation a pris trop de temps et a été arrêtée (connexion lente ou outil "
     "très gros)."),
]


def _chercher(texte, motifs, maximum):
    trouve = []
    for motif, explication in motifs:
        if re.search(motif, texte or "", re.I | re.M) and explication not in trouve:
            trouve.append(explication)
            if len(trouve) >= maximum:
                break
    return trouve


# Lignes d'avertissement (Python « …Warning: », Node « (node:123) Warning ») : elles
# ne disent rien de la panne et trompaient la lecture (SSLyze : « _x509_store » dans un
# avertissement de la bibliothèque cryptography, lu comme un problème de certificat).
_AVERTISSEMENT = re.compile(r"^.*(?:\w*Warning:|\(node:\d+\) \w*Warning).*$\n?(?:^\s+\S.*$\n?)?",
                            re.M)


def sans_avertissements(texte):
    """Le texte sans les lignes d'avertissement (et la ligne de code qui les suit)."""
    return _AVERTISSEMENT.sub("", texte or "")


def expliquer(sortie, maximum=3):
    """Les explications en français des erreurs reconnues dans la sortie (peut être vide)."""
    trouve = _chercher(sans_avertissements(sortie), MOTIFS, maximum)
    # Un outil « mal installé » plante forcément : on ne redit pas « il a planté ».
    if any("mal installé" in t or "trop ancien" in t for t in trouve):
        trouve = [t for t in trouve if not t.startswith("L'outil a planté pendant")]
    return trouve


def message_cle(sortie):
    """La ligne où l'outil dit ce qui ne va pas (« Error: … », fin de trace Python…),
    ou "" : pour la montrer, entre guillemets, quand Vigie ne connaît pas le message."""
    from . import outils
    texte = sans_avertissements(sortie)
    cause = outils.ligne_erreur(texte)
    if cause:
        return cause[:200]
    lignes = [l.strip() for l in texte.splitlines() if l.strip()]
    for ligne in reversed(lignes):
        if re.search(r"\b(?:error|erreur|fatal|failed|invalid|unable|cannot|can't|not "
                     r"found|denied|refused|exception)\b", ligne, re.I):
            return ligne[:200]
    return lignes[-1][:200] if lignes else ""


def expliquer_installation(raison, maximum=4):
    """Les explications en français d'un échec d'installation (rapport d'installation)."""
    trouve = _chercher(raison, MOTIFS_INSTALL, maximum)
    if len(trouve) < maximum:
        for texte in _chercher(raison, MOTIFS, maximum - len(trouve)):
            if texte not in trouve:
                trouve.append(texte)
    return trouve
