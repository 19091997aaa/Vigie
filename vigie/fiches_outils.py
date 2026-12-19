"""La fiche « en clair » de chaque outil lançable seul : à quoi il sert, ce qu'il attend.

But : quand Anass lance un outil depuis « Lancer un outil », il doit comprendre tout
seul, en français, pourquoi ça marche ou pourquoi ça ne marche pas. Pour ça, Vigie
doit savoir, pour chaque outil :
  - à quoi il sert (une phrase simple) ;
  - quel genre de cible il attend (domaine, adresse de site, pseudo, e-mail,
    téléphone, fichier, dossier… ou aucune) ;
  - s'il se lance vraiment « sur une cible » ou si c'est autre chose : un service qui
    tourne en permanence (Pi-hole), un logiciel à fenêtres (Ghidra), un outil
    Windows, une capture réseau, un jeu de règles, un outil qui demande un compte…
  - éventuellement la bonne ligne de lancement, quand celle devinée du catalogue
    est fausse.

Ce fichier ne lance rien : il décrit. lancer_seul.py s'en sert pour vérifier la cible
AVANT de lancer, et expliquer en français si elle ne colle pas.
"""
import ipaddress
import os
import re
import sys

from . import spiderfoot, zap

# ---------------------------------------------------------------------------
# Les genres de cible, avec un exemple pour guider.
CIBLES = {
    "domaine": ("un nom de domaine", "exemple.fr"),
    "url": ("l'adresse d'un site", "https://exemple.fr"),
    "pseudo": ("un pseudo", "jean_dupont"),
    "email": ("une adresse e-mail", "contact@exemple.fr"),
    "domaine_ou_email": ("un nom de domaine ou une adresse e-mail", "exemple.fr"),
    "pseudo_ou_email": ("un pseudo ou une adresse e-mail", "jean_dupont"),
    "telephone": ("un numéro de téléphone", "+33612345678"),
    "fichier": ("un fichier sur cet ordinateur", "/home/moi/photo.jpg"),
    "dossier": ("un dossier sur cet ordinateur", "/home/moi/projet"),
    "aucune": ("rien (il analyse cet ordinateur)", ""),
}

# Les façons dont un outil peut (ou non) se lancer depuis Vigie.
#   cible      : une commande sur une cible -> Vigie le lance.
#   service    : un serveur qui tourne en permanence -> à installer, pas à « lancer ».
#   appli      : un logiciel à fenêtres ou une appli web -> on l'ouvre à la main.
#   windows    : ne tourne que sous Windows.
#   capture    : écoute une carte réseau, droits administrateur -> à la main.
#   ressource  : pas un programme, des règles/configs pour un autre outil.
#   compte     : demande un compte ou une clé avant tout lancement.
#   a_la_main  : demande une préparation (règles, configuration…) -> à la main.
#   agent      : une compétence pour assistant IA, pas un programme.
MODES = ("cible", "service", "appli", "windows", "capture", "ressource", "compte",
         "a_la_main", "agent")


def _f(role, cible="aucune", mode="cible", prealable="", ligne=None, delai=None):
    """delai : temps maximum en secondes, pour un outil plus long que les 5 minutes
    habituelles (SpiderFoot : 10 min) ; au-delà, Vigie l'arrête et garde
    ce qu'il a déjà trouvé."""
    return {"role": role, "cible": cible, "mode": mode, "prealable": prealable,
            "ligne": ligne, "delai": delai}


# Clé = nom du registre en minuscules.
FICHES = {
    # --- OSINT : pseudos, e-mails, téléphones -------------------------------
    # --print-all : Sherlock dit aussi où le pseudo N'EST PAS (Anass, 30/11/2026 : « où
    # on me voit, où on ne me voit pas »).
    "sherlock": _f("cherche sur quels sites (réseaux sociaux, forums…) un pseudo existe",
                   "pseudo", ligne=["sherlock", "{cible}", "--print-all", "--no-color"]),
    # Consensus (07/12/2026) : 19 outils réunis (Sherlock, Maigret, WhatsMyName…), sans
    # doublon. --jsonl = une ligne par compte trouvé, au fil de l'eau ; --no-breach : jamais
    # de recherche de fuites (règles d'or) ; --no-extract : pas de noms ni de biographies
    # recopiés ; --top 3000 : les 3 000 sites les plus utiles (le tout = 12 000, trop long).
    # Jamais --allow-loud (préviendrait la personne), --ai, ni -r (suivrait d'autres gens).
    "consensus": _f("cherche un pseudo sur des milliers de sites en réunissant 19 outils "
                    "(Sherlock, Maigret, WhatsMyName…), sans doublon et en disant si chaque "
                    "compte est sûr ou à vérifier (marche aussi sur une adresse e-mail)",
                    "pseudo_ou_email",
                    ligne=["consensus", "scan", "username:{cible}", "--jsonl", "--no-breach",
                           "--no-extract", "--top", "3000", "--timeout", "15",
                           "--no-update-check", "--no-color", "--no-footer",
                           "--no-animation"], delai=15 * 60),
    "maigret": _f("cherche un pseudo sur des milliers de sites et rassemble ce qui est "
                  "public sur la personne", "pseudo"),
    # « python3 -m social-analyzer » (deviné) ne marche pas : un nom de module ne peut pas
    # contenir de tiret -> « No module named » (VM, 30/11/2026). Ligne du diagnostic.
    "social analyzer": _f("cherche un pseudo sur les réseaux sociaux et évalue si les "
                          "profils trouvés sont bien la même personne", "pseudo",
                          ligne=["social-analyzer", "--username", "{cible}", "--mode", "fast",
                                 "--filter", "good", "--method", "find", "--top", "100"]),
    "user-scanner": _f("vérifie sur quels sites un pseudo est déjà pris", "pseudo",
                       ligne=["user-scanner", "-u", "{cible}", "-v", "--all",
                             "-t", "15", "-C", "20"]),
    "instaloader": _f("télécharge les photos et infos publiques d'un compte Instagram",
                      "pseudo", ligne=["instaloader", "{cible}"]),
    # -NP : jamais de demande de « mot de passe oublié » (elle préviendrait la personne).
    # Blackbird (01/12/2026) : sur quels sites une adresse a un compte (listes WhatsMyName).
    # --no-nsfw : pas de sites pour adultes ; le lanceur se place dans son dossier (il y lit
    # ses listes de sites). Jamais --dump (copie des pages) ni --ai (envoie à un service).
    "blackbird": _f("cherche sur quels sites une adresse e-mail a servi à créer un compte",
                    "email", ligne=["blackbird", "-e", "{cible}", "--no-nsfw",
                                    "--timeout", "20"], delai=6 * 60),
    "holehe": _f("vérifie sur quels sites une adresse e-mail a servi à créer un compte",
                 "email", ligne=["holehe", "{cible}", "--no-color", "--no-clear", "-NP"]),
    # Relié une fois à un compte Google jetable depuis la page /ghunt (ghunt.py), puis
    # lancé ici avec l'accord écrit de la personne (Anass, 01/12/2026). Sortie texte :
    # --json plante en 2.3.4.
    "ghunt": _f("cherche ce que Google montre publiquement sur une adresse Gmail (photo, "
                "avis Google Maps, agenda public, services utilisés)", "email",
                ligne=["ghunt", "email", "{cible}"], delai=5 * 60),
    "toutatis": _f("extrait l'e-mail et le téléphone partiels d'un compte Instagram",
                   "pseudo", "compte",
                   "il faut un identifiant de session Instagram (être connecté à un compte "
                   "Instagram), ce que Vigie ne fait pas"),
    "phoneinfoga": _f("dit à quel opérateur et à quel pays appartient un numéro de "
                      "téléphone, et cherche ses traces publiques", "telephone",
                      ligne=["phoneinfoga", "scan", "-n", "{cible}"]),
    # --- OSINT : domaines et sites ------------------------------------------
    "theharvester": _f("cherche les adresses e-mail et sous-domaines publics d'un domaine",
                       "domaine"),
    # -u : sans lui, Metagoofil lit « user_agents.txt » dans le dossier où on le lance et
    # s'arrête (« fichier introuvable ») hors de son dossier (Anass, 30/11/2026).
    "metagoofil": _f("cherche les documents publics (PDF, Word, Excel) d'un domaine",
                     "domaine", ligne=["metagoofil", "-d", "{cible}", "-t", "pdf,doc,xls",
                                       "-l", "40", "-u", "Mozilla/5.0 (X11; Linux x86_64; "
                                       "rv:128.0) Gecko/20100101 Firefox/128.0"],
                     delai=10 * 60),
    "owasp amass": _f("liste les sous-domaines d'un domaine", "domaine"),
    "subfinder": _f("liste les sous-domaines d'un domaine à partir de sources publiques",
                    "domaine"),
    "dnstwist": _f("cherche les faux domaines qui imitent le vôtre (typosquatting)",
                   "domaine"),
    "dnsrecon": _f("lit les réglages DNS publics d'un domaine", "domaine"),
    "dnsx": _f("vérifie quels noms d'un domaine répondent vraiment", "domaine"),
    # --check-mx-tls : checkdmarc ouvre aussi une connexion normale avec chaque serveur
    # de réception (comme le ferait n'importe quel serveur qui vous écrit) pour voir s'il
    # chiffre (STARTTLS) et si son certificat est bon. Aucun e-mail envoyé. Le domaine
    # d'abord : -n avale tout ce qui le suit. Résolveurs publics (box lente).
    "checkdmarc": _f("vérifie si les e-mails d'un domaine peuvent être usurpés (SPF, "
                     "DMARC, MTA-STS, DNSSEC) et si les serveurs mail chiffrent", "domaine",
                     ligne=["checkdmarc", "{cible}", "--check-mx-tls", "-t", "5",
                            "--retries", "1", "-n", "8.8.8.8", "1.1.1.1"],
                     delai=4 * 60),
    # Contrôle de Vigie (vigie/messagerie.py) : signature DKIM et listes noires.
    "vigie e-mails": _f("cherche la signature des e-mails (DKIM) et vérifie que les "
                        "serveurs mail ne sont pas sur une liste noire de spam", "domaine",
                        ligne=[sys.executable, "-m", "vigie", "messagerie", "{cible}"],
                        delai=3 * 60),
    # Have I Been Pwned (vigie/fuites.py) : sans clé pour le domaine, clé facultative pour
    # une adresse. Jamais une donnée de fuite recopiée : nom, date, genre de données.
    "have i been pwned": _f("vérifie si le site du domaine a lui-même été piraté et ses "
                            "données publiées (liste publique Have I Been Pwned)", "domaine",
                            ligne=[sys.executable, "-m", "vigie", "fuites", "{cible}"],
                            delai=60),
    "have i been pwned (adresse)": _f("vérifie si une adresse e-mail apparaît dans une fuite "
                                      "de données connue (clé Have I Been Pwned)", "email",
                                      ligne=[sys.executable, "-m", "vigie", "fuites",
                                             "{cible}"], delai=60),
    # Recherche dark web limitée (vigie/darkweb.py, 07/12/2026) : jamais une donnée volée
    # gardée (titres masqués, genre de page, nombre d'indices).
    "robin (dark web)": _f("cherche avec une IA (Ollama) si un domaine ou une adresse est "
                           "cité sur le dark web, par Tor", "domaine_ou_email",
                           ligne=[sys.executable, "-m", "vigie", "darkweb", "robin",
                                  "{cible}"], delai=16 * 60),
    "darkdump (dark web)": _f("cherche sur le moteur .onion Ahmia, par Tor, si un domaine ou une "
                   "adresse apparaît dans des fuites", "domaine_ou_email",
                   ligne=[sys.executable, "-m", "vigie", "darkweb", "darkdump", "{cible}"],
                   delai=16 * 60),
    # Darkdump du catalogue : jamais lancé tel quel (registre.DARKWEB) ; Vigie passe par
    # « Darkdump (dark web) » ci-dessus, qui ne garde aucune donnée volée.
    "darkdump": _f("cherche sur le moteur .onion Ahmia, par Tor, si un domaine ou une "
                   "adresse apparaît dans des fuites (seulement dans le combo « Fuites de "
                   "données »)", "domaine_ou_email", mode="a_la_main"),
    "gau": _f("retrouve les anciennes adresses de pages d'un site dans les archives "
              "d'Internet", "domaine"),
    "httpx": _f("vérifie si un site répond et relève son titre et sa technologie", "url"),
    "whatweb": _f("reconnaît les technologies d'un site (WordPress, serveur…)", "url"),
    "arjun": _f("découvre les paramètres cachés qu'une page accepte (utile pour trouver "
                "des entrées oubliées sur un endpoint)", "url",
                ligne=["arjun", "-u", "{cible}", "--stable"]),
    # SpiderFoot : version RAPIDE ici (21 sources, 10 min max, spiderfoot.py) ; les 25
    # sources (20 min max) passent par le « Diagnostic approfondi » des Combos. Sortie
    # JSON traduite. Son interface web s'ouvre aussi depuis « Ouvrir un outil ».
    "spiderfoot": _f("rassemble en un seul passage ce que les sources publiques les plus "
                     "rapides savent d'un domaine (DNS, propriétaire, hébergeur, "
                     "certificats, listes noires) ; coupé au bout de 10 minutes en gardant "
                     "ce qui est trouvé", "domaine",
                     ligne=spiderfoot.ligne(), delai=spiderfoot.DELAI),
    # --- Scanners web (actifs/offensifs : seulement sur tes propres cibles) --
    # ZAP sans fenêtre : parcours du site + lecture passive, sans attaque (zap.py). Son
    # rapport JSON est traduit et fusionné dans le bilan de la cible.
    "owasp zap": _f("parcourt le site comme un visiteur et relève ses défauts de réglage "
                    "(protections manquantes, cookies mal protégés, versions visibles), "
                    "sans attaque", "url", ligne=zap.ligne(), delai=zap.DELAI),
    # Nmap : ligne de manuel.OUTILS (1 000 portes, versions, sortie XML lue par ports.py).
    "nmap": _f("liste les portes ouvertes d'une machine sur Internet et les logiciels "
               "qui y répondent", delai=20 * 60, cible="inconnue"),
    # Nikto s'arrête seul à 10 min (-maxtime 600s, manuel.OUTILS) : 12 min de marge.
    "nikto": _f("cherche sur un serveur web les fichiers dangereux et les logiciels "
                "périmés", "url", ligne=["nikto", "-h", "{cible}"], delai=12 * 60),
    # Nuclei teste des milliers de modèles à 20 requêtes/s : 15 à 30 min sur un site.
    # Avant : coupé à 5 min, sans rien avoir écrit (VM, 30/11/2026).
    "nuclei": _f("teste une cible contre des milliers de failles connues (modèles tout "
                 "prêts)", cible="inconnue", delai=40 * 60),
    # TruffleHog lit un DOSSIER : Vigie y télécharge d'abord les pages et scripts publics
    # du site (secrets_site.py), puis efface tout. --no-verification : aucun secret
    # trouvé n'est jamais essayé (combo « Secrets exposés », 07/12/2026).
    "trufflehog": _f("cherche des clés d'accès et mots de passe oubliés dans les pages et "
                     "scripts publics d'un site (sans jamais s'en servir)", "domaine",
                     ligne=["trufflehog", "filesystem", "{cible}", "--json", "--no-update",
                            "--no-verification"], delai=10 * 60),
    "wapiti": _f("teste un site à la recherche de failles web (formulaires, pages)",
                 "url", ligne=["wapiti", "-u", "{cible}"]),
    "katana": _f("parcourt un site pour lister toutes ses pages et points d'entrée",
                 "url", ligne=["katana", "-u", "{cible}"], delai=12 * 60),
    "dalfox": _f("cherche les failles d'injection de script (XSS) sur une page", "url",
                 ligne=["dalfox", "url", "{cible}"]),
    "xsstrike": _f("cherche les failles d'injection de script (XSS) sur une page, en "
                   "analysant comment elle renvoie ce qu'on lui envoie", "url",
                   ligne=["xsstrike", "-u", "{cible}"]),
    "dirsearch": _f("cherche les dossiers et fichiers cachés d'un site (pages d'admin, "
                    "sauvegardes oubliées…)", "url", ligne=["dirsearch", "-u", "{cible}"]),
    "sqlmap": _f("teste si une page est vulnérable à l'injection SQL (vol de base de "
                 "données)", "url", ligne=["sqlmap", "-u", "{cible}", "--batch"]),
    "cewl": _f("construit une liste de mots à partir du contenu d'un site (utile pour "
               "tester la robustesse des mots de passe)", "url",
               ligne=["cewl", "-d", "2", "-m", "5", "{cible}"]),
    "tlsx": _f("lit et analyse le certificat de sécurité (HTTPS) d'un domaine", "domaine",
               ligne=["tlsx", "-u", "{cible}", "-san", "-cn", "-silent"]),
    "wpprobe": _f("repère les extensions et thèmes WordPress d'un site et leurs failles "
                  "connues", "url", ligne=["wpprobe", "scan", "-u", "{cible}"]),
    "lighthouse": _f("note la qualité d'un site : vitesse, bonnes pratiques, protections",
                     "url", prealable="Google Chrome ou Chromium doit être installé"),
    "unlighthouse": _f("passe Lighthouse sur toutes les pages d'un site", "url",
                       prealable="Google Chrome ou Chromium doit être installé"),
    "sitespeed.io": _f("mesure la vitesse d'un site", "url",
                       prealable="Google Chrome ou Firefox doit être installé"),
    "pa11y": _f("vérifie si un site est accessible aux personnes handicapées", "url",
                prealable="Google Chrome ou Chromium doit être installé"),
    # Répond 1 dès qu'il trouve un lien cassé : c'est un résultat (lectures.comprend).
    "linkchecker": _f("cherche les liens cassés d'un site", "url",
                      ligne=["linkchecker", "--no-status", "--recursion-level=2",
                             "--threads=4", "--timeout=10", "{cible}"], delai=6 * 60),
    "gowitness": _f("prend une capture d'écran d'un site", "url",
                    prealable="Google Chrome ou Chromium doit être installé"),
    "sslyze": _f("vérifie la qualité du chiffrement (cadenas HTTPS) d'un site", "domaine",
                 ligne=["sslyze", "{cible}"]),
    "eyewitness": _f("prend des captures d'écran d'une liste de sites", "url", "a_la_main",
                     "il se lance depuis son propre dossier (script EyeWitness.py) avec une "
                     "liste de sites ; gowitness fait la même chose et se lance d'ici"),
    # --- OSINT : fichiers -----------------------------------------------------
    "exiftool": _f("lit les informations cachées d'une photo ou d'un document (auteur, "
                   "lieu GPS, logiciel…)", "fichier"),
    "exiv2": _f("lit les informations cachées d'une photo (date, appareil, parfois le "
                "lieu GPS où elle a été prise)", "fichier"),
    # --- OSINT : à préparer ou à ouvrir à la main ---------------------------
    "archivebox": _f("garde une copie d'archive d'une page web", "url", "a_la_main",
                     "il faut d'abord créer un dossier d'archives (commande « archivebox "
                     "init » dans un dossier vide), puis lui donner une adresse de site "
                     "complète. Ce n'est pas un outil de recherche de pseudo"),
    "auto-archiver": _f("archive des pages web en série depuis un tableau", "url",
                        "a_la_main", "il faut d'abord écrire son fichier de configuration "
                        "(orchestration.yaml)"),
    "datashare": _f("range et fouille VOS propres documents", "aucune", "appli",
                    "c'est une application de bureau qu'on ouvre et qu'on remplit avec ses "
                    "documents"),
    "invid-weverify": _f("vérifie si une photo ou une vidéo est truquée ou déjà publiée",
                         "aucune", "appli", "c'est une extension du navigateur web"),
    "flowsint": _f("dessine un schéma d'enquête OSINT (qui est relié à quoi)", "aucune",
                   "appli", "c'est une plateforme web qu'on installe puis qu'on ouvre "
                   "dans le navigateur"),
    "geo-sleuth": _f("aide une IA à deviner où une photo a été prise", "aucune", "agent",
                     "c'est une compétence pour assistant IA (Claude Code, Cursor…), pas un "
                     "programme qu'on lance"),
    "web-check": _f("fait le tour d'un site (DNS, certificat, en-têtes…) dans une page web",
                    "aucune", "appli", "c'est une appli web : on l'ouvre dans le navigateur "
                    "et on tape l'adresse du site"),
    "ivre": _f("cartographie un réseau à partir de scans", "aucune", "service",
               "c'est une plateforme complète (base de données + interface web) à "
               "installer et à alimenter avec des scans"),
    # --- Sécurisation : sur cet ordinateur ---------------------------------
    "lynis": _f("audite la sécurité de CET ordinateur (Linux ou Mac) et donne des conseils",
                "aucune", ligne=["lynis", "audit", "system", "--quick", "--no-colors"]),
    "clamav": _f("cherche des virus dans un fichier ou un dossier", "dossier",
                 ligne=["clamscan", "-r", "--infected", "{cible}"]),
    "semgrep": _f("relit du code source pour y trouver des failles", "dossier",
                  ligne=["semgrep", "scan", "--config", "auto", "{cible}"]),
    "skillspector": _f("vérifie la sécurité d'une « compétence » d'assistant IA", "dossier",
                       ligne=["skillspector", "scan", "{cible}"]),
    "the sleuth kit": _f("liste les fichiers (même effacés) d'une image de disque",
                         "fichier", ligne=["fls", "-r", "{cible}"]),
    "volatility 3": _f("analyse une copie de la mémoire vive d'un ordinateur (enquête "
                       "après incident)", "fichier",
                       ligne=["vol", "-f", "{cible}", "windows.info"]),
    "yara": _f("cherche des virus connus avec des règles de détection", "dossier",
               "a_la_main", "il faut lui donner un fichier de règles (.yar) en plus du "
               "dossier à fouiller"),
    "plaso (log2timeline)": _f("reconstitue la chronologie d'un incident à partir d'une "
                               "image de disque", "fichier", "a_la_main",
                               "l'analyse dure des heures et produit un gros fichier ; "
                               "à lancer à la main sur une enquête réelle"),
    "zircolite": _f("cherche des traces d'attaque dans les journaux Windows", "dossier",
                    "a_la_main", "il faut lui donner des règles Sigma en plus des journaux"),
    "chainsaw": _f("cherche des traces d'attaque dans les journaux Windows", "dossier",
                   "a_la_main", "il faut lui donner des règles Sigma et un fichier de "
                   "correspondance en plus des journaux"),
    "hayabusa": _f("fait la chronologie des événements de journaux Windows", "dossier",
                   "a_la_main", "au premier lancement il pose des questions (mise à jour "
                   "des règles) : à faire une fois à la main"),
    "sigwood": _f("fouille les journaux d'un serveur pour repérer des attaques", "dossier",
                  "a_la_main", "il faut lui indiquer quels journaux lire"),
    "radare2": _f("désassemble un programme pour comprendre ce qu'il fait", "fichier",
                  "appli", "on s'en sert en tapant des commandes dans sa propre console"),
    "osquery": _f("interroge l'ordinateur comme une base de données (programmes, "
                  "connexions…)", "aucune", "appli",
                  "on s'en sert en tapant des requêtes dans sa propre console"),
    "garak": _f("teste si une IA (chatbot) peut être piégée", "aucune", "compte",
                "il faut choisir le modèle d'IA à tester et souvent une clé d'accès à ce "
                "modèle"),
    "vulnhuntr": _f("relit du code Python avec une IA pour y trouver des failles",
                    "dossier", "compte", "il faut une clé d'accès à une IA (Claude, GPT…)"),
    # --- Sécurisation : capture réseau --------------------------------------
    "tcpdump": _f("enregistre le trafic qui passe sur une carte réseau", "aucune",
                  "capture"),
    "wireshark": _f("enregistre et décode le trafic réseau, avec une fenêtre", "aucune",
                    "capture"),
    "kismet": _f("détecte les réseaux Wi-Fi et appareils sans fil alentour", "aucune",
                 "capture"),
    "sparrow-wifi": _f("analyse les réseaux Wi-Fi et Bluetooth alentour, avec une fenêtre",
                       "aucune", "capture"),
    "suricata": _f("détecte les attaques dans le trafic réseau (alarme réseau)", "aucune",
                   "capture"),
    "snort 3": _f("détecte les attaques dans le trafic réseau (alarme réseau)", "aucune",
                  "capture"),
    "zeek": _f("observe le trafic réseau et en tient un journal détaillé", "aucune",
               "capture"),
    "ntopng (community)": _f("montre qui consomme quoi sur le réseau, dans une page web",
                             "aucune", "capture"),
    "arkime": _f("enregistre tout le trafic réseau pour pouvoir le fouiller plus tard",
                 "aucune", "service", "c'est une plateforme lourde (capture + base de "
                 "données + interface web)"),
    # --- Sécurisation : services qui tournent en permanence -----------------
    "adguard home": _f("filtre les publicités et sites dangereux pour tout un réseau "
                       "(serveur DNS filtrant)", "aucune", "service"),
    "pi-hole": _f("filtre les publicités et sites dangereux pour tout un réseau "
                  "(serveur DNS filtrant)", "aucune", "service"),
    "fail2ban": _f("bloque automatiquement les adresses qui essaient trop de mots de passe "
                   "sur un serveur", "aucune", "service"),
    "crowdsec": _f("bloque les attaquants connus grâce à une liste partagée", "aucune",
                   "service"),
    "wazuh": _f("surveille tout un parc d'ordinateurs et alerte en cas d'attaque",
                "aucune", "service"),
    "uptime kuma": _f("surveille si des sites ou serveurs restent en ligne", "aucune",
                      "service"),
    "misp": _f("partage des informations sur les menaces entre équipes", "aucune",
               "service"),
    "cowrie": _f("fait semblant d'être un serveur (pot de miel) pour enregistrer les attaquants", "aucune",
                 "service"),
    "opencanary": _f("imite des services (pot de miel) et alerte dès qu'on les touche",
                     "aucune", "service"),
    "gophish": _f("organise de fausses campagnes d'hameçonnage pour former le personnel",
                  "aucune", "service"),
    "falco": _f("surveille en direct ce que font les programmes d'un serveur", "aucune",
                "service"),
    "grr rapid response": _f("enquête à distance sur un parc d'ordinateurs", "aucune",
                             "service"),
    "velociraptor": _f("enquête à distance sur un parc d'ordinateurs", "aucune", "service"),
    "deepaudit": _f("fait relire du code par plusieurs IA", "aucune", "service"),
    "open-kritt": _f("fait chercher des failles dans du code par des IA", "aucune",
                     "service"),
    "coraza waf": _f("protège un site web des attaques (pare-feu web)", "aucune", "service"),
    "caddy waf": _f("sert des sites web avec HTTPS automatique et un pare-feu", "aucune", "service"),
    "pfsense ce": _f("protège et relie tout un réseau (pare-feu et routeur)", "aucune", "service",
                     "c'est un système complet à installer sur une machine dédiée"),
    "opnsense": _f("protège et relie tout un réseau (pare-feu et routeur)", "aucune", "service",
                   "c'est un système complet à installer sur une machine dédiée"),
    # --- Sécurisation : logiciels à fenêtres --------------------------------
    "ghidra": _f("désassemble un programme pour comprendre ce qu'il fait", "aucune",
                 "appli"),
    "autopsy": _f("enquête sur le contenu d'un disque dur", "aucune", "appli"),
    "cyberchef": _f("décode ou transforme des données (couteau suisse)", "aucune",
                    "appli", "c'est une page web qu'on ouvre dans le navigateur"),
    "veracrypt": _f("crée des coffres chiffrés pour protéger des fichiers", "aucune",
                    "appli"),
    # --- Sécurisation : Windows seulement -----------------------------------
    "hardeningkitty": _f("vérifie les réglages de sécurité d'un PC Windows", "aucune",
                         "windows"),
    "harden-windows-security": _f("durcit les réglages de sécurité d'un PC Windows",
                                  "aucune", "windows"),
    "hardentools": _f("désactive les fonctions Windows à risque (macros Office…)",
                      "aucune", "windows"),
    "outils zimmerman": _f("lit les traces laissées sur un PC Windows (enquête)", "aucune",
                           "windows"),
    # --- Sécurisation : des règles, pas des programmes ----------------------
    "sigma": _f("décrit des attaques à repérer dans des journaux", "aucune",
                "ressource", "on les charge dans un outil comme Zircolite, Chainsaw ou un "
                "SIEM"),
    "owasp crs": _f("bloque les attaques web courantes", "aucune", "ressource",
                    "on les charge dans un pare-feu web (ModSecurity, Coraza)"),
    "devsec hardening": _f("durcit des serveurs automatiquement (recettes toutes prêtes)", "aucune",
                           "ressource", "on les applique avec Ansible, Chef ou Puppet"),
    "sysmon-modular": _f("règle Windows pour qu'il garde un journal détaillé", "aucune",
                         "ressource", "on les charge dans Sysmon, sous Windows"),
}


# ---------------------------------------------------------------------------
# « À quoi ça sert », en une phrase, pour les outils qui n'ont pas de fiche complète
# ci-dessus (Anass, 30/11/2026 : « quand je clique sur l'outil, savoir expressément à
# quoi il sert, pour tous les outils »). Seul le rôle est donné : la cible reste
# « inconnue », rien ne change pour le lancement. Un test vérifie que chaque outil du
# catalogue a un rôle (fiche ou ici).
ROLES = {
    # OSINT
    "recon-ng": "rassemble des informations publiques sur une cible avec des modules, "
                "comme un tableau de bord d'enquête en ligne de commande",
    "robin": "cherche des informations sur le dark web avec une IA (écarté du diagnostic : "
             "dark web ; seulement dans le combo « Fuites de données », avec accord)",
    "darkdump": "cherche sur le moteur .onion Ahmia, par Tor, si un domaine ou une adresse "
                "apparaît dans des fuites (seulement dans le combo « Fuites de données », "
                "avec accord ; jamais dans le diagnostic)",
    "openosint": "regroupe plusieurs recherches OSINT (pseudos, e-mails…) dans un seul outil",
    "gitleaks": "cherche des mots de passe et clés secrètes oubliés dans du code (dépôt Git)",
    "trufflehog": "cherche des mots de passe et clés secrètes oubliés dans du code, et "
                  "vérifie s'ils marchent encore",
    "betterleaks": "cherche des mots de passe et clés secrètes oubliés dans du code",
    "uncover": "interroge les moteurs qui recensent les machines d'Internet (Shodan, "
               "Censys…) pour voir ce qu'ils savent d'une cible",
    "cloud_enum": "cherche les espaces de stockage en ligne (Amazon, Microsoft, Google) "
                  "au nom d'une société, qui seraient ouverts à tous",
    "xingrin": "fait le tour d'un domaine (sous-domaines, sites, failles) depuis une "
               "plateforme web",
    "arl-next": "fait le tour d'un domaine (sous-domaines, sites, portes) depuis une "
                "plateforme web",
    # Reconnaissance réseau
    "masscan": "liste très vite les portes ouvertes d'un grand nombre de machines",
    "rustscan": "liste très vite les portes ouvertes d'une machine, puis passe la main à "
                "Nmap",
    "bettercap": "s'intercale sur un réseau pour observer ou modifier le trafic (attaque, "
                 "labo seulement)",
    "reconftw": "enchaîne automatiquement des dizaines d'outils de reconnaissance sur un "
                "domaine",
    "osmedeus": "enchaîne automatiquement des outils de reconnaissance et de recherche de "
                "failles",
    "zmap": "balaye une porte sur un très grand nombre d'adresses Internet",
    "naabu": "liste les portes ouvertes d'une machine (quels services elle expose)",
    "autorecon": "enchaîne automatiquement les outils de découverte sur une machine "
                 "(portes, services, pages)",
    "owasp nettacker": "enchaîne des tests de reconnaissance et de failles sur une cible",
    "angry ip scanner": "liste les appareils allumés sur un réseau, avec une fenêtre",
    "nmap-vulners": "ajoute à Nmap la liste des failles connues des logiciels trouvés",
    "arp-scan": "liste les appareils branchés sur le réseau local (box, PC, imprimantes…)",
    "nerva": "reconnaît quel logiciel répond derrière une porte ouverte",
    # Failles et configuration
    "trivy": "cherche les failles connues dans des conteneurs, des programmes et leur "
             "configuration",
    "nuclei": "teste une cible contre des milliers de failles connues (modèles tout prêts)",
    "peass-ng (winpeas/linpeas)": "cherche, sur un ordinateur déjà accessible, comment "
                                  "devenir administrateur (labo seulement)",
    "prowler": "vérifie les réglages de sécurité d'un compte Amazon, Microsoft ou Google "
               "Cloud",
    "nuclei templates": "la bibliothèque de modèles de failles connues utilisée par Nuclei",
    "grype": "cherche les failles connues dans les composants d'un logiciel ou d'un "
             "conteneur",
    "kubescape": "vérifie la sécurité d'un cluster Kubernetes (serveurs de conteneurs)",
    "syft": "dresse la liste de tous les composants d'un logiciel (sa « nomenclature »)",
    "checkov": "relit les fichiers d'infrastructure (Terraform, Docker…) pour y trouver "
               "des réglages dangereux",
    "kube-bench": "vérifie qu'un cluster Kubernetes suit les règles de sécurité "
                  "officielles (CIS)",
    "scoutsuite": "fait l'audit de sécurité d'un compte cloud (Amazon, Microsoft, Google)",
    "owasp dependency-check": "cherche les failles connues dans les bibliothèques "
                              "utilisées par un projet",
    "openvas (greenbone community)": "scanne un réseau à la recherche de failles connues "
                                     "(gros scanner complet, avec interface web)",
    "privesccheck": "cherche, sur un PC Windows, comment devenir administrateur (audit)",
    "linux-smart-enumeration": "cherche, sur un ordinateur Linux, comment devenir "
                               "administrateur (audit)",
    "compliance-as-code": "vérifie qu'un serveur respecte un référentiel de sécurité",
    "complianceascode": "vérifie qu'un serveur respecte un référentiel de sécurité",
    "scubagear": "vérifie les réglages de sécurité de Microsoft 365 d'une entreprise",
    "roadtools": "explore un annuaire Microsoft (Azure AD / Entra ID) pour en faire l'audit",
    "microburst": "teste la sécurité d'un compte Microsoft Azure",
    "microsoft365dsc": "exporte et compare les réglages Microsoft 365 d'une entreprise",
    "openscap": "vérifie qu'un serveur Linux respecte un référentiel de sécurité",
    "aadinternals": "explore et teste un annuaire Microsoft (Azure AD / Entra ID)",
    "monkey365": "fait l'audit de sécurité de Microsoft 365 et Azure d'une entreprise",
    "maester": "teste en continu les réglages de sécurité de Microsoft 365",
    "azurehound": "dessine les chemins d'attaque dans un annuaire Microsoft Azure",
    "psrule for azure": "vérifie que les fichiers de déploiement Azure suivent les bonnes "
                        "pratiques",
    # Pentest web
    "mitmproxy": "s'intercale entre le navigateur et un site pour voir et modifier les "
                 "échanges",
    "metasploit framework": "exploite des failles connues pour prendre la main sur une "
                            "machine (labo seulement)",
    "ffuf": "essaie très vite des milliers d'adresses sur un site pour trouver des pages "
            "cachées",
    "gobuster": "cherche les dossiers, fichiers et sous-domaines cachés d'un site",
    "feroxbuster": "cherche les dossiers et fichiers cachés d'un site, en profondeur",
    "jwt_tool": "teste les jetons de connexion (JWT) d'une application web",
    "wfuzz": "essaie des milliers de valeurs sur un site pour trouver ce qui réagit",
    "commix": "teste si une page permet de faire exécuter des commandes au serveur",
    "interactsh": "détecte si un serveur testé « appelle » vers l'extérieur (failles "
                  "invisibles autrement)",
    "retire.js": "repère les bibliothèques JavaScript périmées et leurs failles connues",
    "exploit-db (searchsploit)": "cherche dans la base publique des failles connues et "
                                 "de leurs exploits",
    "burp suite community": "s'intercale entre le navigateur et un site pour l'analyser "
                            "et le tester à la main",
    "ssrfmap": "teste si un serveur peut être forcé à appeler d'autres adresses (SSRF)",
    "sslscan": "liste les versions de chiffrement et le certificat acceptés par un site",
    # Active Directory
    "impacket": "boîte à outils pour parler aux réseaux Windows (attaque, labo seulement)",
    "responder": "piège les PC Windows d'un réseau pour capturer leurs identifiants "
                 "(labo seulement)",
    "netexec": "teste des identifiants sur tout un réseau Windows (labo seulement)",
    "certipy": "cherche les failles de l'autorité de certificats Windows (AD CS)",
    "bloodhound": "dessine les chemins pour devenir administrateur dans un réseau Windows "
                  "(Active Directory)",
    "kerbrute": "devine les comptes d'un réseau Windows (labo seulement)",
    "adalanche": "montre qui peut prendre le contrôle de quoi dans un Active Directory",
    "smbmap": "liste les dossiers partagés d'un réseau Windows et leurs droits",
    "mitm6": "détourne le trafic d'un réseau Windows via IPv6 (attaque, labo seulement)",
    "enum4linux-ng": "liste ce qu'un serveur Windows révèle (comptes, partages, règles)",
    "locksmith": "repère les réglages dangereux de l'autorité de certificats Windows",
    "ldapdomaindump": "exporte l'annuaire d'un réseau Windows en pages lisibles",
    "dpat": "fait le bilan de la solidité des mots de passe d'un réseau Windows",
    "group3r": "cherche les réglages dangereux dans les stratégies de groupe Windows",
    # Mots de passe
    "seclists": "grande collection de listes de mots (mots de passe courants, noms de "
                "pages…) pour les autres outils",
    "hashcat": "retrouve des mots de passe à partir de leur empreinte (test de solidité)",
    "john the ripper": "retrouve des mots de passe à partir de leur empreinte (test de "
                       "solidité)",
    "thc-hydra": "essaie des mots de passe en série sur un service en ligne (labo "
                 "seulement)",
    "cupp": "fabrique une liste de mots de passe probables à partir d'infos sur une "
            "personne",
    "patator": "essaie des mots de passe en série sur de nombreux services (labo "
               "seulement)",
    "name-that-hash": "reconnaît de quel type est une empreinte de mot de passe",
    "medusa": "essaie des mots de passe en série sur un service (labo seulement)",
    # Sans fil
    "airgeddon": "menu tout-en-un pour tester la sécurité d'un réseau Wi-Fi (labo)",
    "aircrack-ng": "teste la solidité de la clé d'un réseau Wi-Fi",
    "hcxtools": "prépare les captures Wi-Fi pour tester la solidité de la clé",
    "hcxdumptool": "capture ce qu'il faut pour tester la clé d'un réseau Wi-Fi",
    "reaver (fork t6x)": "teste la faille du bouton WPS d'une box Wi-Fi",
    "wifite2": "enchaîne automatiquement les tests d'un réseau Wi-Fi",
    "wifit3": "enchaîne automatiquement les tests d'un réseau Wi-Fi",
    # Défense
    "vaultwarden": "coffre-fort de mots de passe à héberger soi-même (compatible "
                   "Bitwarden)",
    "keepassxc": "coffre-fort de mots de passe sur l'ordinateur",
    "atomic red team": "rejoue de petites attaques connues pour vérifier que les "
                       "défenses les détectent",
    "mitre caldera": "simule une attaque complète pour entraîner et tester la défense",
    "infection monkey": "simule un virus qui se propage dans le réseau, pour tester sa "
                        "résistance",
    "stratus red team": "rejoue des attaques connues sur un compte cloud pour tester la "
                        "détection",
    # IA
    "promptfoo": "teste si une IA (chatbot) peut être piégée ou faire fuir des données",
    "pentestgpt": "conseiller IA : on lui colle les résultats des outils, il dit quoi "
                  "tester ensuite",
    "hackingbuddygpt": "IA qui mène elle-même des tests d'intrusion (labo seulement)",
    "nebula": "assistant IA qui aide à mener un test d'intrusion en ligne de commande",
    "strix": "IA qui teste toute seule une application web (labo ou cible autorisée)",
    "shannon": "IA qui teste toute seule une application web et prouve les failles",
    "pentagi": "équipe d'IA qui mène toute seule un test d'intrusion complet",
    "artex": "attaquant IA autonome (très dangereux, labo seulement)",
    "decepticon": "IA qui mène elle-même des tests d'intrusion (labo seulement)",
    "redamon": "IA qui enchaîne reconnaissance et attaque toute seule (labo seulement)",
    "pentestagent": "IA qui mène elle-même un test d'intrusion",
    "mcp-scan": "vérifie si les extensions (MCP) d'un assistant IA sont piégées",
    "pentest-ai": "assistant IA pour mener un test d'intrusion",
    "burp ai agent": "ajoute une IA à Burp Suite pour l'aider à tester un site",
    "xalgorix": "IA qui mène elle-même des tests d'intrusion",
    "dorkagent": "IA qui cherche sur Google des pages sensibles oubliées en ligne",
}


def fiche(nom, registre_fiche=None):
    """La fiche en clair d'un outil. Pour un outil sans fiche écrite, une fiche prudente
    déduite du catalogue (rôle = sa catégorie, cible inconnue)."""
    cle = (nom or "").strip().lower()
    if cle in FICHES:
        return dict(FICHES[cle])
    role = ROLES.get(cle, "")
    if not role and registre_fiche:
        role = (registre_fiche.get("categorie") or "").lower()
    return _f(role or "outil du catalogue", "inconnue")


# ---------------------------------------------------------------------------
# Reconnaître ce que la personne a tapé.
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_DOMAINE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
                      r"[A-Za-z]{2,}$")
_TELEPHONE = re.compile(r"^\+?[\d][\d .()-]{6,}$")
_PSEUDO = re.compile(r"^@?[\w.-]{1,60}$")


def type_de(cible):
    """Ce que ressemble la cible tapée : url, email, telephone, ip, chemin, domaine,
    pseudo ou texte."""
    c = (cible or "").strip()
    if re.match(r"^https?://", c, re.I):
        return "url"
    if _EMAIL.match(c):
        return "email"
    try:
        ipaddress.ip_address(c)
        return "ip"
    except ValueError:
        pass
    if _TELEPHONE.match(c) and sum(ch.isdigit() for ch in c) >= 8:
        return "telephone"
    if c.startswith(("/", "~", "./", "../")) or "\\" in c:
        return "chemin"
    if _DOMAINE.match(c):
        return "domaine"
    if _PSEUDO.match(c):
        return "pseudo"
    return "texte"


_NOMS_TYPES = {
    "url": "une adresse de site", "email": "une adresse e-mail", "ip": "une adresse IP",
    "telephone": "un numéro de téléphone", "chemin": "un chemin de fichier",
    "domaine": "un nom de domaine", "pseudo": "un pseudo", "texte": "du texte libre",
}


class CibleInadaptee(ValueError):
    """La cible ne correspond pas à ce que l'outil attend. Le message est en français."""


def _hote(url):
    return re.sub(r"^https?://", "", url, flags=re.I).split("/")[0].split(":")[0]


def adapter_cible(nom, cible, fiche_outil):
    """Vérifie la cible pour cet outil, et l'arrange quand c'est sans risque.

    Renvoie (cible à utiliser, remarque en français ou ""). Lève CibleInadaptee avec
    une explication en français si la cible ne peut pas convenir.
    """
    attendu = fiche_outil.get("cible", "inconnue")
    cible = (cible or "").strip()
    genre = type_de(cible)
    quoi, exemple = CIBLES.get(attendu, ("", ""))

    def refus(detail=""):
        texte = (f"{nom} attend {quoi} (par exemple : {exemple}). "
                 f"Tu as tapé « {cible} », qui ressemble à {_NOMS_TYPES[genre]}.")
        if detail:
            texte += " " + detail
        raise CibleInadaptee(texte)

    if attendu in ("inconnue", ""):
        return cible, ""
    if attendu == "aucune":
        if cible:
            return "", (f"{nom} n'a pas besoin de cible : il analyse cet ordinateur. "
                        f"« {cible} » est ignoré.")
        return "", ""
    if not cible:
        raise CibleInadaptee(f"{nom} attend {quoi} (par exemple : {exemple}).")
    if attendu == "domaine_ou_email":
        if genre == "email":
            return cible.lower(), ""
        attendu = "domaine"            # sinon : mêmes règles qu'un domaine
    if attendu == "pseudo_ou_email":
        if genre == "email":
            return cible.lower(), ""
        attendu = "pseudo"             # sinon : mêmes règles qu'un pseudo
    if attendu == "domaine":
        if genre == "domaine":
            return cible.lower(), ""
        if genre == "url":
            hote = _hote(cible)
            if _DOMAINE.match(hote):
                return hote.lower(), (f"{nom} attend un nom de domaine : Vigie a gardé "
                                      f"« {hote} » de l'adresse tapée.")
        if genre == "email":
            refus(f"Pour le domaine de cette adresse, tape « {cible.split('@')[1]} ».")
        refus()
    if attendu == "url":
        if genre == "url":
            return cible, ""
        if genre in ("domaine", "ip"):
            return "https://" + cible, (f"{nom} attend l'adresse complète d'un site : "
                                        f"Vigie a ajouté « https:// » devant.")
        refus()
    if attendu == "pseudo":
        if genre in ("pseudo", "domaine"):     # un pseudo peut contenir un point
            return cible.lstrip("@"), ""
        refus("Un pseudo, c'est le nom d'utilisateur sur les réseaux (sans espace, "
              "sans « http »).")
    if attendu == "email":
        if genre == "email":
            return cible.lower(), ""
        refus()
    if attendu == "telephone":
        if genre == "telephone":
            chiffres = re.sub(r"[^\d+]", "", cible)
            if chiffres.startswith("00"):
                chiffres = "+" + chiffres[2:]
            if re.fullmatch(r"0\d{9}", chiffres) or re.fullmatch(r"0?[67]\d{8}", chiffres):
                return "+33" + chiffres[-9:], ("Numéro français : Vigie l'a écrit au "
                                               "format international (+33…).")
            if chiffres.startswith("0"):
                # « 07 12 34 56 7 » : un chiffre en trop ou en moins. PhoneInfoga
                # répondrait « invalid country code » : on le dit avant, en français.
                refus(f"Un numéro français a 10 chiffres (06 12 34 56 78) ; celui-ci en a "
                      f"{len(chiffres)}. Pour un numéro étranger, tape-le avec « + » et "
                      "l'indicatif du pays (+32…, +41…).")
            if not chiffres.startswith("+"):
                # PhoneInfoga ne comprend que le format international (Anass, 30/11/2026 :
                # « 07… » -> commande invalide).
                chiffres = "+" + chiffres
            return chiffres, ""
        refus()
    if attendu in ("fichier", "dossier"):
        chemin = os.path.abspath(os.path.expanduser(cible))
        if not os.path.exists(chemin):
            if genre in ("domaine", "url", "pseudo", "email", "telephone", "ip"):
                refus(f"Cet outil travaille sur {quoi}, pas sur Internet.")
            raise CibleInadaptee(
                f"{nom} attend {quoi}, mais « {cible} » n'existe pas sur cet ordinateur. "
                "Vérifie le chemin (astuce : glisse le fichier dans un terminal pour "
                "voir son chemin exact).")
        if attendu == "dossier" or os.path.isfile(chemin) or os.path.isdir(chemin):
            return chemin, ""
    return cible, ""


# ---------------------------------------------------------------------------
# Expliquer pourquoi un outil ne se lance pas « sur une cible ».
def explication_mode(nom, fiche_outil, cible=""):
    """Un texte en français si l'outil ne se lance pas depuis Vigie, sinon None."""
    mode = fiche_outil.get("mode", "cible")
    role = fiche_outil.get("role", "")
    prealable = fiche_outil.get("prealable", "")
    sur = f" sur « {cible} »" if cible else ""
    a_quoi = f"À quoi ça sert : ça {role}." if role else ""
    if mode == "cible":
        return None
    if mode == "service":
        texte = (f"{nom} ne se lance pas{sur} : ce n'est pas un outil d'analyse, c'est un "
                 "service qu'on installe et qui tourne en permanence sur une machine "
                 "(un serveur, une box, une machine virtuelle). "
                 f"{a_quoi} ")
        if prealable:
            texte += prealable[0].upper() + prealable[1:] + ". "
        texte += ("Pour Vigie, c'est un outil à conseiller à un client (offre "
                  "sécurisation), pas un outil de diagnostic.")
        return texte
    if mode == "appli":
        texte = (f"{nom} ne se lance pas depuis Vigie : c'est un logiciel qu'on ouvre et "
                 f"qu'on utilise soi-même, à la souris ou au clavier. {a_quoi} ")
        if prealable:
            texte += prealable[0].upper() + prealable[1:] + "."
        return texte.strip()
    if mode == "windows":
        return (f"{nom} ne fonctionne que sous Windows : il ne peut pas tourner sur cet "
                f"ordinateur (Linux ou Mac). {a_quoi} À utiliser sur un PC Windows, "
                "par exemple chez un client, en offre sécurisation.")
    if mode == "capture":
        return (f"{nom} ne se lance pas{sur} : il écoute le trafic d'une carte réseau "
                "(câble ou Wi-Fi). Il faut les droits administrateur et choisir la carte "
                "à écouter, et on ne l'utilise que sur SON propre réseau. "
                f"{a_quoi} À lancer à la main sur ton réseau.")
    if mode == "ressource":
        return (f"{nom} n'est pas un programme : ce sont des règles ou des réglages qu'on "
                f"charge dans un autre outil. {a_quoi} "
                + (prealable[0].upper() + prealable[1:] + "." if prealable else ""))
    if mode == "compte":
        return (f"{nom} ne peut pas partir tout seul : {prealable}. {a_quoi} "
                "Tant que ce n'est pas fait, Vigie ne le lance pas.")
    if mode == "agent":
        return f"{nom} ne se lance pas : {prealable}. {a_quoi}"
    # a_la_main
    return (f"{nom} demande une préparation avant de pouvoir être lancé : {prealable}. "
            f"{a_quoi} Vigie ne le lance donc pas tout seul pour l'instant.")
