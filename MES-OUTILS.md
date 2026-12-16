# Mes outils : la liste complète

**Les 225 outils de Vigie sont tous ici, expliqués un par un.** À jour au 16 décembre 2026.

Pour chaque outil : à quoi il sert, et dans quel cadre on a le droit de s'en servir. Son nom
mène à sa page officielle. Les explications s'appuient sur cette page et sur les fiches de Vigie.

## Les quatre cadres d'utilisation

| Cadre | Ce que font ces outils | À quelle condition | Nombre |
| --- | --- | --- | --- |
| 🟢 Diagnostic | Ils lisent des informations publiques. | Libre pour une société. Accord écrit si la recherche porte sur une personne ou sur des fuites de données. | 43 |
| 🟡 Audit | Ils interrogent directement le site, les machines ou les comptes du client. | Autorisation signée obligatoire, sauf sur ses propres machines. | 59 |
| 🔵 Sécurisation | Ils protègent, surveillent ou servent à enquêter. | Sur ses propres machines, ou celles d'un client qui l'a demandé. | 59 |
| 🔴 Offensif | Ils reproduisent une attaque, ou la préparent. | Labo ou autorisation signée, jamais en automatique. | 64 |

Ce sont les quatre familles du code de Vigie. Six outils sont reclassés ici selon ce qu'ils font vraiment : KeePassXC, Vaultwarden, Pi-hole et AdGuard Home en Sécurisation, Xingrin et ARL-Next en Audit.

## Les 11 familles

| Famille | La question à laquelle elle répond | À connaître en premier |
| --- | --- | --- |
| [1. Pseudos, e-mails, images, métadonnées](#1-osint--pseudos-e-mails-images-métadonnées) (26) | Que trouve-t-on publiquement sur une personne, une photo ou un document ? | Sherlock, Holehe, ExifTool |
| [2. Société et référencement](#2-osint--ma-société-est-elle-bien-référencée-) (24) | Que montre une société sur internet sans le savoir ? | Subfinder, checkdmarc, dnstwist |
| [3. Reconnaissance et scan réseau](#3-reconnaissance-et-scan-réseau) (16) | Quelles machines et quels ports répondent ? | Nmap, Naabu |
| [4. Vulnérabilités et configuration](#4-scan-de-vulnérabilités-et-audit-de-configuration) (29) | Quelles failles connues, quels mauvais réglages ? | Nuclei, Lynis, Maester |
| [5. Pentest web](#5-pentest-web) (25) | Le site résiste-t-il à une attaque ? | OWASP ZAP, Burp Suite, Nikto |
| [6. Active Directory](#6-active-directory) (14) | Un simple compte peut-il prendre le contrôle du réseau Windows ? | BloodHound, Locksmith |
| [7. Mots de passe](#7-mots-de-passe-et-audit-dauthentification) (9) | Les mots de passe tiennent-ils ? | Hashcat, SecLists |
| [8. Sans fil](#8-sans-fil) (9) | Le Wi-Fi est-il solide ? | Kismet, Aircrack-ng |
| [9. Analyse réseau et forensic](#9-analyse-réseau-et-forensic) (19) | Que se passe-t-il sur le réseau, et que s'est-il passé après une attaque ? | Wireshark, Chainsaw, Autopsy |
| [10. Défense, détection, durcissement](#10-défense-détection-et-durcissement) (33) | Comment protéger et surveiller ? | Wazuh, CrowdSec, KeePassXC |
| [11. Pentest et audit assistés par IA](#11-pentest-et-audit-assistés-par-ia) (21) | Une IA peut-elle tester à notre place, et est-elle sûre elle-même ? | garak, promptfoo, Strix |

## 1. OSINT : pseudos, e-mails, images, métadonnées

L'OSINT est la recherche dans les sources publiques. Ces 26 outils rassemblent ce qu'internet dit d'une personne, d'une photo ou d'un document. Dès que la cible est une personne, son accord écrit est obligatoire.

### Retrouver les comptes d'une personne

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Sherlock](https://github.com/sherlock-project/sherlock) | Cherche un pseudo sur plus de 400 réseaux sociaux et liste les comptes qui portent ce nom. L'outil de base pour mesurer l'exposition d'un dirigeant. | 🟢 Diagnostic |
| [Maigret](https://github.com/soxoj/maigret) | Fait la même recherche sur beaucoup plus de sites, puis lit les profils trouvés (nom, photo, liens) pour en tirer un dossier. | 🟢 Diagnostic |
| [Consensus](https://github.com/OSINT-Experts-Society/Consensus-OSINT) | Réunit les listes de 19 outils, dont Sherlock et Maigret, retire les doublons et note la fiabilité de chaque compte. Accepte aussi un e-mail ou un téléphone. | 🟢 Diagnostic |
| [Social Analyzer](https://github.com/qeeqbox/social-analyzer) | Cherche un pseudo sur plus de 1 000 sites et donne à chaque résultat une note de 0 à 100 : plus elle est haute, plus le profil a de chances d'exister. | 🟢 Diagnostic |
| [user-scanner](https://github.com/kaifcodec/user-scanner) | Vérifie un pseudo sur environ 2 500 sites ou un e-mail sur environ 210. Sert de contre-vérification à Sherlock. | 🟢 Diagnostic |
| [Blackbird](https://github.com/p1ngul1n0/blackbird) | Cherche un pseudo ou un e-mail sur plus de 600 plateformes. Vigie s'en sert pour voir où une adresse e-mail a ouvert des comptes. | 🟢 Diagnostic |
| [Holehe](https://github.com/megadose/holehe) | Dit sur quels sites une adresse e-mail est inscrite, parmi plus de 120, sans que la personne reçoive d'alerte. | 🟢 Diagnostic |

### Creuser un e-mail, un numéro ou un compte précis

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [theHarvester](https://github.com/laramies/theHarvester) | À partir d'un domaine, relève les adresses e-mail, sous-domaines et noms visibles publiquement. Montre quelles adresses un escroc pourrait viser en premier. | 🟢 Diagnostic |
| [GHunt](https://github.com/mxrch/GHunt) | À partir d'une adresse Gmail, montre ce que Google laisse voir : photo, avis Google Maps, agenda public. Il faut le relier à un compte Google, de préférence jetable. | 🟢 Diagnostic |
| [PhoneInfoga](https://github.com/sundowndev/phoneinfoga) | Donne le pays, l'opérateur et le type d'un numéro de téléphone, puis cherche ses traces en ligne. Fonctionne, mais n'est plus maintenu. | 🟢 Diagnostic |
| [Instaloader](https://github.com/instaloader/instaloader) | Télécharge les photos, vidéos, légendes et informations publiques d'un compte Instagram. Montre ce qu'une société y dévoile sans y penser. | 🟢 Diagnostic |
| [Toutatis](https://github.com/megadose/toutatis) | Extrait d'un compte Instagram l'e-mail et le téléphone associés, en partie masqués. Exige d'être connecté à Instagram, ce que Vigie ne fait pas. | 🟢 Diagnostic |

### Lire les informations cachées dans les fichiers

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [ExifTool](https://github.com/exiftool/exiftool) | Lit les informations cachées d'une photo, d'un PDF ou d'un document Office : auteur, logiciel, date, position GPS. Peut aussi les effacer d'une photo. | 🟢 Diagnostic |
| [Exiv2](https://github.com/exiv2/exiv2) | Lit, modifie ou supprime les informations cachées des images seulement. Moins complet qu'ExifTool, il sert de deuxième avis. | 🟢 Diagnostic |
| [Metagoofil](https://github.com/opsdisk/metagoofil) | Cherche sur Google les PDF, Word et Excel publics d'un domaine et les télécharge, pour les lire ensuite avec ExifTool. Projet arrêté le 28 novembre 2026, car Google a changé l'affichage de ses résultats. | 🟢 Diagnostic |

### Vérifier, archiver, fouiller des documents

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [InVID-WeVerify](https://github.com/AFP-Medialab/verification-plugin) | Extension de navigateur pour vérifier une photo ou une vidéo : recherche de l'original, loupe, métadonnées. Sert à repérer les fausses informations. | 🟢 Diagnostic |
| [geo-sleuth](https://github.com/Oldcircle/geo-sleuth) | Guide un assistant IA pour retrouver l'endroit où une photo a été prise, grâce au relief, aux ombres et aux cartes. Prouve qu'une simple photo peut trahir un lieu. | 🟢 Diagnostic |
| [ArchiveBox](https://github.com/ArchiveBox/ArchiveBox) | Enregistre chez soi une copie complète d'une page web (page, PDF, capture). Garde la preuve d'un contenu qui peut disparaître ou changer. | 🟢 Diagnostic |
| [auto-archiver](https://github.com/bellingcat/auto-archiver) | Archive en série des publications, vidéos et images à partir d'une liste de liens, de façon vérifiable. Créé par les enquêteurs de Bellingcat. | 🟢 Diagnostic |
| [Datashare](https://github.com/ICIJ/datashare) | Moteur de recherche pour ses propres documents : il lit des milliers de fichiers, même scannés, et en extrait personnes, lieux et sociétés. Créé par les journalistes de l'ICIJ. | 🟢 Diagnostic |

### Mener une enquête complète

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [SpiderFoot](https://github.com/smicallef/spiderfoot) | Part d'un domaine, d'une IP, d'un e-mail ou d'un nom, lance plus de 200 modules de recherche et relie les résultats. Vigie en propose une version rapide (21 sources) et une approfondie (25). | 🟡 Audit |
| [Recon-ng](https://github.com/lanmaster53/recon-ng) | Console d'enquête : on charge un module par besoin (sous-domaines, contacts…) et tout est rangé dans une base. S'utilise comme Metasploit, mais ne fait que de la recherche. | 🟡 Audit |
| [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT) | Assistant IA qui choisit et lance 21 outils de recherche publique à partir d'une question posée en langage courant. | 🟡 Audit |
| [Flowsint](https://github.com/reconurge/flowsint) | Dessine une enquête sous forme de schéma : personnes, domaines, adresses et comptes reliés entre eux. Fait voir des liens qu'une liste ne montre pas. | 🟢 Diagnostic |

### Chercher sur le dark web

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Robin](https://github.com/apurvsinghgautam/robin) | Cherche avec une IA si une société ou une adresse est citée sur le dark web, trie les résultats et rédige un résumé. Vigie le réserve au combo « Fuites de données », avec accord. | 🟢 Diagnostic |
| [Darkdump](https://github.com/josh0xA/darkdump) | Interroge par Tor des moteurs de recherche du dark web pour voir si un domaine ou une adresse apparaît dans une fuite. Mêmes conditions que Robin, et Vigie ne garde aucune donnée volée. | 🟢 Diagnostic |

## 2. OSINT : ma société est-elle bien référencée ?

Malgré son nom, cette famille va bien au-delà du référencement. Ces 24 outils montrent tout ce qu'une société expose sur internet : adresses oubliées, messagerie mal réglée, faux domaines, secrets laissés dans du code.

### Trouver toutes les adresses de la société

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Subfinder](https://github.com/projectdiscovery/subfinder) | Liste les sous-domaines d'un domaine (mail, vpn, dev…) en interrogeant des sources publiques, sans toucher au site. Révèle souvent un site de test oublié. | 🟢 Diagnostic |
| [OWASP Amass](https://github.com/owasp-amass/amass) | Cartographie plus large de ce qu'une organisation expose : domaines, sous-domaines, DNS, réseaux. Plus lourd que Subfinder, il sert de deuxième avis. | 🟢 Diagnostic |
| [dnsrecon](https://github.com/darkoperator/dnsrecon) | Lit la fiche DNS complète d'un domaine : messagerie, serveurs, services déclarés. Vérifie aussi si le serveur DNS laisse copier toute sa liste. | 🟢 Diagnostic |
| [dnsx](https://github.com/projectdiscovery/dnsx) | Vérifie en masse quels noms d'une liste existent vraiment et vers où ils pointent. Trie les résultats de Subfinder et repère les alias oubliés. | 🟢 Diagnostic |
| [dnstwist](https://github.com/elceef/dnstwist) | Génère les variantes trompeuses d'un domaine (faute de frappe, lettre remplacée) et signale celles déjà enregistrées. Détecte les faux sites qui préparent un hameçonnage. | 🟢 Diagnostic |
| [uncover](https://github.com/projectdiscovery/uncover) | Interroge d'un coup Shodan, Censys et d'autres moteurs qui recensent les machines d'internet, pour voir ce qu'ils savent déjà de la société. Demande une clé d'accès à ces moteurs. | 🟢 Diagnostic |
| [cloud_enum](https://github.com/initstring/cloud_enum) | Cherche, à partir du nom d'une société, des espaces de stockage ouverts à tous chez Amazon, Microsoft et Google. L'auteur ne le fait plus évoluer et renvoie vers Nuclei. | 🟡 Audit |

### Regarder les sites

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [httpx](https://github.com/projectdiscovery/httpx) | Teste une liste d'adresses et dit lesquelles répondent, avec le titre de la page et les technologies. Transforme une liste de sous-domaines en liste de vrais sites. | 🟢 Diagnostic |
| [WhatWeb](https://github.com/urbanadventurer/WhatWeb) | Reconnaît les technologies d'un site : WordPress, type de serveur, bibliothèques, versions. Une version ancienne et visible est un premier signal d'alerte. | 🟢 Diagnostic |
| [Web-Check](https://github.com/Lissy93/web-check) | Tableau de bord qui résume un site sur une page : DNS, certificat, en-têtes, redirections, hébergeur. Idéal pour un premier coup d'œil dans le navigateur. | 🟢 Diagnostic |
| [gowitness](https://github.com/sensepost/gowitness) | Prend automatiquement des captures d'écran de sites. Vigie s'en sert pour mettre l'image de la page d'accueil en tête du rapport. | 🟢 Diagnostic |
| [EyeWitness](https://github.com/ChrisTruncer/EyeWitness) | Fait aussi des captures en série et signale les identifiants par défaut connus. Pratique pour trier vite des dizaines de pages de connexion. | 🟢 Diagnostic |

### Vérifier la messagerie et le chiffrement

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [checkdmarc](https://github.com/domainaware/checkdmarc) | Contrôle les réglages e-mail d'un domaine : SPF, DMARC, MTA-STS, DNSSEC. Dit si un escroc peut envoyer un faux e-mail au nom de la société. La signature DKIM est vérifiée par Vigie à part. | 🟢 Diagnostic |
| [SSLyze](https://github.com/nabla-c0d3/sslyze) | Analyse le chiffrement d'un site : versions acceptées, certificat, failles connues comme Heartbleed. Dit si le cadenas HTTPS est vraiment solide. | 🟢 Diagnostic |

### Mesurer la qualité du site

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Lighthouse](https://github.com/GoogleChrome/lighthouse) | Note une page sur la vitesse, le référencement, l'accessibilité et les bonnes pratiques. C'est l'outil de Google, intégré à Chrome. | 🟢 Diagnostic |
| [Unlighthouse](https://github.com/harlan-zw/unlighthouse) | Passe Lighthouse sur toutes les pages d'un site et réunit les notes dans un tableau de bord. Repère les pages les plus faibles. | 🟢 Diagnostic |
| [sitespeed.io](https://github.com/sitespeedio/sitespeed.io) | Mesure la vitesse réelle d'un site dans un vrai navigateur et montre ce qui le ralentit. Un site lent peut être moins bien classé par les moteurs de recherche. | 🟢 Diagnostic |
| [Pa11y](https://github.com/pa11y/pa11y) | Teste si un site est utilisable par une personne handicapée : contrastes, textes des images, formulaires. S'appuie sur la norme WCAG. | 🟢 Diagnostic |
| [LinkChecker](https://github.com/linkchecker/linkchecker) | Parcourt un site et liste les liens cassés. Vigie s'en sert aussi pour repérer les liens vers des domaines disparus, qu'un escroc pourrait racheter. | 🟢 Diagnostic |

### Chercher les secrets oubliés dans du code

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Cherche les mots de passe et clés oubliés dans un dépôt Git, historique compris. Encore corrigé, mais l'auteur n'y ajoute plus rien : il travaille sur Betterleaks. | 🟡 Audit |
| [Betterleaks](https://github.com/betterleaks/betterleaks) | Successeur de Gitleaks, par le même auteur : même recherche de clés et de mots de passe dans le code. Entre les deux, c'est celui à garder. | 🟡 Audit |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Même recherche, mais peut aussi vérifier si un secret trouvé marche encore. Vigie désactive cette vérification : essayer la clé d'un tiers serait un accès interdit. | 🟡 Audit |

### Surveiller toute la surface exposée

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Xingrin](https://github.com/yyhuni/xingrin) | Plateforme web qui enchaîne sous-domaines, ports, captures et recherche de failles, puis compare les scans dans le temps. Projet chinois, que l'auteur poursuit sous le nom LunaFox. | 🟡 Audit |
| [ARL-Next](https://github.com/owl234/ARL-Next) | Plateforme web de surveillance continue : inventaire des domaines et sites d'une société, scans planifiés, alertes en cas de nouveauté. Documentation en chinois et en anglais. | 🟡 Audit |

## 3. Reconnaissance et scan réseau

Ces 16 outils frappent aux portes des machines pour voir lesquelles répondent. C'est déjà un scan actif : sans autorisation signée, on ne les lance que sur ses propres machines.

### Trouver les ports ouverts

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Nmap](https://github.com/nmap/nmap) | Liste les ports ouverts d'une machine et reconnaît le logiciel et la version derrière chacun. C'est la référence, à maîtriser en premier. | 🟡 Audit |
| [Naabu](https://github.com/projectdiscovery/naabu) | Trouve très vite les ports ouverts, puis laisse Nmap faire le détail. C'est ce que fait le combo « Énumération réseau » de Vigie. | 🟡 Audit |
| [RustScan](https://github.com/bee-san/RustScan) | Balaye les 65 535 ports d'une machine en quelques secondes, puis lance Nmap sur ceux qui sont ouverts. | 🟡 Audit |
| [Masscan](https://github.com/robertdavidgraham/masscan) | Scanne d'immenses plages d'adresses à très grande vitesse. Fait pour de gros réseaux : mal réglé, il peut saturer une connexion. | 🟡 Audit |
| [ZMap](https://github.com/zmap/zmap) | Teste un seul port sur tout internet en moins d'une heure. Sert à la recherche et aux statistiques, presque jamais à l'audit d'une petite société. | 🟡 Audit |
| [Angry IP Scanner](https://github.com/angryip/ipscan) | Scanner simple, avec une fenêtre : il liste les appareils allumés d'un réseau, leur nom et leurs ports. Idéal pour un inventaire rapide chez un client. | 🟡 Audit |

### Identifier ce qui répond

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Nerva](https://github.com/praetorian-inc/nerva) | Reconnaît le service caché derrière un port ouvert, parmi plus de 170 protocoles. Complète Naabu, qui trouve les ports sans dire à quoi ils servent. | 🟡 Audit |
| [nmap-vulners](https://github.com/vulnersCom/nmap-vulners) | Module pour Nmap : à partir des versions détectées, il affiche les failles connues et leur gravité. Transforme un scan de ports en première liste de risques. | 🟡 Audit |
| [tlsx](https://github.com/projectdiscovery/tlsx) | Lit les certificats HTTPS d'une liste de machines et signale ceux qui sont expirés, au mauvais nom ou auto-signés. | 🟡 Audit |
| [arp-scan](https://github.com/royhills/arp-scan) | Liste tous les appareils branchés sur le réseau local, même ceux qui ne répondent pas au ping. Se lance sur place, pas à distance. | 🟡 Audit |
| [IVRE](https://github.com/ivre/ivre) | Range les résultats de Nmap, Masscan ou Zeek dans une base consultable. Permet d'avoir chez soi son propre petit Shodan. Projet français. | 🟢 Diagnostic |

### Enchaîner plusieurs outils automatiquement

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [AutoRecon](https://github.com/AutoRecon/AutoRecon) | Scanne une machine, puis lance tout seul les bons outils selon les services trouvés. Surtout utilisé en labo et pour les examens pratiques. | 🔴 Offensif |
| [reconftw](https://github.com/six2dez/reconftw) | Enchaîne des dizaines d'outils sur un domaine : sous-domaines, sites, fuites, failles. Son mode complet va jusqu'à tester des attaques. | 🔴 Offensif |
| [Osmedeus](https://github.com/j3ssie/osmedeus) | Moteur qui exécute des enchaînements d'outils décrits dans des fichiers, sur une ou plusieurs machines. Sert à bâtir sa propre chaîne de scan. | 🔴 Offensif |
| [OWASP Nettacker](https://github.com/OWASP/Nettacker) | Automatise scan de ports, recherche de failles et essais de mots de passe, avec un rapport et une interface web. | 🔴 Offensif |

### S'intercaler sur un réseau

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Bettercap](https://github.com/bettercap/bettercap) | Se place entre les appareils d'un réseau pour observer ou modifier leurs échanges (Wi-Fi, Bluetooth, câble). Montre ce qu'un intrus pourrait capter. | 🔴 Offensif |

## 4. Scan de vulnérabilités et audit de configuration

Ces 29 outils comparent un système à une liste de failles connues ou à un guide de bons réglages. Ils disent quoi corriger, et plus seulement ce qui est ouvert.

### Chercher des failles connues

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | Teste un site ou une machine contre des milliers de failles connues. Chaque alerte correspond à une faille précise. Vigie s'en sert dans trois combos. | 🟡 Audit |
| [Nuclei Templates](https://github.com/projectdiscovery/nuclei-templates) | La bibliothèque que lit Nuclei : un fichier par faille ou mauvais réglage. Ce n'est pas un programme, mais sans elle Nuclei ne détecte rien. | 🟡 Audit |
| [OpenVAS (Greenbone Community)](https://github.com/greenbone/openvas-scanner) | Scanner complet de failles réseau, avec interface web et rapports. Plus lourd que Nuclei, il inspecte en profondeur tous les appareils d'un réseau interne. | 🟡 Audit |
| [Trivy](https://github.com/aquasecurity/trivy) | Cherche failles connues, mauvais réglages et secrets dans des conteneurs, des dossiers ou des fichiers d'infrastructure. Le couteau suisse de Docker et Kubernetes. | 🟡 Audit |
| [Grype](https://github.com/anchore/grype) | Compare les logiciels présents dans un conteneur ou un dossier à la base des failles connues. | 🟡 Audit |
| [Syft](https://github.com/anchore/syft) | Dresse la liste complète des composants d'un logiciel ou d'un conteneur. Ne cherche pas les failles lui-même : il prépare le travail de Grype. | 🟡 Audit |
| [OWASP Dependency-Check](https://github.com/dependency-check/DependencyCheck) | Vérifie si les bibliothèques utilisées par un projet ont des failles publiées. À passer sur une application avant sa mise en ligne. | 🟡 Audit |
| [Semgrep](https://github.com/semgrep/semgrep) | Relit du code source et signale les passages dangereux, dans plus de 30 langages. Trouve la faille avant que le logiciel soit en service. | 🔵 Sécurisation |

### Contrôler un serveur ou un poste

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Lynis](https://github.com/CISOfy/lynis) | Audite de l'intérieur un serveur Linux ou un Mac, donne une note et des conseils précis. Premier outil à lancer sur le serveur d'un client. | 🔵 Sécurisation |
| [HardeningKitty](https://github.com/scipag/HardeningKitty) | Compare les réglages de sécurité d'un Windows aux guides du CIS et de Microsoft, avec un rapport. Fait pour Windows ce que Lynis fait pour Linux. | 🔵 Sécurisation |
| [OpenSCAP](https://github.com/OpenSCAP/openscap) | Vérifie automatiquement qu'un système Linux respecte une norme (CIS, ANSSI…) et produit un rapport de conformité. | 🟡 Audit |
| [ComplianceAsCode](https://github.com/ComplianceAsCode/content) | Fournit les règles que lit OpenSCAP, dont celles de l'ANSSI. Ce sont des données, pas un programme. | 🟡 Audit |

### Voir si un simple utilisateur peut devenir administrateur

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [PEASS-ng (WinPEAS/LinPEAS)](https://github.com/peass-ng/PEASS-ng) | Scripts qui fouillent une machine Windows ou Linux et surlignent tout ce qui permettrait d'en devenir administrateur. S'utilisent quand on a déjà un accès. | 🔴 Offensif |
| [PrivescCheck](https://github.com/itm4n/PrivescCheck) | Même recherche pour Windows seulement, avec un rapport clair. Aide aussi un administrateur à corriger un poste avant de le déployer. | 🔴 Offensif |
| [linux-smart-enumeration](https://github.com/diego-treitos/linux-smart-enumeration) | Même recherche pour Linux, avec trois niveaux de détail. Plus lisible que LinPEAS pour débuter. | 🔴 Offensif |

### Contrôler Microsoft 365 et Entra ID

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Maester](https://github.com/maester365/maester) | Lance une série de tests de sécurité sur Microsoft 365 et Entra ID et montre ce qui passe ou échoue. Relancé régulièrement, il repère un réglage qui change. | 🟡 Audit |
| [Monkey365](https://github.com/silverhack/monkey365) | Audite Microsoft 365, Entra ID et Azure en lecture seule, puis rédige un rapport avec les preuves et les corrections à faire. | 🟡 Audit |
| [ScubaGear](https://github.com/cisagov/ScubaGear) | Compare un Microsoft 365 aux recommandations de la CISA, l'agence de cybersécurité américaine. Ne tourne que sous Windows. | 🟡 Audit |
| [Microsoft365DSC](https://github.com/Microsoft365DSC/Microsoft365DSC) | Enregistre toute la configuration d'un Microsoft 365 dans des fichiers, puis signale ou corrige les écarts. Sert à documenter et à surveiller. | 🟡 Audit |
| [ROADtools](https://github.com/dirkjanm/ROADtools) | Explore un annuaire Entra ID : utilisateurs, groupes, rôles, applications. Montre ce qu'un compte peut y lire. | 🟡 Audit |
| [AADInternals](https://github.com/Gerenios/AADInternals) | Boîte à outils pour administrer et tester Entra ID et Microsoft 365. Sans compte, elle dit si un domaine utilise Microsoft 365 ; avec un compte, elle devient offensive. | 🟡 Audit |
| [AzureHound](https://github.com/SpecterOps/AzureHound) | Collecte les droits et les liens d'un Azure ou d'un Entra ID, pour que BloodHound en dessine les chemins d'attaque. Ne sert pas seul. | 🟡 Audit |

### Contrôler Azure, Amazon et Google Cloud

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Prowler](https://github.com/prowler-cloud/prowler) | Passe des centaines de contrôles sur un compte Azure, Amazon, Google Cloud ou Microsoft 365. Classe les résultats par norme, dont le RGPD et NIS2. | 🟡 Audit |
| [ScoutSuite](https://github.com/nccgroup/ScoutSuite) | Relève les réglages d'un compte cloud et affiche les points à risque dans une page web. Bon pour une revue ponctuelle. | 🟡 Audit |
| [MicroBurst](https://github.com/NetSPI/MicroBurst) | Scripts pour tester Azure : services exposés, mauvais réglages et, avec un accès, secrets récupérables. Une partie est offensive. | 🟡 Audit |
| [PSRule for Azure](https://github.com/Azure/PSRule.Rules.Azure) | Vérifie des ressources ou des fichiers de déploiement Azure par rapport aux bonnes pratiques de Microsoft, avant la mise en ligne. | 🟡 Audit |
| [Checkov](https://github.com/bridgecrewio/checkov) | Relit les fichiers qui décrivent une infrastructure (Terraform, Bicep, Docker) et signale les réglages dangereux avant le déploiement. | 🟡 Audit |

### Contrôler Kubernetes

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Kubescape](https://github.com/kubescape/kubescape) | Vérifie la sécurité d'un ensemble de serveurs Kubernetes : réglages, droits, failles des images. S'appuie sur les guides de la NSA et du CIS. | 🟡 Audit |
| [kube-bench](https://github.com/aquasecurity/kube-bench) | Vérifie point par point que Kubernetes est installé selon le guide de sécurité du CIS. | 🟡 Audit |

## 5. Pentest web

Un pentest est un test d'intrusion. Ces 25 outils éprouvent un site ou une application web comme le ferait un attaquant, avec de vraies requêtes : jamais sans autorisation signée.

### Observer et scanner un site

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [OWASP ZAP](https://github.com/zaproxy/zaproxy) | Parcourt un site et relève ses défauts : protections absentes, cookies mal réglés, failles. Gratuit et complet, c'est le meilleur point de départ. Vigie l'utilise sans attaque. | 🟡 Audit |
| [Burp Suite Community](https://portswigger.net/burp/communitydownload) | Se place entre le navigateur et le site pour voir, modifier et rejouer chaque requête à la main. Outil standard des testeurs web ; le scanner automatique est réservé à la version payante. | 🟡 Audit |
| [mitmproxy](https://github.com/mitmproxy/mitmproxy) | Affiche le trafic web d'une application ou d'un téléphone, même chiffré, une fois son certificat installé dessus. Montre ce qu'une appli envoie vraiment. | 🟡 Audit |
| [Nikto](https://github.com/sullo/nikto) | Contrôle un serveur web : fichiers dangereux laissés en ligne, logiciels périmés, mauvais réglages. Détecte sans exploiter, mais se voit dans les journaux du serveur. | 🟡 Audit |
| [Wapiti](https://github.com/wapiti-scanner/wapiti) | Explore un site, teste chaque page et chaque formulaire contre les failles courantes, puis rédige un rapport. | 🟡 Audit |
| [WPProbe](https://github.com/Chocapikk/wpprobe) | Liste les extensions et thèmes d'un site WordPress, puis les failles connues de chacun. Très utile pour les petites sociétés, souvent sous WordPress. | 🔴 Offensif |
| [Retire.js](https://github.com/RetireJS/retire.js) | Repère les bibliothèques JavaScript périmées d'un site et leurs failles connues. Un vieux jQuery oublié est le cas classique. | 🟡 Audit |
| [sslscan](https://github.com/rbsec/sslscan) | Liste toutes les méthodes de chiffrement acceptées par un serveur et met en évidence les plus faibles. | 🟡 Audit |

### Découvrir les pages et les entrées cachées

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Katana](https://github.com/projectdiscovery/katana) | Robot qui parcourt un site, JavaScript compris, et liste toutes ses pages, formulaires et points d'entrée. | 🟡 Audit |
| [gau](https://github.com/lc/gau) | Retrouve les anciennes adresses d'un site dans les archives d'internet, sans visiter le site. Fait ressortir des pages supprimées mais encore connues. | 🟢 Diagnostic |
| [ffuf](https://github.com/ffuf/ffuf) | Essaie très vite des milliers de noms de pages, de paramètres ou de sous-domaines tirés d'une liste, et garde ceux qui répondent. | 🟡 Audit |
| [Gobuster](https://github.com/OJ/gobuster) | Même principe pour les dossiers, les fichiers et les sous-domaines. Simple et rapide. | 🔴 Offensif |
| [feroxbuster](https://github.com/epi052/feroxbuster) | Même principe, en profondeur : dès qu'il trouve un dossier, il fouille aussi l'intérieur. | 🔴 Offensif |
| [dirsearch](https://github.com/maurosoria/dirsearch) | Même principe, livré avec sa propre liste de mots : il marche sans préparation. | 🔴 Offensif |
| [Wfuzz](https://github.com/xmendez/wfuzz) | Remplace n'importe quelle partie d'une requête par les valeurs d'une liste pour voir ce qui réagit. Plus ancien que ffuf, mais très souple. | 🟡 Audit |
| [Arjun](https://github.com/s0md3v/Arjun) | Trouve les paramètres qu'une page accepte sans les montrer, par exemple « admin ». Ce sont souvent des entrées oubliées par les développeurs. | 🟡 Audit |

### Tester une faille précise

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [sqlmap](https://github.com/sqlmapproject/sqlmap) | Teste l'injection SQL : peut-on lire ou voler la base de données du site depuis un formulaire ou une adresse ? Peut aussi exploiter la faille. | 🔴 Offensif |
| [XSStrike](https://github.com/s0md3v/XSStrike) | Cherche les failles XSS, qui permettent de faire exécuter un script piégé dans le navigateur des visiteurs. Analyse la réponse du site avant d'essayer. | 🔴 Offensif |
| [Dalfox](https://github.com/hahwul/dalfox) | Autre chercheur de failles XSS, pensé pour aller vite et tourner en automatique. Vérifie lui-même que la faille est réelle. | 🔴 Offensif |
| [Commix](https://github.com/commixproject/commix) | Teste si une page laisse passer des commandes jusqu'au serveur. Si oui, un attaquant peut prendre la main sur la machine. | 🔴 Offensif |
| [SSRFmap](https://github.com/swisskyrepo/SSRFmap) | Teste les failles SSRF : obliger un serveur à envoyer des requêtes à la place de l'attaquant, par exemple vers le réseau interne. | 🔴 Offensif |
| [jwt_tool](https://github.com/ticarpi/jwt_tool) | Vérifie la solidité des jetons JWT, les « badges » de connexion des applications web. Dit si l'on peut en fabriquer un faux. | 🔴 Offensif |
| [Interactsh](https://github.com/projectdiscovery/interactsh) | Fournit une adresse piège et prévient dès qu'un serveur testé l'appelle. Révèle les failles « aveugles », qui ne montrent rien à l'écran. | 🔴 Offensif |

### Exploiter une faille connue

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Metasploit Framework](https://github.com/rapid7/metasploit-framework) | La grande boîte à outils d'exploitation : elle se sert d'une faille connue pour prendre réellement la main sur une machine. Prouve qu'un risque est concret. | 🔴 Offensif |
| [Exploit-DB (searchsploit)](https://gitlab.com/exploit-database/exploitdb) | Cherche, hors ligne, si une attaque publique existe pour un logiciel et sa version. Simple recherche : aucune machine n'est touchée. | 🔴 Offensif |

## 6. Active Directory

Active Directory est l'annuaire qui gère comptes, postes et droits d'un réseau Windows. Ces 14 outils montrent comment un simple compte pourrait devenir administrateur du domaine, et comment l'empêcher.

### Voir les chemins d'attaque et les fermer

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [BloodHound](https://github.com/SpecterOps/BloodHound) | Dessine les liens entre comptes, groupes et machines, et montre le chemin le plus court vers l'administrateur du domaine. L'attaquant le suit, le défenseur le coupe. | 🟡 Audit |
| [Adalanche](https://github.com/lkarlslund/Adalanche) | Carte proche, centrée sur les droits : qui peut prendre le contrôle de quel compte ou de quelle machine. Plus simple à lancer que BloodHound. | 🟡 Audit |
| [Locksmith](https://github.com/jakehildreth/Locksmith) | Trouve les mauvais réglages du service de certificats Windows (AD CS), propose le correctif et peut l'appliquer. Outil de défense. | 🟡 Audit |
| [Certipy](https://github.com/ly4k/Certipy) | Cherche les mêmes failles de certificats, côté attaquant, et peut les exploiter pour prouver le risque. | 🔴 Offensif |
| [Group3r](https://github.com/Group3r/Group3r) | Fouille les stratégies de groupe (GPO) pour y trouver des réglages dangereux, comme un mot de passe enregistré ou des droits trop larges. | 🔴 Offensif |
| [DPAT](https://github.com/clr2of8/DPAT) | Fait le bilan des mots de passe d'un domaine : trop courts, réutilisés, administrateurs mal protégés. Son rapport chiffré parle à un dirigeant. | 🟡 Audit |

### Recenser comptes, partages et droits

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [ldapdomaindump](https://github.com/dirkjanm/ldapdomaindump) | Exporte l'annuaire en pages lisibles : utilisateurs, groupes, ordinateurs, règles. Montre tout ce qu'un simple employé peut y lire. | 🔴 Offensif |
| [enum4linux-ng](https://github.com/cddmp/enum4linux-ng) | Interroge un serveur Windows ou Samba et liste utilisateurs, groupes, partages et règles de mots de passe. Dit si le serveur parle trop. | 🔴 Offensif |
| [SMBMap](https://github.com/ShawnDEvans/smbmap) | Liste les dossiers partagés du réseau et dit lesquels un compte peut lire ou modifier. Trouve vite un partage ouvert à tous. | 🔴 Offensif |
| [NetExec](https://github.com/Pennyw0rth/NetExec) | Teste un compte sur tout un réseau Windows d'un coup et dit où il fonctionne, et avec quels droits. Successeur de CrackMapExec. | 🔴 Offensif |
| [kerbrute](https://github.com/ropnop/kerbrute) | Vérifie quels noms de comptes existent dans un domaine et peut essayer des mots de passe. Attention, il peut bloquer des comptes. | 🔴 Offensif |

### Intercepter des identifiants

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Responder](https://github.com/lgandx/Responder) | Répond à la place des vrais serveurs quand un PC Windows cherche un nom sur le réseau, et récupère l'empreinte du mot de passe. Montre pourquoi couper LLMNR et NBT-NS. | 🔴 Offensif |
| [mitm6](https://github.com/dirkjanm/mitm6) | Profite de l'IPv6, actif par défaut sous Windows, pour se faire passer pour le serveur DNS du réseau. Montre pourquoi il faut maîtriser l'IPv6. | 🔴 Offensif |
| [Impacket](https://github.com/fortra/impacket) | Scripts et bibliothèque qui parlent les protocoles Windows (SMB, Kerberos, LDAP). Sert de base à beaucoup d'autres outils, dont NetExec. | 🔴 Offensif |

## 7. Mots de passe et audit d'authentification

Ces 9 outils vérifient si les mots de passe tiennent. Deux méthodes existent : casser hors ligne des empreintes déjà récupérées, ou essayer des mots de passe sur un service en ligne.

### Casser des empreintes hors ligne

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Hashcat](https://github.com/hashcat/hashcat) | Retrouve des mots de passe à partir de leurs empreintes, très vite grâce à la carte graphique. Montre combien de temps ceux d'une société résisteraient. | 🟡 Audit |
| [John the Ripper](https://github.com/openwall/john) | Même but, plutôt avec le processeur. S'attaque aussi aux fichiers protégés : ZIP, PDF, Office. | 🟡 Audit |
| [Name-That-Hash](https://github.com/bee-san/Name-That-Hash) | Reconnaît le type d'une empreinte (MD5, NTLM, SHA…). C'est l'étape avant Hashcat ou John, qui ont besoin de le savoir. | 🔴 Offensif |

### Essayer des mots de passe en ligne

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [THC-Hydra](https://github.com/vanhauser-thc/thc-hydra) | Essaie une liste de mots de passe sur un service ouvert : SSH, bureau à distance, site web, messagerie. Vérifie aussi que le blocage après plusieurs échecs fonctionne. | 🔴 Offensif |
| [Medusa](https://github.com/jmk-foofus/medusa) | Même principe que Hydra, conçu pour tester beaucoup de machines et de comptes en même temps. | 🔴 Offensif |
| [Patator](https://github.com/lanjelot/patator) | Même principe, plus souple et plus précis pour lire les réponses. Prend le relais quand Hydra ou Medusa se trompent. | 🔴 Offensif |

### Préparer les listes de mots

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [SecLists](https://github.com/danielmiessler/SecLists) | Grande collection de listes prêtes à l'emploi : mots de passe courants, noms d'utilisateurs, noms de pages. Alimente presque tous les autres outils de test. | 🔴 Offensif |
| [CeWL](https://github.com/digininja/CeWL) | Parcourt le site d'une société et en tire une liste de mots. Permet de voir si des mots de passe reprennent le vocabulaire de l'entreprise. | 🔴 Offensif |
| [CUPP](https://github.com/Mebus/cupp) | Fabrique les mots de passe probables d'une personne à partir de son prénom, de sa date de naissance ou de son animal. Très parlant en sensibilisation. | 🔴 Offensif |

## 8. Sans fil

Ces 9 outils contrôlent la sécurité du Wi-Fi. La plupart exigent une carte Wi-Fi compatible et ne s'utilisent que sur son propre réseau ou avec une autorisation signée.

### Observer les réseaux alentour

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Kismet](https://github.com/kismetwireless/kismet) | Écoute les ondes et liste les réseaux Wi-Fi, les appareils connectés et le Bluetooth alentour, sans rien émettre. Repère une borne pirate dans des locaux. | 🔵 Sécurisation |
| [Sparrow-WiFi](https://github.com/ghostop14/sparrow-wifi) | Analyseur Wi-Fi et Bluetooth avec une fenêtre : puissance des signaux, canaux, carte des réseaux. Aide aussi à dépanner une mauvaise couverture. | 🔵 Sécurisation |

### Tester la clé d'un réseau

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Aircrack-ng](https://github.com/aircrack-ng/aircrack-ng) | La suite de référence : capture les échanges Wi-Fi, puis teste la solidité de la clé WEP ou WPA. Beaucoup d'autres outils s'appuient dessus. | 🔴 Offensif |
| [hcxdumptool](https://github.com/ZerBea/hcxdumptool) | Capture ce qu'il faut pour tester la clé d'un réseau WPA, même si aucun appareil n'y est connecté. | 🔴 Offensif |
| [hcxtools](https://github.com/ZerBea/hcxtools) | Convertit ces captures dans un format que Hashcat ou John savent lire. Le maillon entre la capture et le test de la clé. | 🔴 Offensif |
| [Reaver (fork t6x)](https://github.com/t6x/reaver-wps-fork-t6x) | Teste la faille du WPS, la connexion facile des box. Si elle est présente, la clé Wi-Fi peut être retrouvée même quand elle est longue. | 🔴 Offensif |

### Enchaîner tous les tests

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Wifite2](https://github.com/kimocoder/wifite2) | Pilote les outils ci-dessus et enchaîne tous les tests Wi-Fi connus. On choisit le réseau, il fait le reste. | 🔴 Offensif |
| [Wifit3](https://github.com/derv82/wifit3) | Nouvelle version de Wifite, autonome : elle marche sous Linux, Windows et Mac, mais seulement avec certaines clés USB Wi-Fi. | 🔴 Offensif |
| [airgeddon](https://github.com/v1s1t0r1sh3r3/airgeddon) | Réunit tous les tests Wi-Fi dans un menu guidé, y compris la fausse borne qui imite un réseau connu. Évite de retenir les commandes. | 🔴 Offensif |

## 9. Analyse réseau et forensic

Le « forensic » est l'enquête numérique. Ces 19 outils servent à comprendre ce qui se passe sur un réseau, ou ce qui s'est passé sur une machine après une attaque.

### Observer le trafic réseau

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Wireshark](https://github.com/wireshark/wireshark) | Enregistre et décode tout ce qui passe sur un réseau, paquet par paquet, dans une fenêtre. L'outil de base pour comprendre une panne ou un trafic suspect. | 🔵 Sécurisation |
| [tcpdump](https://github.com/the-tcpdump-group/tcpdump) | Même capture, en ligne de commande. Idéal sur un serveur sans écran ; le fichier s'ouvre ensuite dans Wireshark. | 🔵 Sécurisation |
| [ntopng (Community)](https://github.com/ntop/ntopng) | Affiche en direct, dans une page web, qui consomme quoi sur le réseau : appareils, applications, débit. Fait ressortir une activité anormale. | 🔵 Sécurisation |
| [Zeek](https://github.com/zeek/zeek) | Observe le trafic et en tient un journal détaillé : connexions, DNS, sites, fichiers. Ne bloque rien, mais garde de quoi enquêter plus tard. | 🔵 Sécurisation |
| [Arkime](https://github.com/arkime/arkime) | Enregistre tout le trafic d'un réseau et permet d'y chercher comme dans un moteur de recherche. Puissant mais lourd : fait pour une grande structure. | 🔵 Sécurisation |

### Enquêter sur un disque ou une mémoire

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Autopsy](https://github.com/sleuthkit/autopsy) | Examine la copie d'un disque dans une interface claire : fichiers supprimés, photos, historique, chronologie. S'utilise après un incident ou un litige. | 🔵 Sécurisation |
| [The Sleuth Kit](https://github.com/sleuthkit/sleuthkit) | Le moteur d'Autopsy, en ligne de commande. Pour une analyse de disque plus fine ou automatisée. | 🔵 Sécurisation |
| [Volatility 3](https://github.com/volatilityfoundation/volatility3) | Analyse une copie de la mémoire vive : programmes en cours, connexions, code injecté. Révèle un virus qui ne laisse aucune trace sur le disque. | 🔵 Sécurisation |
| [Plaso (log2timeline)](https://github.com/log2timeline/plaso) | Réunit toutes les traces datées d'une machine (fichiers, journaux, navigateur) dans une seule chronologie. Dit ce qui s'est passé, et dans quel ordre. | 🔵 Sécurisation |

### Fouiller les traces Windows

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw) | Fouille très vite les journaux Windows et signale les traces d'attaque connues : connexions suspectes, journaux effacés, comptes créés. Bon premier réflexe après un incident. | 🔵 Sécurisation |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | Même travail, présenté en chronologie classée par gravité. Transforme des milliers de lignes de journaux en une liste lisible. | 🔵 Sécurisation |
| [Zircolite](https://github.com/wagga40/Zircolite) | Applique les règles de détection Sigma à des journaux Windows ou Linux déjà enregistrés, sans serveur à installer. | 🔵 Sécurisation |
| [Outils Zimmerman](https://github.com/EricZimmerman/Get-ZimmermanTools) | Suite de petits programmes qui lisent chacun une trace de Windows : registre, fichiers récents, programmes lancés. Une référence chez les enquêteurs. | 🔵 Sécurisation |

### Enquêter à distance sur un parc

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Velociraptor](https://github.com/Velocidex/velociraptor) | Interroge d'un coup des dizaines ou des milliers de postes pour y retrouver une trace d'attaque. Peut aussi isoler une machine du réseau. | 🔵 Sécurisation |
| [GRR Rapid Response](https://github.com/google/grr) | Outil comparable, créé par Google : un agent sur chaque poste, un serveur qui lance les recherches à distance. Plus lourd à installer. | 🔵 Sécurisation |

### Étudier un fichier ou un programme suspect

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | Transforme un programme en code lisible pour comprendre ce qu'il fait, sans l'exécuter. Créé par la NSA et gratuit, il sert surtout à étudier un virus. | 🔵 Sécurisation |
| [radare2](https://github.com/radareorg/radare2) | Même but, en ligne de commande. Très puissant, mais difficile à prendre en main. | 🔵 Sécurisation |
| [YARA](https://github.com/VirusTotal/yara) | Décrit un virus par une signature, puis cherche cette signature dans des fichiers. N'évolue plus : son successeur est YARA-X. | 🔵 Sécurisation |
| [CyberChef](https://github.com/gchq/CyberChef) | Décode, déchiffre et transforme des données dans le navigateur, par glisser-déposer. Rend lisible un texte codé trouvé dans un e-mail ou un script suspect. | 🔵 Sécurisation |

## 10. Défense, détection et durcissement

Ces 33 outils protègent, surveillent, ou entraînent à se défendre. C'est la matière première d'une offre de sécurisation.

### Filtrer et bloquer

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [pfSense CE](https://github.com/pfsense/pfsense) | Pare-feu et routeur à installer sur une machine dédiée : règles, VPN, réseaux séparés. Prend la place de la box quand une société grandit. | 🔵 Sécurisation |
| [OPNsense](https://github.com/opnsense/core) | Même rôle que pfSense, dont il est issu, avec une interface claire et des mises à jour fréquentes. Bon choix pour une petite structure. | 🔵 Sécurisation |
| [Pi-hole](https://github.com/pi-hole/pi-hole) | Bloque publicités et domaines malveillants pour tous les appareils d'un réseau, en filtrant le DNS. Tourne sur un Raspberry Pi. | 🔵 Sécurisation |
| [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) | Même principe que Pi-hole, avec DNS chiffré et contrôle parental. Retiré de l'appli Vigie le 30 novembre 2026, mais toujours au catalogue. | 🔵 Sécurisation |
| [Coraza WAF](https://github.com/corazawaf/coraza) | Pare-feu pour site web : il lit chaque requête et bloque celles qui ressemblent à une attaque. | 🔵 Sécurisation |
| [OWASP CRS](https://github.com/coreruleset/coreruleset) | Les règles que lit Coraza (ou ModSecurity) pour reconnaître les attaques web. Ce n'est pas un programme. | 🔵 Sécurisation |
| [Caddy WAF](https://github.com/fabriziosalmi/caddy-waf) | Ajoute un pare-feu web au serveur Caddy : règles, filtrage par adresse ou par pays, limite du nombre de requêtes. | 🔵 Sécurisation |
| [Fail2ban](https://github.com/fail2ban/fail2ban) | Lit les journaux d'un serveur et bloque les adresses qui échouent trop souvent à se connecter. Simple et efficace contre les essais de mots de passe. | 🔵 Sécurisation |
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | Même idée, en collaboratif : les attaquants repérés ailleurs sont bloqués d'avance. Projet français. | 🔵 Sécurisation |

### Détecter une intrusion

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Wazuh](https://github.com/wazuh/wazuh) | Surveille tout un parc : journaux, fichiers modifiés, failles, conformité, avec alertes et tableau de bord. La pièce centrale d'une offre de surveillance. | 🔵 Sécurisation |
| [Suricata](https://github.com/OISF/suricata) | Analyse le trafic réseau et alerte, ou bloque, quand il reconnaît une attaque. S'ajoute à OPNsense ou pfSense. | 🔵 Sécurisation |
| [Snort 3](https://github.com/snort3/snort3) | Même rôle que Suricata. C'est le détecteur d'intrusion historique, maintenu par Cisco. | 🔵 Sécurisation |
| [Falco](https://github.com/falcosecurity/falco) | Surveille en direct ce que font les programmes d'un serveur Linux ou d'un conteneur, et alerte sur un comportement anormal. | 🔵 Sécurisation |
| [osquery](https://github.com/osquery/osquery) | Interroge un ordinateur comme une base de données : programmes lancés, ports ouverts, comptes. Pratique pour contrôler l'état d'un parc. | 🔵 Sécurisation |
| [Sigma](https://github.com/SigmaHQ/sigma) | Format commun pour décrire une attaque à repérer dans des journaux, avec plus de 3 000 règles prêtes. Se charge dans Chainsaw, Zircolite ou un outil de surveillance. | 🔵 Sécurisation |
| [sysmon-modular](https://github.com/olafhartong/sysmon-modular) | Réglages tout prêts pour Sysmon, qui fait tenir à Windows un journal bien plus détaillé. À coupler avec Wazuh. | 🔵 Sécurisation |
| [Sigwood](https://github.com/helixmap/sigwood) | Relit des journaux déjà présents (Pi-hole, Zeek, syslog) et signale les comportements suspects, sans rien installer de lourd. | 🔵 Sécurisation |
| [ClamAV](https://github.com/Cisco-Talos/clamav) | Antivirus libre, surtout utile sur un serveur de messagerie ou de fichiers. Ne remplace pas la protection complète d'un poste Windows. | 🔵 Sécurisation |
| [MISP](https://github.com/MISP/MISP) | Plateforme d'échange d'informations sur les menaces entre organisations : adresses, fichiers, méthodes. Destinée à une équipe spécialisée. | 🔵 Sécurisation |

### Piéger les intrus

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [OpenCanary](https://github.com/thinkst/opencanary) | Imite des services (dossier partagé, SSH, base de données) que personne ne doit toucher. La moindre visite déclenche une alerte : un intrus est dans le réseau. | 🔵 Sécurisation |
| [Cowrie](https://github.com/cowrie/cowrie) | Faux serveur SSH qui laisse entrer l'attaquant et enregistre tout ce qu'il fait. Sert surtout à observer et à apprendre. | 🔵 Sécurisation |

### Protéger les postes, les serveurs et les données

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [KeePassXC](https://github.com/keepassxreboot/keepassxc) | Coffre-fort de mots de passe chiffré, sur l'ordinateur, sans serveur ni abonnement. Parfait pour un indépendant. | 🔵 Sécurisation |
| [Vaultwarden](https://github.com/dani-garcia/vaultwarden) | Coffre-fort de mots de passe partagé, à héberger soi-même et compatible avec les applis Bitwarden. Convient à une équipe. | 🔵 Sécurisation |
| [VeraCrypt](https://github.com/veracrypt/VeraCrypt) | Chiffre un disque, une clé USB ou un dossier coffre-fort. En cas de vol, les données restent illisibles. | 🔵 Sécurisation |
| [Harden-Windows-Security](https://github.com/HotCakeX/Harden-Windows-Security) | Durcit Windows avec les seules méthodes officielles de Microsoft (Defender, BitLocker, pare-feu), puis vérifie le poste et lui donne une note. | 🔵 Sécurisation |
| [hardentools](https://github.com/hardentools/hardentools) | Désactive en un clic des fonctions risquées de Windows et d'Office, comme les macros. Prévu pour des particuliers exposés, pas pour un parc d'entreprise. | 🔵 Sécurisation |
| [DevSec Hardening](https://github.com/dev-sec/ansible-collection-hardening) | Recettes Ansible qui durcissent d'un coup des serveurs Linux, SSH, nginx et MySQL. Utile dès qu'il y a plusieurs serveurs à régler pareil. | 🔵 Sécurisation |
| [Uptime Kuma](https://github.com/louislam/uptime-kuma) | Vérifie sans arrêt qu'un site ou un serveur répond et que son certificat est valable, et prévient par e-mail ou message. Facile à proposer à un client. | 🔵 Sécurisation |

### Tester ses défenses

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Gophish](https://github.com/gophish/gophish) | Organise de fausses campagnes d'hameçonnage pour former les employés et mesurer qui clique. Accord écrit de la direction obligatoire. | 🔵 Sécurisation |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | Bibliothèque de petits tests qui imitent chacun une technique d'attaque. Dit si l'antivirus ou Wazuh la voit passer. | 🔴 Offensif |
| [MITRE Caldera](https://github.com/apache/caldera) | Simule une attaque complète, étape par étape, pour entraîner une équipe de défense. S'appelle désormais Apache Caldera. | 🔴 Offensif |
| [Infection Monkey](https://github.com/guardicore/monkey) | Se propage dans un réseau comme un virus, mais sans dégâts, pour montrer jusqu'où irait un intrus. | 🔴 Offensif |
| [Stratus Red Team](https://github.com/DataDog/stratus-red-team) | Rejoue des techniques d'attaque dans un compte cloud (Amazon, Azure, Google) pour vérifier que les alertes se déclenchent. | 🔴 Offensif |

## 11. Pentest et audit assistés par IA

Ces 21 outils ont deux usages : vérifier qu'une IA est sûre, ou confier un test d'intrusion à une IA. Dans le second cas, l'IA agit seule et peut faire des dégâts. La plupart demandent une clé d'IA payante ou un modèle installé chez soi.

### Vérifier qu'une IA est sûre

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [garak](https://github.com/NVIDIA/garak) | Scanner de failles pour IA, édité par NVIDIA : il tente de lui faire dire des choses interdites, de la détourner ou de lui soutirer des données. | 🔵 Sécurisation |
| [promptfoo](https://github.com/promptfoo/promptfoo) | Envoie des questions pièges à un assistant IA pour voir s'il dévoile des données ou sort de son rôle. Racheté par OpenAI, il reste gratuit et libre. | 🔴 Offensif |
| [SkillSpector](https://github.com/NVIDIA/SkillSpector) | Vérifie qu'une « compétence » à ajouter à un assistant IA ne cache pas d'instructions piégées. À passer avant de l'installer. Édité par NVIDIA. | 🔵 Sécurisation |
| [mcp-scan](https://github.com/snyk/agent-scan) | Contrôle les extensions (serveurs MCP) branchées sur un assistant IA pour y trouver des pièges. S'appelle désormais Snyk Agent Scan et demande un compte Snyk. | 🔵 Sécurisation |

### Chercher des failles dans du code

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Vulnhuntr](https://github.com/protectai/vulnhuntr) | Suit le trajet d'une donnée dans du code Python, de la saisie de l'utilisateur jusqu'au serveur, pour trouver des failles exploitables à distance. | 🔵 Sécurisation |
| [DeepAudit](https://github.com/lintsinghua/DeepAudit) | Plusieurs IA relisent un projet, cherchent les failles, se contredisent pour écarter les fausses alertes, puis rédigent un rapport. | 🔵 Sécurisation |
| [open-kritt](https://github.com/Kritt-ai/open-kritt) | Découpe la recherche de failles en petites tâches confiées à plusieurs IA, puis fusionne et classe les résultats. | 🔵 Sécurisation |

### Se faire aider pendant un test

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [PentestGPT](https://github.com/GreyDGL/PentestGPT) | Né comme un conseiller qui dit quoi tester ensuite, il sait maintenant enchaîner lui-même les étapes d'un test d'intrusion. | 🔴 Offensif |
| [Nebula](https://github.com/berylliumsec/nebula) | Mène un test avec de vrais outils, dans le périmètre et avec les validations fixés par l'utilisateur. Garde les preuves et prépare le rapport. | 🔴 Offensif |
| [Burp AI Agent](https://github.com/six2dez/burp-ai-agent) | Ajoute une IA à Burp Suite pour analyser les requêtes et suggérer des tests. S'appelle désormais Custom AI Agent. | 🔴 Offensif |
| [DorkAgent](https://github.com/yee-yore/DorkAgent) | Rédige et lance des recherches Google très ciblées pour trouver des pages ou fichiers sensibles laissés en ligne par une société. | 🔴 Offensif |

### Laisser une IA mener le test

| Outil | À quoi il sert | Cadre |
| --- | --- | --- |
| [Strix](https://github.com/usestrix/strix) | Des agents IA testent une application, prouvent chaque faille trouvée et proposent le correctif. | 🔴 Offensif |
| [Shannon](https://github.com/KeygraphHQ/shannon) | Lit le code source d'une application web, repère les points faibles, puis les exploite vraiment. Ne signale que ce qu'il a prouvé. Jamais sur un site en service. | 🔴 Offensif |
| [PentAGI](https://github.com/vxcontrol/pentagi) | Équipe d'agents IA qui planifie et exécute un test complet avec plus de 20 outils (Nmap, sqlmap…), dans un environnement isolé, puis rend un rapport. | 🔴 Offensif |
| [pentest-ai](https://github.com/0xSteph/pentest-ai) | Fait mener un test web par une IA, puis rejouer chaque attaque par un contrôleur indépendant. Seul ce qui est prouvé est marqué comme confirmé. | 🔴 Offensif |
| [Xalgorix](https://github.com/xalgorix/xalgorix) | Suit une méthode en 22 étapes sur un site web, puis rejoue chaque faille avant de l'annoncer. Peut tourner entièrement chez soi. | 🔴 Offensif |
| [RedAmon](https://github.com/samugit83/redamon) | Dresse la carte de ce qui est exposé, attaque après validation humaine, puis propose les corrections dans le code. | 🔴 Offensif |
| [PentestAgent](https://github.com/GH05TCREW/pentestagent) | Pilote Nmap, Metasploit ou sqlmap à partir d'une consigne, seul ou en équipe d'agents. Fournit des scénarios tout prêts. | 🔴 Offensif |
| [Decepticon](https://github.com/BitterSecurity/Decepticon) | Équipe d'agents qui déroule une attaque complète, du repérage à la prise de contrôle, pour mettre une défense à l'épreuve. | 🔴 Offensif |
| [hackingBuddyGPT](https://github.com/ipa-lab/hackingBuddyGPT) | Outil de recherche universitaire pour créer un agent d'attaque en quelques dizaines de lignes. Pour apprendre, en labo. | 🔴 Offensif |
| [ARTEX](https://github.com/BaaRai/ARTEX) | Agents autonomes qui planifient et mènent une attaque complète. À éviter : des pirates s'en servent, [le FBI a lancé l'alerte en novembre 2026](https://www.bleepingcomputer.com/news/security/fbi-warns-artex-ai-hacking-tool-is-powering-global-cyberattacks/) et l'auteur a supprimé le dépôt d'origine le 8 octobre. Le lien du catalogue mène à une copie faite par un tiers. | 🔴 Offensif |
