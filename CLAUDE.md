# Vigie — contexte pour Claude Code

Vigie est un logiciel de **diagnostic de cybersécurité pour TPE/PME françaises**.
Il lance des contrôles, traduit les résultats en « français de patron » et produit
un rapport (page imprimable, texte, données). Développeur : **Anass**, solo.

> Ce fichier est le point d'entrée. Pour le détail technique et la feuille de route
> semaine par semaine, voir **`LISEZMOI.md`**. Pour les décisions produit prises avec
> Anass (format du livrable, accroches, critères de tri des outils), voir **`VISION.md`**.
> Pour le marché, la cible et surtout le **cadre légal du diag gratuit**, voir **`MARCHE.md`**.
> Pour le positionnement (« le cyber accessible, comme un plombier ») et la première
> niche (cabinets comptables), voir **`POSITIONNEMENT.md`**.

## Comment travailler ici (IMPORTANT)

- **Réponds toujours en français**, direct, concis, phrases courtes. Anass a un
  **très faible niveau d'anglais** : rien en anglais, et traduis tout texte étranger.
- **Zéro ligne de code pour Anass.** L'objectif est : il clique un bouton, ça marche
  (« un bouton = boum »). Il pilote Vigie par l'**interface web**
  (`python3 -m vigie interface`) ou les installeurs double-clic
  (`installer-mac.command`, `installer-windows.ps1`). Quand une commande est
  inévitable, tu la lances toi-même ou tu la mets dans un script double-cliquable —
  tu ne lui fais pas taper des lignes.
- Explique simplement, montre les résultats, finis par **une seule** prochaine action.
- Avant d'exécuter, signale en une ligne tout risque légal/fiscal.
- Chiffres : en toutes lettres seulement s'il te parle en vocal (sinon il les entend
  en anglais) ; à l'écrit, chiffres normaux.

## Le produit

Deux offres :
1. **Diagnostic externe GRATUIT** — à partir d'**informations publiques uniquement**
   (OSINT passif). C'est l'accroche commerciale : révéler au dirigeant un problème
   concret et tangible, pour donner envie de la sécurisation.
2. **Sécurisation (payant)** — durcissement / hardening après le diag.

Plus tard : **audit payant** = scan actif sur autorisation signée.

Cible : TPE/PME françaises. But d'Anass : activité à distance, nomade.

## Cahier des charges UX (priorité absolue)

Anass n'est pas développeur (il est TSSR). L'app doit respecter, sans compromis :

- **Tout en local sur son Mac.** Il lance tout depuis chez lui, en local — c'est assumé.
- **Un bouton = boum.** Il tape un domaine, il clique, ça part. **Aucune ligne de
  code, aucun jargon, aucun « blabla ».**
- **Il voit ce qui se passe en direct** : quel dépôt / outil tourne en ce moment, en clair.
- **Les outils s'enchaînent** automatiquement (pipeline), sorties agrégées.
- **Retranscription naturelle** : les sorties techniques brutes sont **traduites en
  langage clair** pour un non-technicien. C'est le rôle de `vigie/rapport.py` et
  `vigie/scenarios.py` — à soigner en priorité. Pas de sortie brute incompréhensible
  à l'écran : toujours « ce que ça veut dire » en français simple.
- **Interface claire et stylisée.** Le design fin viendra plus tard, mais ça doit
  être limpide dès maintenant.
- **Trouver les meilleurs combos d'outils** est un objectif central : lancer plusieurs
  dépôts sur la même cible, comparer les sorties, garder ceux qui rendent le mieux
  (`vigie/banc.py` / `vigie/comparaison.py`). On peut garder les 222 outils tant
  qu'ils s'enchaînent proprement et que leurs sorties restent lisibles.

## Les règles d'or (garde-fou légal — voir `vigie/autorisation.py`)

- Un **scan actif** (ports, failles) ne se lance **jamais sans autorisation signée**
  du client. Vigie le refuse sans le fichier (art. 323-1 du Code pénal).
- Le **diag gratuit** n'utilise que des sources **publiques / passives**.
- Les **outils offensifs** (famille GATE, voir plus bas) ne sont **jamais** dans un
  pipeline automatique ni dans le diag gratuit.
- **Les fuites de données (HIBP, dark web) ne sont PAS dans le diag gratuit à froid.**
  Chercher les adresses d'un prospect dans des fuites est interdit (CNIL : réutilisation
  de données de fuite interdite ; recel art. 321-1) tant qu'il n'a pas prouvé qu'il
  contrôle son domaine. → seulement **après son accord** et vérification de domaine
  (offre payante). Le gratuit à froid se limite à : DNS/email usurpable, typosquatting,
  exposition publique du site. Cadre complet : `MARCHE.md` §2.
- Chaque rapport est **relu par un humain** avant envoi.

## Où en est le code (socle v0.1.0)

Application Python structurée, mécanique fonctionnelle. Points d'entrée :
- `python3 -m vigie diagnostic domaine.fr --societe "..."` → lance le diag, écrit
  les rapports dans `rapports/`
- `python3 -m vigie interface` → **Vigie dans le navigateur** (+ `--reseau-local`
  pour piloter depuis le téléphone sur le même Wi-Fi)
- `python3 -m vigie modules` / `python3 -m vigie outils` → liste les contrôles et
  les outils externes (installés, branchés, licence)

Modules de contrôle déjà écrits (bloc Exposition) : `mail` (SPF/DKIM/DMARC),
`site` (TLS/certificat/en-têtes), `pseudos` (Sherlock), `domaines` (dnstwist),
`checkdmarc`, `conformite` (questionnaire assureur), et depuis le 21/11/2026 le
premier lot d'outils : `chiffrement` (SSLyze), `qualite_site` (Lighthouse),
`technos` (httpx), `sousdomaines` (Subfinder), `archives` (gau), `metadonnees`
(ExifTool), `adresses` (theHarvester), `apercu` (capture gowitness dans le rapport).
Tableau complet : `LISEZMOI.md`, « Ce qui existe ».

Règles apprises sur le premier vrai scan (21/11/2026) :
- **Une clé de constat = un seul problème.** Deux problèmes sous la même clé
  fusionnent et l'un disparaît du rapport (c'est arrivé avec DMARC).
- **Résolveurs publics** pour les outils (`reseau.SERVEURS_DNS`) : la box internet
  sature et met ~2 s par question.
- **Jamais installer un paquet sur son seul nom** (npm/PyPI) : 63 faux outils
  avaient été posés ainsi. `installeur.methodes()` n'essaie que la doc de l'outil
  et son dépôt exact.
- **Lighthouse** : pour les protections, lire le détail (`severity`), pas la note.
- **theHarvester** : uniquement `adresses.SOURCES` (aucune source de fuite) ;
  ExifTool et theHarvester **comptent** les noms, ne les listent jamais.

**Audits sur autorisation (21/11/2026)** : `vigie/mandat.py` prépare l'autorisation à
faire signer (`python3 -m vigie autorisation ...`) ; `vigie/manuel.py` lance un outil
actif (nmap, nuclei) seulement si la fiche couvre cible + test + date, avec le scan
signé et la cible retapée, et note tout dans `journal/lancements.jsonl` ;
`vigie/interface_manuel.py` = l'onglet « Outils manuels » de l'interface. Aucun outil
GATE branché : ils attendent le serveur d'entraînement d'Anass (à louer plus tard).
`vigie/ports.py` traduit un scan Nmap en français ; `essais/scanner-ma-maison.command`
scanne le réseau privé d'Anass, lancé par lui.

Brique de **sélection d'outils** — le cœur de la méthode d'Anass : lancer plusieurs
dépôts GitHub sur une même cible, comparer les sorties en chiffres, garder les
meilleurs. Fichiers : `vigie/lanceur.py`, `vigie/banc.py`, `vigie/comparaison.py`,
`vigie/decouverte.py` (devine la ligne de lancement d'un outil en lisant son aide).

Installation en masse des outils du catalogue : `vigie/installeur.py` +
`installer-mac.command` / `installer-windows.ps1` / `installer-linux.command`.
`vigie/presence.py` dit quels outils du catalogue sont **installés sur la machine**
(badge « installé » dans l'onglet « Lancer un outil », et `python3 -m vigie registre`).
Attention : **le nom d'un outil n'est pas toujours sa commande** (ClamAV → `clamscan`,
The Sleuth Kit → `fls`, Fail2ban → `fail2ban-client`) ; `vigie outils` ne liste que
la quarantaine d'outils de l'enchaînement automatique, pas les 216.

**Explications en français (24/11/2026)** : `vigie/fiches_outils.py` donne pour chaque outil lançable seul son rôle, la cible attendue (domaine, URL, pseudo, e-mail, téléphone, fichier, dossier, aucune) et son mode (cible / service / appli / Windows / capture / règles / compte / à la main). « Lancer un outil » vérifie la cible AVANT de lancer et explique en français si ça ne colle pas ; `vigie/erreurs.py` traduit les erreurs courantes des outils et des installations. La sortie brute reste dans « Détail technique ». Un message d'erreur non reconnu = ajouter un motif dans `erreurs.py`.

**Diagnostic complet (24/11/2026)** : demande d'Anass, les **42 outils du diag gratuit
tournent ensemble** (choix « Complet » par défaut dans l'interface, `--complet` en
commande). `cli.lancer` lance les contrôles en parallèle (6 à la fois, 2 Chrome au plus,
délai par contrôle, un plantage n'arrête plus le diagnostic). `vigie/indices.py` tire du
domaine les entrées des outils (réseaux sociaux du site, nom de la société, numéros —
jamais écrits). `vigie/modules/complet.py` = les nouveaux branchements.
`vigie/diag_gratuit.py` = une ligne par outil des 42 dans le rapport technique, y compris
ceux qui ne peuvent pas tourner (Pi-hole, Web-Check, Datashare, Flowsint,
InVID, geo-sleuth, IVRE, auto-archiver, Toutatis) et **Robin, écarté (dark web)**.

**Fiabilité du diag complet (24/11/2026, 1er complet sur la VM Ubuntu, 58/100)** :
- **Jamais un point « important » sur l'avis d'un seul outil réseau.** httpx « pas
  chiffré » est recoupé par `reseau.https_repond()` (2 essais) : oui = rien, non = important,
  pas de réponse claire = « à confirmer », hors note. SSLyze et WhatWeb réessaient une fois
  et disent si Vigie, lui, arrive à se connecter.
- Un outil muet dit **pourquoi** (`outils.pourquoi()` + `erreurs.py`), jamais « réinstaller ».
- dnstwist muet en 0 s = installé **sans dnspython** : Vigie le relance sur le DNS de la
  machine ; l'installeur ajoute le module. dnsrecon : repli sur le DNS de la machine.
- LinkChecker borné (4 min, 400 liens) ; les 4 outils de pseudo tournent **en parallèle**,
  5 min max chacun, résultat partiel gardé.
- `vigie/recettes.py` : installation à part des outils que la doc fait rater sous Ubuntu
  (EyeWitness, Metagoofil, PhoneInfoga, uncover, sitespeed.io et Unlighthouse avec un
  Node 22 posé à part, dnstwist + dnspython). Empreintes vérifiées, dépôt exact.

**Installeur Linux (25/11/2026, 1re install complète sur la VM Ubuntu, Python 3.14 :
93 prêts / 117 ratés)** : apt passe **un par un** et sans question à l'écran (verrou
dpkg) ; npm s'installe dans le dossier de Vigie avec Node 22 (plus de droits admin) ;
un outil pipx qui rate ou ne démarre pas est retenté avec un **Python 3.12 à part**
(`pipx --fetch-missing-python`), et `pkg_resources` manquant = on ajoute setuptools ;
nouvelles recettes dans `vigie/recettes.py` (go aux bons modules, programmes officiels
GitHub vérifiés, scripts Python copiés depuis leur dépôt) ; `recettes.MANUELS` = outils
à poser à la main (serveurs, Windows, Kali, Kubernetes), comptés à part dans le bilan.
« ne démarre pas » note maintenant la raison. Un bilan vide ne fait plus planter la relance.
**26/11/2026 : Ubuntu a tué l'installeur (mémoire pleine, signal 9) vers l'outil 108.**
Depuis : nombre d'installations de front = « auto » d'après la mémoire libre (4 au plus,
`--parallele N` ou `VIGIE_PARALLELE=N` pour forcer) ; les compilations (pip, pipx, go)
passent **une par une** et attendent 1 Go libre (`recettes.chantier`, `--compilations`) ;
Go/make limités à 2 cœurs ; le bilan est écrit **après chaque outil** (une coupure ne perd
plus rien, la relance reprend). build-essential + python3-dev ajoutés à la base apt.
**Outils installés à la main (26/11/2026)** : onglet « Lancer un outil », section
« Je l'ai installé à la main » (`vigie/a_la_main.py`, route `/outil/brancher`, depuis la
machine seulement) : Anass montre le programme ou son dossier, Vigie écrit un lanceur au nom
de la commande attendue (jamais par-dessus un vrai programme), vérifie qu'il démarre (pas
pour une appli ou un service) et le note dans `~/vigie-installation.json`. L'installeur
reconnaît un outil « à la main » déjà présent au lieu de le noter en échec.
**2e installation complète (26/11/2026, 130 prêts / 2 vrais échecs)** : pipx **ignore
`--python` quand on lui passe `--force`** → la réparation « Python 3.12 » désinstalle
d'abord puis réinstalle ; un « déjà installé » de pipx (reste d'une installation coupée)
est vérifié et refait. Un outil qui ne démarre pas dit toujours pourquoi (commande
introuvable, arrêt par le système, code). Disque : restes `go-build*`/`pip-*` et caches
Go/pip/uv vidés quand il reste < 6 Go et qu'aucune autre compilation ne tourne
(`recettes.chantier`), cache Go vidé après chaque `go install`, dossier temporaire vidé au
départ. npm ENOTEMPTY = reste retiré puis 2e essai. Une recette qui rate ne retombe plus
sur un module deviné « (dépôt) ». garak et Nebula pèsent ~6 Go chacun (torch + CUDA).
Rappel honnête : Vigie pilote le **moteur en ligne de commande** des outils (sorties JSON/XML
traduites) ; services (Wazuh, OpenVAS), applis (Burp, Ghidra) et exploration à la main
restent dans l'interface de l'outil.

**Tri des 84 outils « à la main » (26/11/2026)** : 4 passent en automatique
(`recettes.py`) : Nuclei Templates (`nuclei -update-templates`, sinon copie du dépôt),
Maester et Monkey365 (audit Microsoft 365 : PowerShell 7 officiel posé à part, empreinte
vérifiée, puis PowerShell Gallery), OWASP ZAP (archive officielle, empreinte lue dans
`ZapVersions.xml`, Java d'Ubuntu si absent). Chaque outil à la main a sa vraie raison ;
`recettes.PAS_ICI` = rien à faire sur la machine de Vigie (chez le client, Windows,
offensif, doublon) et le bilan les compte à part (`pas_ici` / `a_poser`). Utiles à la main :
OpenVAS et Wazuh (plus tard sur un serveur loué), Burp, ScubaGear et HardeningKitty (PC
Windows), BloodHound (client avec Active Directory).

**Relecture du 1er rapport complet (26/11/2026, 68/100)** : un texte de conséquence peut
avoir des **variantes** selon la situation réelle (`consequences.VARIANTES`, ex. DMARC en
quarantaine ≠ absent). Une même mesure = **une seule ligne** (vitesse de l'accueil : clé
`lenteur` pour Lighthouse et sitespeed.io ; Unlighthouse ne recompte pas l'accueil). Un
constat porte le nom de l'outil **qui l'a vu** (`sources=`, ex. tlsx dans le module SSLyze).
**Jamais un « correct » sans vraie recherche** : Metagoofil fini en < 5 s = non réalisé ;
gau muet = Vigie relit la Wayback Machine. Faux positifs écartés : `pseudos.FAUX_POSITIFS`
(Myspace), `liens.TECHNIQUES_WORDPRESS` (wp-json, feed, miniatures) et refus anti-robots.
Pannes : dnstwist trop long = recherche réduite aux fautes courantes, 9 min au total, durée
vraie dans le message ; dnsrecon planté = Vigie lit lui-même SRV/IPv6 et le bilan dit
« en panne » (`panne` dans les données) ; WhatWeb lancé avec un correctif Ruby (`RUBYOPT`) ;
sitespeed.io avec `analysisstorer` + lecture du résumé. `outils.pourquoi` donne maintenant
la **vraie ligne d'erreur** d'une trace Python ou Ruby.

**Conséquences pour le dirigeant (24/11/2026)** : demande d'Anass, chaque constat non
« Correct » a un onglet **Conséquences** (ce qu'un attaquant peut faire / ce que ça coûte /
côté loi / côté assurance / exemple réel sourcé) à côté de l'onglet **À corriger
(technique)**. Données dans `vigie/consequences.py` (une clé = la clé du constat ; un
nouveau constat = ajouter sa fiche, un test le vérifie). Sources : `docs/sources-consequences.md`.
Règle : toujours « peut », aucun montant d'amende par constat (plafonds une seule fois dans
le cadre légal). La phrase d'en-tête suit la lettre : un D dit clairement qu'il faut agir.

**Ouvrir un outil (26/11/2026)** : demande d'Anass, l'onglet « Ouvrir un outil » (`/ouvrir`,
`vigie/graphiques.py` + `vigie/interface_graphiques.py`) ouvre ~40 outils avec **leur propre
interface** : logiciel à fenêtres (Ghidra, Burp, ZAP, Autopsy…), service web démarré si
besoin (commande, service systemd via `pkexec`, conteneur ou `docker compose`) puis page
ouverte (Wazuh, OpenVAS, SpiderFoot, Uptime Kuma…), console dans un terminal (Metasploit,
Shannon, Strix…). Rien n'est scanné à l'ouverture. Outils d'audit et GATE : case
« labo ou autorisation signée » obligatoire, chaque ouverture notée dans
`journal/ouvertures.jsonl`. Toujours jamais dans un diagnostic ni en automatique. Les lignes
de démarrage viennent des docs : à confirmer sur la VM.

**« Lançable » honnête (26/11/2026)** : retour d'Anass sur la VM, trop d'outils étaient
marqués « lançable » puis tombaient sur « Vigie ne sait pas encore le lancer » ou lançaient
une commande cassée. Cause : `lancer_seul._depuis_usage` devinait une ligne depuis l'usage
du catalogue même quand la cible atterrissait sur un dictionnaire, un fichier de sortie ou
le nom du programme (`gobuster -u {url} -w {wordlist}`, `hydra -P {cible}`, `bash
airgeddon.sh`, CeWL…). Désormais `_depuis_usage` ne devine QUE les lignes sûres (un seul
emplacement de cible, aucun `{wordlist}`/`{port}`/script `python x.py`, aucun morceau resté
qui ressemble à une cible). `lancer_seul.lancable_ici(nom)` décide « proposable au
lancement » = mode « cible » + ligne connue + ligne SÛRE (vérifiée, ou type de cible connu
pour que Vigie valide). « Lancer un outil » (`interface_outils.py`) n'offre dans le menu et
ne marque `lançable` QUE ces outils ; le reste est `à ouvrir` (il a sa propre interface,
dans `graphiques.INTERFACES`) ou `à la main` (badges + légende). Vraies recettes ajoutées
(fiche `ligne=` dans `fiches_outils.py`, cible validée) pour le bloc domaine/URL : CeWL,
Nikto, Wapiti, Katana, Dalfox, dirsearch, sqlmap, tlsx, WPProbe, Metagoofil. Un nouvel outil
lançable = lui écrire une fiche avec sa `ligne` et son type de cible, jamais compter sur le
deviné. Les codes couleur ANSI des sorties sont retirés par `outils.sans_couleurs()`.

**SpiderFoot (26/11/2026)** : demande d'Anass (« lui-même regroupe »). La doc proposait
`pipx install spiderfoot-ng` : **fork tiers, pas l'officiel** → retiré de `docs_outils.json`,
désinstallé par la recette. Recette `recettes.RECETTES["spiderfoot"]` = dépôt officiel
smicallef/spiderfoot + **Python 3.12 à part** (`recettes.python_a_part` : python-build-standalone
officiel, empreinte SHA256SUMS vérifiée ; lxml < 5 ne s'installe pas sous 3.14). Lanceur
`spiderfoot` = `sf.py` → son interface web s'ouvre par « Ouvrir un outil ». En ligne de
commande depuis « Lancer un outil » (famille audit : propres cibles seulement) avec
`vigie/spiderfoot.py` : **25 modules seulement** (`MODULES`, publics, gratuits, sans clé ;
`ECARTES` = fuites/dark web, scans actifs, données personnelles, trop lents), sortie
filtrée `-F` (jamais WHOIS brut ni données brutes), résumé français (mauvaises nouvelles
d'abord). SpiderFoot répond code 0 même planté : `spiderfoot.panne()` lit son journal
(liste des extensions publicsuffix.org non téléchargée, sources injoignables). Avant le
scan, le réglage `_dnsserver` de sa base est mis sur un résolveur public (box lente).
Délai par fiche (`fiches_outils._f(delai=)`, 20 min pour SpiderFoot) ; au-delà,
`lancer_seul._executer` arrête **tout le groupe de processus** (Ctrl+C puis de force) et
garde la sortie partielle (`PYTHONUNBUFFERED=1`). Le scan reste visible dans l'interface
de SpiderFoot (onglet « Scans »).
**28/11/2026, 1er essai VM** : la reprise gardait SpiderFoot « prêt » (commande `sf` du
fork) → `recettes.LANCEURS_DE_RECETTE` : tant que le lanceur d'une recette manque,
`a_reparer()` le refait. garak/Nebula sans commande = reste pipx d'installation coupée :
`installeur.effacer_reste_pipx` retire le dossier `venvs/<outil>` avant la réinstallation.
Catalogue de « Lancer un outil » : **noms cliquables** (lançable → formulaire avec l'outil
choisi ; à ouvrir → ouvert direct s'il est installé et sans case d'engagement, sinon sa
carte dans « Ouvrir un outil »).

**Ouvrir un outil, retours VM (28/11/2026)** : un outil qui ne s'ouvre pas dit
**précisément ce qui manque** (`graphiques.manques()` : Docker absent / arrêté / sans droit,
dossier pas copié, Node 22). Docker était la cause d'ARTEX « pas installé » : l'installeur
Linux pose `docker.io` + `docker-compose-v2`, le démarre et met le compte dans le groupe
docker (avant reconnexion, Vigie passe par `sg docker`). ARTEX : `.env` créé depuis
`.env.example` avec mots de passe au hasard (`preparer_env`, jamais par-dessus un `.env`),
1re construction jusqu'à 40 min. mitmproxy 11+ : page protégée par un jeton lu dans le
journal (`_url_avec_jeton`), mitmweb n'ouvre plus d'onglet. Shannon (non installé par
Vigie) : `npx --yes` d'un Node ≥ 22 (`npx22()`, celui de Vigie d'abord), Docker exigé,
phrase d'attente en français dans le terminal. **Bloc « Je l'ai installé à la main »
retiré de la page** (Anass : « j'ai rien compris, j'en veux pas ») ; la route et
`a_la_main.py` restent, Burp est cherché aussi dans `~/BurpSuiteCommunity`.

**Clé d'IA et badges (28/11/2026, après-midi)** : Anass ne savait pas où mettre une clé
d'IA (PentestGPT s'arrêtait en anglais). `vigie/cles_ia.py` : partie « Ta clé d'IA » en
haut de « Ouvrir un outil » (route `/ouvrir/cle`, depuis la machine seulement),
fournisseur + clé (+ modèle pour Strix), gardée dans `~/.config/vigie/cles-ia.env`
(droits 600, jamais dans le dépôt, jamais réaffichée). Donnée **aux seuls outils `ia=True`**
(PentestGPT, Strix, Shannon, ARTEX, PentAGI, RedAmon) par l'environnement ; un terminal la
relit (`set -a; . fichier`). Sans clé : refus en français avec bouton vers le formulaire
(après la case d'engagement). Clé validée (lettres, chiffres, - . _) car lue par bash.
Badge `à la main` renommé **`hors Vigie`** (Anass croyait devoir installer à la main).
Catalogue : clic sur un nom lançable = case cible + bouton Lancer sous le nom.

**Disque des outils plein (28/11/2026, soir)** : le disque de 50 Go de la VM est arrivé à
0 octet. `liberer-place.command` (double-clic) montre ce qui prend la place, vide restes et
caches (Go, y compris `go clean -modcache`, pip, uv, npm, pipx, cache de construction
Docker, images sans nom ; jamais conteneurs ni volumes) et propose de retirer garak et
Nebula (~6 Go chacun). L'installeur saute un outil lourd sans la place
(`installeur.GROS_OUTILS_MO`, message français) ; « Ouvrir un outil » refuse un
`docker compose up` pas encore construit sans la place (`graphiques.PLACE_DOCKER_MO`,
sur le disque de Docker ET celui des outils).

**Avancement en direct (28/11/2026)** : demande d'Anass, la page d'un outil lancé
(« Lancer un outil ») montre où il en est, mise à jour toutes les 2 s (`vigie/avancement.py`,
route `/outil/resultat/<id>/etat`). `lancer_seul._executer` lit la sortie au fil de l'eau
(`suivi=`). Jamais un faux pourcentage : **vrai %** si l'outil l'écrit dans ses 3 dernières
lignes (« 45% », « Requests: 50/200 ») ; sinon **estimation** d'après la médiane des 5
derniers lancements réussis ici (`journal/durees-outils.json`, plafond 95 %) ; sinon
(1er lancement) pas de % : temps écoulé / arrêt automatique, lignes déjà écrites, et les
dernières lignes de l'outil (repliées, en anglais).

**Mes propres cibles (26/11/2026)** : demande d'Anass, pas d'autorisation signée à
lui-même pour SES cibles (`vigie/mes_cibles.py`, partie « Mes propres cibles » de l'onglet
« Outils manuels », route `/manuel/cibles`, depuis la machine seulement). Un **domaine**
compte dès qu'Anass **atteste** en être le propriétaire (case cochée, notée au journal) :
c'est le **seul** geste dans l'onglet, plus aucune mention de DNS ni de code TXT (Anass
l'a trouvé trop long, 26/11/2026). La preuve DNS `prouver_domaine()` reste dans le code
comme option future (jour où Vigie teste le site d'un client), mais n'est plus proposée à
l'écran. Un **sous-domaine** compte seulement s'il pointe vers les mêmes
adresses que le domaine déclaré (ou une VM déclarée) et sans CNAME vers un autre service
(ce garde-fou lit le DNS public en lecture seule, indépendant de l'attestation).
**VM de labo** : adresses privées RFC 1918 seulement (pas `is_private` de Python, trop large).
Une IP publique n'est jamais « à soi ». Sur ces cibles : outils manuels sans fiche
(confirmation toujours retapée) et outils actifs/offensifs de « Lancer un outil ». Tout est
noté (`journal/mes-cibles.jsonl`, `journal/lancements.jsonl`). Toute autre cible :
autorisation signée, inchangé. Jamais dans le diagnostic ni en automatique.

**Table des failles F01-F34 (26/11/2026)** : la table « telle faille, telle conséquence »
d'Anass est dans `vigie/donnees_failles/` (JSON = source lue ; 2 CSV pour Excel, un test
vérifie qu'ils collent). `vigie/failles.py` relie les codes de constat à Fxx
(`CORRESPONDANCE`, détail dans `docs/failles-correspondance.md`) et l'ajoute à l'onglet
Conséquences. Garde-fous : jamais `phrase_telephone` / `place_dans_l_offre` / `statut` ;
seulement les cas « forte » ; case C (et F01, F02, F34 = fuites) seulement avec
autorisation signée ; F33 « à construire » jamais.

**Combos (28/11/2026)** : demande d'Anass, onglet « Combos » (`/combos`, `vigie/combos.py` +
`vigie/interface_combos.py`) : 7 enchaînements d'outils lancés en un clic sur une cible, **un
par un** en ligne de commande (mémoire), via `lancer_seul.lancer` (mêmes garde-fous). Passifs
libres (domaine, site web, exposition) ; un outil actif d'un combo passif (SpiderFoot) est
**sauté** hors de mes propres cibles. Sur une personne (pseudo, e-mail) : case « accord écrit »
obligatoire, notée au journal. Actifs (failles : Subfinder/httpx/Nuclei/Nikto ; pages et
paramètres : Katana/Arjun) : propres cibles seulement, sinon refus du combo entier. **Aucun
outil GATE dans un combo** (sqlmap reste à la main). uncover absent (clés Shodan/Censys,
pas de ligne). `combos.regrouper` : sous-domaines / pages / profils **sans doublon**, avec
« vu par » (recoupement) — première brique de l'agrégation globale voulue par Anass.

**Bilan d'une cible (28/11/2026)** : demande d'Anass (l'agrégation globale), onglet
« Bilan d'une cible » (`/bilan`, `vigie/bilan.py` + `vigie/interface_bilan.py`). Chaque
lancement (Lancer un outil, Combos, Outils manuels) est **gardé** dans
`resultats/<cible>/<date>_<outil>.json` (avant : perdu à la fermeture). Le bilan d'un domaine
réunit aussi ses sous-domaines. Chaque sortie devient des **trouvailles** (genre, clé,
niveau, texte : faille, porte, imitation, techno, sous-domaine, page, compte) via les
traducteurs existants (audit_actif, ports, spiderfoot, combos) ; même (genre, clé) = même
chose → une ligne, « vu par », niveau le plus grave ; grave vu par un seul outil = « à
confirmer ». Lancements décochables. **Import d'un rapport ZAP** (JSON/XML traditionnel, lu
par la page) : `bilan.ZAP_FR` traduit les alertes courantes et les relie aux clés de
Conséquences (csp, hsts, nosniff, cadre, versions_visibles). Bouton « Faire le rapport » :
`bilan.constats` → `rapport.construire/ecrire` (dossier `rapports/<cible>_bilan_<date>`).
Résultats actifs = `autorisation = {"bilan": …, "signee": …}` : sans autorisation signée,
les failles case C restent cachées. Jamais dans un diagnostic gratuit.

**Rapport fusionné SpiderFoot + ZAP + Nmap (30/11/2026)** : demande d'Anass, combo
« Rapport fusionné » (`combos.COMBOS`, id `rapport`, genre actif = propres cibles seulement)
lance les 3 outils un par un puis **écrit tout seul** le rapport (`interface_combos.fusionner`
→ `bilan.regrouper` + `bilan.faire_rapport`, sur les lancements de CE combo) ; la page de
résultat montre le bilan fusionné et le lien vers le rapport. **ZAP sans fenêtre**
(`vigie/zap.py`) : plan d'automatisation écrit par Vigie (spider 5 min + lecture passive +
rapport traditional-json), **aucun scan actif**, dossier de réglages à part
(`~/vigie-travail/zap-maison`) ; lancer_seul accepte un lecteur qui écrit dans un fichier
(`preparer_arguments` / `lire_resultat`) ; ZAP répond 1-2 sur avertissement, le rapport fait
foi. Recoupement entre outils : un logiciel a la même clé partout (`bilan.nom_logiciel` :
« Apache httpd 2.4.58 » = « Apache/2.4.58 » = `apache`) ; version visible (Nmap sur porte
web, bannière SpiderFoot, alertes ZAP 10036/10037) = une seule ligne `versions_visibles` ;
certificat = une seule ligne `certificat` (la plus grave) ; genre `adresse` (IP vues par Nmap
et SpiderFoot) ; pages tirées des alertes ZAP (cible seulement). Portes lues **vues
d'Internet** (`bilan.PORTS_INTERNET` : 443 = le site, 3306 = grave) sauf adresse privée (VM).
Un nouvel outil à fusionner = un lecteur dans `bilan.LECTEURS` qui réutilise ces clés.
**Bilan jamais vide (30/11/2026)** : un vieux lancement « OWASP ZAP » sans rapport JSON (texte
d'écran) faisait planter le bilan (page blanche) et le rapport. Désormais un ZAP sans rapport
est ignoré, une sortie qu'un lecteur ne comprend pas est sautée et nommée dans le bilan
(« Sortie illisible »), et les pages `/bilan` affichent une erreur en français au lieu d'une
page blanche (détail dans le terminal).

**Deux niveaux de diagnostic, SpiderFoot à part (30/11/2026)** : demande d'Anass,
SpiderFoot prenait 17 min et bloquait le combo. Deux versions (`spiderfoot.VARIANTES`) :
**rapide** (21 sources : DNS, DNS passif, WHOIS, crt.sh, certificat, hébergeur et son
réseau, listes noires ; 10 min max ; 11 sources au départ, il finissait en ~2 min, élargi le
01/12/2026 pour qu'il cherche ~5 min ; par défaut dans « Lancer un outil » et les combos
passifs) et **approfondie** (les 25 sources, 20 min max). Combos : « Diagnostic standard »
(id `rapport`, ZAP + Nmap + SpiderFoot rapide) et « Diagnostic approfondi » (id
`approfondi`, SpiderFoot complet, présenté comme plus long). SpiderFoot y est lancé **à
part** (`a_part` dans `combos.COMBOS`, `interface_combos._demarrer_a_part` →
`interface_outils.demarrer`) : en même temps que ZAP/Nmap, sur **sa propre page**
(`/outil/resultat/<id>`, lien « voir sa page à part »), coupé au temps maximum avec le
résultat partiel gardé ; s'il plante, le rapport se fait sans lui.
`lancer_seul.lancer(variante=)` choisit la version. Le résumé SpiderFoot dit pour chaque
trouvaille « ce que ça veut dire » (`spiderfoot.SENS`) ; les `<pre>` vont à la ligne.

**Docker sur le grand disque (30/11/2026)** : l'image d'ARTEX remplissait le disque système
de la VM (40 Go) jusqu'à 0 octet. `deplacer-docker.command` (double-clic ou `bash`, `--auto`
sans question) range Docker sur le disque des outils (`/opt/vigie-outils/docker`, réglage
`data-root` de `/etc/docker/daemon.json`) ; si les images sont chez le containerd du système
(Docker 29+, « containerd image store »), `root` de `/etc/containerd/config.toml` va dans
`/opt/vigie-outils/containerd`. Copie rsync, vérification (dossier vu par `docker info`,
autant d'images et de volumes), **retour arrière automatique** si ça rate, et seulement
alors l'ancien dossier est vidé. Le disque est ajouté à `/etc/fstab` (UUID, `nofail`) s'il
n'y est pas, et Docker attend son montage (`RequiresMountsFor`). L'installeur Linux l'appelle
quand on lui donne le dossier du disque dédié.

**Lecture simple des résultats (30/11/2026)** : demande d'Anass (« checkdmarc me sort des
lignes de code », « dnstwist dit DNS-A, DNS-MX »). `vigie/lectures.py` : chaque résultat
d'un outil lancé seul (Lancer un outil, Combos) = **2 lignes en français** (ce qu'il y a ou
pas, puis ce que ça veut dire) + quelques puces, jamais de sortie brute (elle reste dans
« Détail technique »). Une lecture par outil lançable (`LECTURES`), `RIEN` = ce que veut dire
« rien trouvé » outil par outil (gau sans archives = normal pour un site récent). Un outil
sans lecture dit seulement « N lignes, voir le détail ». SpiderFoot et ZAP gardent leur
lecteur. **« À quoi ça sert » pour tous les outils** : `fiches_outils.ROLES` complète les
fiches (rôle seul, ne change rien au lancement ; un test vérifie que les 219 en ont un) ;
dans le catalogue, un clic sur **n'importe quel nom** déplie sa phrase, puis l'action
(Lancer, Ouvrir). **AdGuard Home retiré de Vigie** (`registre.RETIRES`, plus dans « Ouvrir
un outil », ni installé) : diag gratuit = **41** outils. Nikto/Katana : plus de
`https://https://` quand la case contient une adresse complète.
Retours VM du même jour : **Lighthouse** dit concrètement « protégé / pas protégé » (En
place / Manque + risque, lu dans le détail `severity`) ; **Sherlock/Maigret** : « on trouve
le pseudo sur N sites… ailleurs on ne le voit pas » ; un code d'erreur d'outil avec une
sortie que `lectures.comprend()` sait lire = un résultat, pas une panne (SSLyze répond 1
quand le site n'est pas conforme aux recommandations Mozilla ; Instaloader 1 quand le
compte n'existe pas). Metagoofil reçoit `-u` (sinon il cherche `user_agents.txt` dans le
dossier courant). PhoneInfoga : ligne vérifiée, numéro toujours mis en +33… (07…, 0033…).
Retours du soir (30/11/2026) : **dnsx** reçoit une liste de noms (`-l`, fichier écrit par
`lanceur.arguments` : la cible + www, mail…) car `-d` exige une liste de mots ; **Holehe**
dit où l'adresse a un compte (jamais l'adresse de secours, toujours `-NP`) ;
**user-scanner/Sherlock** : « Ton pseudo est là : … » / « on ne le voit pas sur … » ;
sous chaque résultat, bloc **« Ce qui peut se passer »** tiré de `consequences.py` (ce qu'un
attaquant peut faire, ce que ça coûte) ; **LinkChecker** : un lien cassé = un résultat, ligne
vérifiée ; **ArchiveBox** : `archivebox init` avant le serveur (marque `index.sqlite3`).
**Subfinder, httpx, theHarvester (30/11/2026)** : « le résumé, c'est juste mon adresse ».
Subfinder dit ce qu'il cherche ; seulement www/mail = « aucune porte oubliée, bon signe » ;
dev/admin/test… = « à vérifier en priorité ». httpx lancé en `-json` avec titre, serveur,
logiciels (`technos.lire_sortie`) : en ligne / chiffré / versions visibles. theHarvester
lancé seul avec les mêmes `adresses.SOURCES` (avec duckduckgo seul il finissait en 1 s).
**Messages d'erreur, vérifiés en vrai (30/11/2026)** : SSLyze 7, Instaloader 4.16,
PhoneInfoga 2.11 et Metagoofil relancés hors VM. `erreurs.expliquer` ignore les lignes
d'avertissement (`…Warning:` : « _x509_store » faisait croire à un problème de certificat) ;
« does not exist » ne vaut « fichier introuvable » que s'il parle d'un fichier/dossier (plus
« Profile X does not exist ») ; 401/403, x509, chrome resserrés. Nouveaux motifs : Metagoofil
sans Google (`'URLError' object has no attribute 'code'`, il plante au lieu de le dire),
Google 429, HTTPS raté, connexion coupée, anti-robots, proxy, erreur 500/404, JSON illisible,
version de Python/Node, plantage Go. Message inconnu = la **ligne clé** (`erreurs.message_cle`)
est citée en français. Metagoofil « 0 document » = pas une preuve (Google freine). Numéro
commençant par 0 sans 10 chiffres = refus clair avant lancement.

**Plantages VM du 30/11/2026 (suite)** : **DNSRecon** d'Ubuntu (apt) plante avec Python 3.14
(`FancyURLopener` retiré) → recette `recettes.RECETTES["dnsrecon"]` = dépôt officiel par pipx,
`recettes.a_reparer()` le refait si `dnsrecon -h` plante, et `outils.DOSSIERS_D_ABORD`
(`/opt/vigie-outils/bin`) passe avant le système dans la recherche des commandes.
**Social Analyzer** : la ligne devinée `python3 -m social-analyzer` était impossible (tiret
dans un nom de module) → ligne du diagnostic. **Pa11y / Lighthouse / Unlighthouse /
gowitness / sitespeed.io** : `lancer_seul.environnement_outil` leur donne le Chrome de la
machine (`PUPPETEER_EXECUTABLE_PATH`, `CHROME_PATH`) ; sans Chrome, refus clair avant
lancement (Firefox ne convient pas). **WhatWeb** lancé seul reçoit le même correctif Ruby
(`RUBYOPT`) que le diagnostic. (theHarvester, httpx et Subfinder : voir la PR #68.)

**Katana, Nikto, Nuclei (30/11/2026, retours VM, essais réels hors VM)** : **Nikto**
d'Ubuntu = 2.1.5 (2012) ; Nikto répond code 0 même quand il n'a rien testé (« Cannot resolve
hostname », « 0 host(s) tested », module Perl manquant) → `lectures.panne_silencieuse` (appelé
par `lancer_seul.lancer` quand le code est 0) en fait une panne expliquée. Recette
`recettes.RECETTES["nikto"]` = dépôt officiel sullo/nikto lancé par Perl (`depot_perl`),
modules Perl dans la base apt de l'installeur, `a_reparer()` remplace un Nikto 2.1.x.
`audit_actif.traduire_nikto` : constats en français (`nikto_fr` : protections absentes,
logiciel périmé, vieux tests « may allow » = « à vérifier », pas graves), sans le bruit
(ERROR de mise à jour, bilan de requêtes), sans doublon ; lecture `_nikto` avec clés hsts/csp/
nosniff/cadre/versions_visibles. **Katana** tournait bien (11 s = petit site) mais la sortie
JSON gardait le code des pages : ligne `-d 3 -kf all -jc -fx -or -ob -ct 600s` (`-kf` ne prend
qu'UNE valeur), lecture `_katana` : pages, fichiers techniques, formulaires (champs), pages de
connexion, paramètres. **Nuclei** n'écrit rien tant qu'il ne trouve rien et était coupé à
5 min : fiche `delai` 40 min, `-stats -sj -si 10` (ligne JSON « percent » lue par
`avancement`), et coupé sans sortie = `lectures.SILENCIEUX` (aucune faille vue, incomplet,
« il en était à N % »). **WhatWeb** (même jour) : le paquet Ubuntu récent copie
le programme dans `/usr/bin` sans son dossier `lib/` (« require_relative: cannot load such
file -- /usr/bin/lib/messages ») → recette `RECETTES["whatweb"]` = dépôt officiel
urbanadventurer/WhatWeb lancé par Ruby (`depot_perl(..., interprete="ruby")`, `ruby-addressable`
dans la base apt), `a_reparer()` le refait si `whatweb --version` plante, motif français dans
`erreurs.py`. `outils.DOSSIERS_D_ABORD` contient aussi `~/.local/bin` (outils de Vigie avant
ceux de `/usr/bin`).

**Collecte manuelle (30/11/2026)** : demande d'Anass, onglet « Collecte manuelle »
(`/collecte`, `vigie/collecte.py` + `vigie/interface_collecte.py`). Il colle la sortie d'un
outil lancé **hors de Vigie** (texte, JSON, fichier choisi, capture d'écran collée), un bloc
à la fois, avec titre et outil (vide = Vigie devine : Nmap, ZAP, SpiderFoot, Nuclei,
Lighthouse, dnstwist, checkdmarc). Chaque bloc = un lancement du bilan (`depuis` =
« Collecte manuelle », donc visible aussi dans « Bilan d'une cible »). Lecture : outil connu →
`bilan.LECTEURS` / `lectures.LECTURES` / `spiderfoot.resumer` / ZAP ; inconnu (ARTEX,
Unlighthouse…) → `collecte.resume_simple` (sous-domaines, pages, IP, CVE, lignes
« critical/high », jamais la ligne brute) ; une CVE citée par un outil inconnu = constat
« à vérifier » (`bilan._cves`). Export CSV/JSON de l'interface SpiderFoot converti
(`collecte.normaliser`, faux positifs écartés). « Générer le rapport » = `bilan.regrouper`
+ `bilan.constats` + `collecte.constats_lectures` (clés des lectures → onglet Conséquences)
→ rapport habituel `rapports/<cible>_collecte_<date>` + annexe « Les sorties d'outils
réunies » (lecture + captures) + PDF si Chrome. Outil actif collé = garde
`collecte.GARDE_ACTIF` : jamais une autorisation signée (case C cachée), jamais en diag
gratuit. `/rapport/<nom>/rapport-executif.html` et les PDF sont servis par l'interface.

**Base de connaissances (30/11/2026)** : demande d'Anass, « quand Vigie trouve un problème, un
scénario clair + les conséquences pour un dirigeant, sans charger des Go ». `vigie/connaissances.py`
+ `vigie/donnees_connaissances/` (~100 Ko) : **28 scénarios métier** TPE (faux RIB, faux ordre
de virement, domaine sosie, faux site, messagerie espionnée, rançongiciel, RDP/NAS exposés…)
avec récit, coûts, signes, **premiers réflexes** (banque, plainte, 17cyber, CNIL 72 h) et
prévention, reliés aux constats (clés, ou `motifs` du titre pour les ports Nmap / Nuclei / ZAP
du bilan), aux failles Fxx et aux cas réels forts ; **42 techniques MITRE ATT&CK** seulement
(nom et résumé en français, un exemple réel traduit, lien vers les traces Splunk attack_data),
rafraîchies par `chantier/attack.py`. Branché sans nouvelle table : `consequences.pour` ajoute
`scenarios` + `techniques` (onglet Conséquences, rapport fusionné, bilan, collecte manuelle),
`scenarios.scenarios_pour` ajoute les scénarios de la base (critique/important seulement,
6 max) et les « Si ça arrive », `lectures.ce_qui_peut_se_passer` ajoute « Scénario possible ».
Interrogeable : `connaissances.pour(constat)`, `pour_constats(liste)`, `scenario(id)`,
`technique(id)`, `chercher(mot)`, `par_faille(Fxx)`. Mention MITRE obligatoire dans tout rapport
qui cite une technique (`connaissances.attribution()`, faite par `rapport.py`).

**Une seule conclusion par combo (30/11/2026)** : demande d'Anass (« bilan commun, 2 outils
sur 2… je m'en fous ; je veux : votre e-mail est bien protégé parce qu'il y a ci et ça »).
`vigie/verdict.py` : chaque combo pose UNE question (`verdict.QUESTIONS`, un test vérifie que
chaque combo en a une) ; `verdict.conclure` relit chaque outil (lectures.LECTURES + lecteur du
bilan), réunit sans doublon (un même problème dit autrement par Nikto/ZAP = une ligne,
`_CLE_PAR_TEXTE`), et rend : verdict (Oui / En partie / Non, couleur), pourquoi (✓ ce qui va
bien, ✗ ce qui manque, « vu par »), ce qui ne colle pas entre les outils (l'un voit, l'autre non
→ gardé par prudence ; outil en panne ; nombres de comptes différents), ce qui peut se passer
(consequences + base de connaissances), 1 à 3 actions (`ACTIONS`, sinon prévention du scénario).
Rien de lisible = « on ne peut pas conclure ». Affiché en tête de la page du combo
(« La conclusion »), le détail dessous. Nouveau combo **« Protection des e-mails d'un domaine »**
(id `messagerie`, checkdmarc + dnstwist, passif). Un nouveau combo = sa question dans
`QUESTIONS` ; une nouvelle clé de lecture = sa gravité (`GRAVITE`), son titre et son action.
Combo « Comptes d'un pseudo » : **user-scanner ajouté** (Sherlock, Maigret, user-scanner, Social
Analyzer) ; la conclusion réunit les comptes de tous les outils sans doublon (`verdict._comptes` :
« GitHub » = « Github » = github.com). **user-scanner « 170 sites n'ont pas répondu »** : par
défaut il interroge ~200 sites à la fois, 5 s de patience, aucun 2e essai. Ligne : `-t 15 -C 20` ;
puis `lancer_seul._relancer_user_scanner` relance UNE fois, seulement les sites muets
(`lectures.user_scanner_muets`, `-m`, 20 s, 5 à la fois) ; la dernière réponse claire l'emporte.
Les sites qui bloquent les robots resteront muets (normal) ; une ligne « Error » n'est jamais un compte
(`lectures.comptes_trouves` : lignes « trouvé » seulement, repli sur les adresses pour un format
inconnu). « Skipped » sans raison ou « notifies… » = **non testé exprès** (e-mail « mot de passe
oublié » ; jamais `--allow-loud`), jamais relancé. Sherlock « Blocked by bot detection », « Error
Connecting », « Timeout Error » = on ne sait pas. Muets classés par raison (`lectures.raison_muet` :
bloque les robots / trop lent / en panne), `lectures.presence_detail`.

**GHunt lançable (01/12/2026)** : demande d'Anass (« quand j'appuie dessus, rien »). Page
`/ghunt` (`vigie/ghunt.py` + `vigie/interface_ghunt.py`, routes POST `/ghunt/relier|ecouter|
annuler|delier` depuis la machine seulement) : étape 1 = relier GHunt **une fois** à un compte
Google **jetable** via l'extension officielle GHunt Companion (mode écoute, choix 1 de
`ghunt login`, ou texte collé, choix 2, passé par l'entrée de GHunt). Ancienne connexion
sauvegardée puis remise si ça rate. La connexion reste dans `~/.malfrats/ghunt/creds.m`
(droits 600), jamais affichée ni copiée (`cacher_secrets`) ; Vigie note seulement nom/adresse
du compte relié (`~/.config/vigie/ghunt.json`). Étape 2 = « Lancer un outil » avec la case
**accord écrit** obligatoire (`lancer_seul.SUR_UNE_PERSONNE`, notée au journal) ; pas relié =
`GHuntPasRelie`, refus en français affiché sur `/ghunt`. GHunt 2.3.4 : **`--json` plante**
(`photos`/`reviews` non définis) → Vigie lit la sortie texte (`ghunt.lire`, aussi pour le
diagnostic `complet.analyser_ghunt`, qui concluait à tort « pas de compte »). Clés de
conséquences : `google_dirigeant`, `google_photo`, `google_avis`, `google_agenda`. Session
expirée = motif dans `erreurs.py`.

**Combo e-mails renforcé (01/12/2026)** : Anass le trouvait « bien trop léger ». Le combo
`messagerie` = checkdmarc + **« Vigie e-mails »** + dnstwist. checkdmarc est lancé avec
`--check-mx-tls` (relancé sans si la version ne connaît pas l'option) et lu en entier : SPF
(`+all`/`?all` = `spf_permissif`, > 10 recherches = `spf_trop_long`, pas « absent »), DMARC
(none / quarantine / rapports), MTA-STS, TLS-RPT, BIMI (jamais un problème), DNSSEC,
STARTTLS et certificat des serveurs de réception (`starttls_mx`, `certificat_mail`). Porte 25
bloquée par la box = « pas pu vérifier », jamais un défaut. « Vigie e-mails »
(`vigie/messagerie.py`, `python3 -m vigie messagerie domaine`, JSON) = contrôle de Vigie
passé par `lancer_seul.INTERNES` (même chemin qu'un outil, hors des 219 du registre) :
DKIM sur ~45 sélecteurs courants + taille de clé (`dkim_faible`), listes noires des serveurs
mail (Spamhaus, SpamCop, PSBL, Mailspike, Barracuda) : chaque liste est d'abord testée avec
127.0.0.2, une liste qui refuse (Spamhaus via résolveur public) = « pas pu vérifier ».
**Pas de test de relais ouvert ni de testssl/nmap sur le MX** : le serveur mail appartient
presque toujours à un hébergeur, pas au client. La conclusion a une rubrique « Ce que Vigie
n'a pas pu vérifier » (`a_confirmer`) et dit chaque protection en place (✓).

**Blackbird + Have I Been Pwned (01/12/2026)** : demande d'Anass, dans le combo e-mails.
**Have I Been Pwned** = contrôle interne `vigie/fuites.py` (`python3 -m vigie fuites cible`,
JSON, deux entrées de `lancer_seul.INTERNES`) : sur le **domaine**, sans clé, la liste
publique HIBP (`/breaches?domain=`) dit si le site LUI-MÊME a été piraté (clé `fuite_site`,
aucune adresse cherchée) ; sur une **adresse** (`/breachedaccount`, clé `fuite_adresse`,
critique si des mots de passe ont fuité), il faut une clé HIBP payante : variable
`HIBP_API_KEY` ou carte « Clé Have I Been Pwned » de l'onglet Combos (route
`/combos/cle-hibp`, machine seulement, `~/.config/vigie/hibp.env` en 600) ; sans clé =
« pas vérifié » dans « Ce que Vigie n'a pas pu vérifier », le reste tourne. Jamais une donnée
de fuite : nom, date, genre de données ; fuite « sensible » jamais nommée. Pwned Passwords
non branché (il faudrait taper un mot de passe). **Blackbird** (dépôt exact p1ngul1n0/blackbird,
recette `depot_python` + Python 3.12 à part ; « blackbird » sur PyPI = autre logiciel) :
`blackbird -e adresse --no-nsfw --timeout 20`, jamais `--ai` ni `--dump` ; lecture `_blackbird`,
comptes réunis avec Holehe (`presence_detail`). Famille diag mais **hors diag gratuit**
(`registre.HORS_DIAG_GRATUIT`). Combo `messagerie` : case **adresse facultative** ; avec une
adresse, case d'accord obligatoire (`combos.ACCORD_ADRESSE`, comptes ET fuites, notée au
journal), sinon Blackbird et HIBP adresse ne tournent pas. Combo `email` : + Blackbird + HIBP
adresse. Verdict : une fuite ne change pas la réponse à « usurpable ? »
(`verdict.HORS_QUESTION`), elle est ajoutée (« Mais attention : … ») et colore le verdict.
Catalogue : 224 outils (221 au registre, 43 en famille diag dont Blackbird et Darkdump hors gratuit).

**Combo « Fuites de données » (07/12/2026)** : demande d'Anass, id `fuites`, cible = domaine
OU adresse (`domaine_ou_email` dans `fiches_outils.CIBLES`). Passif par défaut : Have I Been
Pwned (domaine) + theHarvester (domaine de l'adresse) ; HIBP adresse seulement si la cible est
une adresse ET la case d'accord (`combos.ACCORD_FUITES`) cochée, sinon étape sautée avec la
raison. **Option dark web** (`vigie/darkweb.py`, `python3 -m vigie darkweb robin|darkdump
cible`) : « Robin (dark web) » et « Darkdump (dark web) » = contrôles internes
(`lancer_seul.INTERNES`, `autorisation_requise`) ; ils ne partent QUE si la case
« Je confirme vouloir faire une recherche dark web sur cette cible autorisée » est cochée
(décochée par défaut, dans un repli « Option avancée »), si la cible est une des siennes
(jugée sur le domaine) OU la case d'accord cochée, et si Tor écoute sur 127.0.0.1:9050
(`darkweb.tor_disponible`) ; sinon sautés avec la raison (`combos._etape_darkweb`). Chaque
demande est notée au journal. Darkdump : `--breach -e ahmia -p` seulement (moteur filtré, jamais
`--breach-deep` ni un moteur non filtré) ; Robin n'a pas de ligne de commande : Vigie appelle son
`pipeline.run_investigation` depuis son Python (IA locale Ollama, `ROBIN_MODEL` ou 1er modèle,
`save=False`). **Aucune donnée volée gardée** : `darkweb.masquer` (adresses sauf la cible,
empreintes, mots de passe, liens .onion/web), Darkdump réduit à titre masqué / genre de page /
gravité / NOMBRE d'indices, fichier brut effacé. Robin et Darkdump du catalogue
(`registre.DARKWEB`) ne se lancent jamais tels quels ; Darkdump ajouté au catalogue et à
`HORS_DIAG_GRATUIT`, Robin reste « écarté » du diag gratuit. Regroupement :
`combos.fuites_sans_doublon` = une ligne par fuite (même nom HIBP adresse/domaine, nom HIBP
retrouvé dans un titre du dark web, même titre vu par Robin et Darkdump), chaque ligne finit
par « Source : surface web », « Source : dark web (Robin/Darkdump) » ou les deux. Conclusion :
`verdict.QUESTIONS["fuites"]`, clé `fuite_darkweb` (importante si Darkdump la classe grave ;
« à vérifier » sinon), pas recomptée si la page parle d'une fuite HIBP déjà listée. Installation :
recettes `darkdump` et `robin` (dépôts exacts, Python 3.12 à part ; Robin dans
`GRATUITS_MALGRE_CLE`), `tor` dans la base apt de l'installeur Linux. Ollama n'est pas posé par
Vigie : sans lui, Robin dit pourquoi et Darkdump tourne seul.

**Combo « Énumération réseau » (07/12/2026)** : demande d'Anass, id `reseau` (genre actif,
propres cibles seulement, rapport fusionné écrit tout seul). Premier combo **enchaîné**
(`vigie/enchainement.py`) : Subfinder → Naabu reçoit le domaine + ses sous-domaines (15 au
plus), **chacun revérifié comme propre cible** (un sous-domaine qui pointe ailleurs est écarté,
raison affichée) → Nmap détaille seulement les portes vues par Naabu (`-p`, au lieu de ses
1 000) → Nuclei teste les services trouvés (http/https pour un site, `machine:porte` sinon,
20 au plus). Une étape est marquée par son entrée (`sous_domaines`, `portes_ouvertes`,
`services` = `combos.CHAINES`) ; `lancer_seul.lancer(cibles=, ports=)` répète `-host`/`-u` et
remplace `--top-ports`. Jamais « rien d'ouvert » sur l'avis du seul Naabu : Nmap vérifie avec
ses 1 000 portes ; Nuclei n'est sauté que si Nmap (lisible) ne voit aucune porte. Une étape
qui ne donne rien = la suivante repart de ce qu'on a. Chaque étape dit ce qu'elle reçoit.

**Énumération réseau renforcée + combo « Secrets exposés » (07/12/2026)** : demande d'Anass.
Combo `reseau` : **deux modes** au choix sur la carte (`combos.MODES_RESEAU`, case `mode`,
rapide par défaut) appliqués par `enchainement.regler` via `lancer_seul.lancer(reglage=)` :
**rapide** = 1 000 portes, Nmap `-sV` intensité normale (plus `--version-light`) ;
**complet** = Naabu `-p -` (toutes les portes, `-rate 500`), Nmap `--version-all --script
"default and safe"` (et `-p-` s'il ne reçoit rien de Naabu), Nuclei aussi `low`. Temps max par
outil et réglage : `enchainement.DELAIS`. La lecture Nmap liste « Derrière machine, porte N :
logiciel version (service) » (`lectures.SERVICES_FR`). Combo **`secrets`** (actif = propres
cibles) : TruffleHog → theHarvester → Nuclei réglage `secrets` (`-t http/exposures/`, toutes
gravités). TruffleHog lit un dossier : `vigie/secrets_site.py` (lecteur de `lancer_seul`)
télécharge l'accueil + 10 pages du site + leurs scripts et `.map` (domaine et sous-domaines
seulement), lance `trufflehog filesystem … --no-verification` (**jamais un secret essayé**,
art. 323-1), puis réécrit la sortie **sans aucune valeur** (genre, adresse, ligne) et efface le
dossier. Clé `secret_expose` (critique, fiche de Conséquences, scénario `vol_de_donnees`).
**Phrase « outils automatisés »** (`consequences.RAPIDITE`, « du type ARTEX ou Rex… en
quelques minutes ») : UNE fois dans la conclusion d'un combo (sous « Ce qui peut se passer »,
seulement s'il y a quelque chose à corriger) et UNE fois dans le rapport (section « Ce qu'un
escroc pourrait faire », texte et HTML).

**Adresse Gmail et message HIBP (07/12/2026)** : retour d'Anass sur le combo « Une adresse
e-mail » lancé sur une adresse Gmail. `vigie/fournisseurs.py` = messageries grand public
(gmail.com, outlook.com, orange.fr…) : theHarvester n'est **jamais lancé** sur leur domaine
(570 sous-domaines de Google = bruit), refus expliqué dans `lancer_seul.preparer` (donc
étape « sautée » du combo) ; un vieux résultat = « bruit technique ». La conclusion met ces
outils dans « Mis de côté (bruit technique) » et nomme les comptes trouvés (Holehe +
Blackbird réunis, `lectures.comptes_adresse`). HIBP : « une clé API est nécessaire » ;
**pas de clé gratuite** pour une vraie adresse (vérifié le 07/12/2026 : plus petite formule
~4,40 $/mois ; la clé de test ne marche que sur les adresses d'essai) ; gratuit = taper
l'adresse sur le site. Outil absent : `lancer_seul.comment_installer` donne la ligne
`python3 -m vigie installer --outil "Nom"` (installe UN outil, garde le compte rendu des
autres) et la page officielle.

**Consensus dans le combo pseudo (07/12/2026)** : demande d'Anass. Consensus (OSINT Experts
Society) réunit les listes de 19 outils (Sherlock, Maigret, WhatsMyName, user-scanner, Holehe…),
sans doublon, avec une note de fiabilité. **Source vérifiée** : paquet PyPI `consensus-osint`
0.4.15 = l'officiel (publié par l'auteur, renvoie au dépôt OSINT-Experts-Society/Consensus-OSINT,
GPL-3.0), commande `consensus` ; installé par la doc (`pipx install consensus-osint[modules]`,
pas de recette). Ligne (`fiches_outils`) : `consensus scan username:<pseudo> --jsonl --no-breach
--no-extract --top 3000`, 15 min ; **jamais** `--allow-loud`, `--ai`, `-r`, ni recherche de fuites.
`vigie/consensus.py` lit le JSONL : un compte par site (`_service_host`), « à vérifier » comme
Consensus lui-même (`_weak_rule`, page qui ne cite pas le pseudo, nom différent) ; les adresses de
ses listes d'origine ne sont jamais des comptes. Combo `pseudos` : Consensus → Osintgram (étape
`instagram` : **jamais lancé**, raison affichée : la v2 est une page web avec clé HikerAPI payante ou
compte Instagram et lit les abonnés) → Sherlock et Maigret en **secours** (étape `secours`,
`consensus.decision_secours` : Consensus absent → « Consensus non installé, résultats
Sherlock/Maigret uniquement. », planté, ou aucun compte sûr ; sinon sautés) ; cases `forcer`
« Lancer aussi Sherlock/Maigret ». Résultats de Consensus en premier, source « Trouvé par Consensus
(corrélation de plusieurs outils) » (regroupement et conclusion), indices faibles dans « Ce que
Vigie n'a pas pu vérifier ». user-scanner et Social Analyzer quittent ce combo (restent dans
« Lancer un outil »). Hors diag gratuit (`registre.HORS_DIAG_GRATUIT`). Catalogue : 225 outils.

**Outils du combo Fuites vus « pas installé » (08/12/2026)** : `presence.etat()` ne
contenait pas les contrôles de Vigie (`lancer_seul.INTERNES`) → Vigie e-mails et Have I Been
Pwned (écrits dans Vigie) disaient « pas installé ». Désormais `presence.etat_internes()` :
badge « fourni avec Vigie » (+ « sans clé payante : pas vérifié » pour HIBP adresse),
Robin/Darkdump « dark web » = vrai outil présent. `darkweb.dossier_robin()` /
`commande_darkdump()` cherchent aussi dans `/opt/vigie-outils` (VIGIE_OUTILS_RACINE n'existe
que pendant l'installation). L'installeur Linux pose **Ollama** (script officiel de la
publication GitHub, empreinte vérifiée, modèles sur le disque des outils) + le modèle
`llama3.2:3b` (`VIGIE_MODELE_IA` pour un autre ; sauté sous 8 Go libres) ; Robin le préfère
et tourne avec `OLLAMA_NUM_CTX=8192` (32 768 par défaut = trop pour 8 Go de RAM).

**Conclusion du combo réseau (13/12/2026)** : retours d'Anass sur pavillon-noir.tech (résumé
« 2 portes » mais 10 lignes ; scénario « page d'administration » pour du Telnet ; « Quoi faire »
sans la porte 23 ni www). Désormais **une porte = une ligne**, toutes machines réunies
(`bilan.grouper_portes`, clé `porte:<n>`, aussi dans le bilan et le rapport) ; une phrase de
compte qui colle à la liste (`bilan.resume_portes`, « En bref » de la conclusion). Une porte vue
par Naabu que **Nmap a retestée sans la voir ouverte** garde sa gravité mais est « à vérifier »
(hors verdict, hors note du rapport, une phrase « Naabu voit… Nmap ne voit pas »). Actions par
porte (`bilan.ACTIONS_PORTES` : Telnet → SSH, FTP → SFTP, 110 + 143 = une action), triées par
gravité. Nouveau scénario `mots_de_passe_en_clair` (21/23/110/143) ; ces portes ne déclenchent
plus `administration_exposee` ; « Ce qui peut se passer » nomme les portes en clair trouvées.

**Bouton « Installer » dans les combos (13/12/2026)** : retour d'Anass, le combo pseudo
disait « Consensus n'est pas installé ». L'installeur pose bien Consensus (essayé : `python3 -m
vigie installer --outil "Consensus"` = prêt), mais il fallait le relancer après la mise à jour.
Désormais chaque outil « pas installé » d'un combo a un bouton **Installer**
(`vigie/installer_web.py`, POST `/outil/installer` depuis la machine seulement, suivi
`/installer/<id>` qui se recharge toutes les 3 s) : même commande que l'installeur pour UN
outil (`--outil`, compte rendu `~/vigie-installation.json`, `--dest /opt/vigie-outils` si ce
disque existe), une installation à la fois, jamais un outil payant, inconnu ou « à la main ».
Un échec est expliqué (`erreurs.expliquer_installation`) ; besoin des droits administrateur =
renvoi vers `installer-linux.command`.

**LinkChecker en français et erreur 503 (15/12/2026)** : sur la VM, LinkChecker parle français (« Résultat Erreur: 503… », « Fin. … 1 erreur trouvée.. ») et la lecture ne reconnaissait que l'anglais → « N'a pas marché ». `lectures._linkchecker` lit les deux langues. Page de départ en erreur (503, 403, 429…) = **« Pas pu vérifier »** (`lectures.pas_verifie`, `compte["pas_verifie"]`) : ni une panne de l'outil, ni un lien cassé, aucune clé de constat. Une sous-page en 5xx/429 n'est pas comptée comme cassée. `erreurs.py` traduit le 503 (surchargé, maintenance ou anti-robots, réessayer plus tard).

**Case « Chercher une adresse e-mail » (19/12/2026)** : demande d'Anass, sur l'accueil
(`interface.bloc_email`, lien « Chercher un e-mail » dans la barre du haut) : une adresse + la
case d'accord écrit → combo `email` (theHarvester, Holehe, Blackbird, **GHunt** ajouté, Have I
Been Pwned adresse), une seule conclusion. Mêmes garde-fous que le combo (sans accord, rien ne
part ; GHunt sauté s'il n'est pas relié). Champ caché `depuis=accueil` : un refus s'affiche sur
l'accueil. **Onglet « Comparer des outils » retiré** (page `/comparer` et `interface_duel.py`
supprimés ; `duel.py`/`banc.py` restent dans le code).

**Recherche e-mail élargie (19/12/2026)** : retour d'Anass (« il regarde que sur 15 sites »,
« Holehe : 77 n'ont pas voulu répondre »). Blackbird ne connaît que **16 sites pour une adresse**
(toute sa liste `email-data.json`, 15 sans `--no-nsfw`) : normal, dit dans sa lecture.
**Consensus** accepte aussi une adresse (fiche cible `pseudo_ou_email`, `email:` au lieu de
`username:` dans `lancer_seul.ligne_lancement`, toujours `--no-breach`, jamais `--allow-loud`)
et entre dans le combo `email`. **Holehe** interroge ~120 sites d'un coup sans réglage de
vitesse : `lancer_seul._relancer_holehe` fait une pause (45 s puis 90 s) et le relance 2 fois
au plus tant que des sites sont muets ; `lectures.fusionner_holehe` garde pour chaque site la
réponse la plus claire (trouvé > pas de compte > muet).

**Decepticon branché tout seul (20/12/2026)** : demande d'Anass (« que ce soit automatique »).
L'installeur Linux pose `fastapi`+`uvicorn`, copie le dépôt OFFICIEL de Decepticon
(`BitterSecurity/Decepticon`, Apache-2.0, aucun fork) et écrit d'avance `~/.decepticon/.env`
pour l'**IA locale uniquement** (jamais une clé en ligne, RGPD) : `vigie/decepticon.py`
(`composer_env`/`ecrire_env`/`brancher`, ne touche jamais un `.env` existant), commande
`python3 -m vigie brancher-decepticon [--dest …] [--sans-proxy]`. Réglages imposés :
`DECEPTICON_AUTH_PRIORITY=custom_openai_api,ollama_local` (proxy-ia de Vigie d'abord, Ollama
local en repli — toujours local), `CUSTOM_OPENAI_API_BASE=http://host.docker.internal:8790/v1`,
`DECEPTICON_MODEL_PROFILE=eco`. Decepticon est devenu une **pile Docker** (LiteLLM, PostgreSQL,
Neo4j, bac à sable Kali) ; Vigie ne la construit PAS (la commande `decepticon` le fait au 1er
lancement). GATE inchangé : jamais en diag ni en automatique. Le proxy tournant en local et
Decepticon dans Docker, `bench_logger.lancer(ecoute_docker=True)` (CLI `proxy-ia
--ecoute-docker`, double-clic `lancer-proxy-ia.command`) écoute pour les conteneurs de la
machine avec un filtre qui refuse toute adresse non locale/privée ; Ollama reste sur 127.0.0.1
(on NE change PAS son écoute). **À confirmer sur la VM** : qu'un conteneur joint le proxy via
`host.docker.internal` ; sinon Decepticon bascule tout seul sur Ollama (RGPD ok, mais le
compteur de Vigie n'est pas dans la boucle). Détail : `docs/brancher-decepticon.md` §0.

**Modules du proxy-ia (30/12/2026)** : `pip install --user` est refusé par Ubuntu et Homebrew
(externally-managed-environment). Si fastapi/uvicorn manquent, `proxy-ia` les pose lui-même dans
un Python à part (`~/.local/share/vigie/proxy-ia`, `bench_logger.preparer_a_part`) et se relance.
Option `--ecoute-docker` « inconnue » sur la VM = Vigie pas à jour (`git pull`).
Même jour, retours VM sur Decepticon : taper `decepticon` répondait « commande introuvable »
(Vigie copiait le dépôt mais n'installait **pas le programme**) → `decepticon.installer_lanceur`
lance le `scripts/install.sh` du dépôt avec `SKIP_PULL=true` (le lanceur seul, pas les images).
Et le `.env` écrit par Vigie n'avait **aucun mot de passe d'installation** (POSTGRES, Neo4j,
LiteLLM, BHCE…) → `docker compose` refusait de démarrer (`${VAR:?}`) ; `decepticon.secrets_installation`
les tire au hasard comme `decepticon onboard` (vérifié : `docker compose config` passe). La clé
`CUSTOM_OPENAI_API_KEY` passe de « pas-de-cle-en-local » (trop courte, Decepticon l'ignorait et
parlait à Ollama en direct) à `decepticon.CLE_PROXY` (≥ 24 car.), pour que le proxy reste dans la boucle.
Même jour (après PR #96) : `decepticon` restait « commande introuvable » dans un **nouveau**
terminal. Cause : l'installeur de Vigie met `~/.local/bin` dans le PATH le temps de son travail, ce
qui fait croire au `scripts/install.sh` officiel que le PATH est déjà réglé → il n'écrit rien dans le
`.bashrc`. `decepticon.assurer_path_local()` écrit la ligne elle-même (idempotent, `~/.bashrc` créé,
`~/.profile` seulement s'il existe) ; le bilan dit « ferme et rouvre ton terminal ». Dépannage immédiat
sans relancer l'installeur : `export PATH="$HOME/.local/bin:$PATH" && decepticon`. ATTENTION disque :
la pile Docker de Decepticon pèse plusieurs Go — sur la VM (~5 Go libres) prévoir `liberer-place.command`.

**Retirer un outil pour de bon (30/12/2026)** : demande d'Anass (« Nebula, garak me servent à
rien, comment je les supprime ? », ~6 Go chacun). Pour **récupérer la place tout de suite** :
double-clic `liberer-place.command` (il désinstalle déjà garak et Nebula par pipx et vide les
caches). Pour qu'ils **ne reviennent pas** : `registre.RETIRES` (le même garde-fou qu'AdGuard
Home) contient maintenant `garak` et `nebula` → ni listés, ni lançables, ni ouvrables, **ni
réinstallés**. L'installeur (`cli.py`, commande `installer`) écarte désormais ces outils de
`--tous`/`--famille`/`--categorie` et refuse `--outil "garak"`/`"Nebula"` avec un message clair.
Enlever un autre outil = l'ajouter à `registre.RETIRES` (puis `liberer-place.command` s'il est
déjà posé). Tests : `test_outil_retire_ne_sinstalle_plus`, `test_tous_ecarte_les_outils_retires`,
comptes du registre mis à jour (220 outils, gate 65).

**Page « Ai-je fuité ? » (02/01/2027)** : demande d'Anass (« la même chose que Have I Been Pwned,
sans compte pro »). `/ai-je-fuite` (`vigie/ai_je_fuite.py` + `vigie/interface_ai_je_fuite.py`,
lien dans la barre du haut, depuis la machine seulement). **Mot de passe** : Pwned Passwords,
gratuit sans clé ; seuls 5 caractères de l'empreinte partent, mot de passe jamais gardé, noté ni
réaffiché. **Adresse** : HIBP si une clé est rangée, sinon XposedOrNot (gratuit, sans clé, 25/h et
100/jour). XposedOrNot gratuit = **usage personnel** : SA propre adresse seulement (case
obligatoire), **jamais** dans un combo, un diagnostic ou un rapport client sans offre payante.
Réponse pas claire = « Pas pu vérifier », jamais « aucune fuite ». À confirmer sur la machine
d'Anass : les vraies réponses des deux sites (bloqués dans le cloud de Claude).

Principe : **Vigie ne copie le code d'aucun outil**. Il appelle les outils installés
sur la machine (chaque outil garde sa licence, se met à jour seul, et Vigie continue
de marcher si l'un manque). Pour brancher un nouvel outil GitHub : voir la section
« Brancher un outil GitHub » du `LISEZMOI.md`.

**Premier vrai scan fait le 21/11/2026** sur le Mac d'Anass (pavillon-noir.tech,
note 72/100 avant le lot d'outils). Le Mac d'Anass est l'environnement de scan.

## Le catalogue d'outils (chantier terminé le 21/11/2026)

- `vigie/docs_outils.json` — **222 outils** documentés (nom, lien, catégorie,
  facette, install, usage, annexes, clé API, statut). **220 lus**, 2 introuvables
  (Xingrin, ARL-Next, catégorie OSINT référencement).
- `chantier/synthese_familles.md` — les 222 classés en **4 familles** :
  1. **Diag gratuit** (42) — OSINT passif/public → pipeline auto du gratuit
  2. **Audit** (57) — scan actif + accord → offre audit
  3. **Sécurisation** (55) — défensif / durcissement / DFIR → offre hardening
  4. **GATE** (66) — offensif, accord signé, **jamais en auto ni en gratuit**
- `vigie/catalogue_outils.json` — les outils effectivement **branchés** dans l'app
  (sous-ensemble du catalogue complet).
- `chantier/maj.py`, `chantier/familles.py` — scripts qui ont produit le catalogue
  et la synthèse (régénérables).

11 catégories dans le catalogue : Défense/détection/durcissement (33), Scan de
vulnérabilités (29), Pentest web (25), OSINT référencement (24), OSINT
pseudos/mails/images (23), Pentest IA/LLM (21), Analyse réseau et forensic (19),
Reconnaissance réseau (16), Active Directory (14), Mots de passe (9), Sans fil (9).

## Contrainte d'exécution (découverte le 21/11/2026)

Vigie doit tourner sur une **machine à internet ouvert** : le **Mac d'Anass en
direct**, ou un petit serveur (VPS). Les environnements cloud de Claude côté web
sont **bridés** (seuls GitHub et les dépôts de paquets passent ; les sources OSINT
comme crt.sh sont bloquées) → ils **ne peuvent pas scanner**. Conséquence : on peut
coder et tester la *mécanique* n'importe où, mais le **vrai scan se lance sur la
machine d'Anass** (ou un VPS que Claude Code configure).

## Prochaine étape concrète

Terrain de test : **pavillon-noir.tech** (le domaine d'Anass, aucun problème
d'autorisation), puis les sociétés de son père et de son oncle (sécurité physique)
**avec leur accord**. Objectif immédiat :
1. Faire tourner le **bloc Exposition** (famille 1) sur `pavillon-noir.tech`.
2. Lire les sorties, garder les dépôts qui sortent le mieux (via le banc de comparaison).
3. Produire le premier **rapport** réel et le relire.

Feuille de route détaillée (sous-domaines → scan sur autorisation → accès/réseau →
sauvegardes/assureur → PDF → 3 diagnostics réels → démo/devis → lancement) :
voir le tableau « Les étapes » du `LISEZMOI.md`.
