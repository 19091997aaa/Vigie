#!/usr/bin/env bash
# Installateur Vigie pour Linux (Debian / Ubuntu / Kali).
# Double-clique dessus, ou :  bash installer-linux.command [dossier]
#
# Il installe la base (Python, pipx, go, npm, git), ATTEND si une mise à jour
# automatique occupe apt, VÉRIFIE que pipx/go/npm répondent vraiment, puis demande
# à Vigie d'installer TOUS les outils non payants du catalogue d'un seul coup.
# Vigie essaie, pour chaque outil, la commande écrite dans sa propre documentation
# (apt / pipx / go / npm), jamais un paquet deviné sur son nom.
#
# Argument optionnel : le dossier où poser les outils (ex. /opt/vigie-outils, un disque
# dédié). Sans argument, les outils vont dans les emplacements par défaut (~/.local, ~/go).
#
# Les outils PAYANTS (Robin, PentAGI, mcp-scan) sont écartés automatiquement. uncover est
# libre (seules certaines sources demandent une clé) : il est installé.
# Six outils ont une recette à eux (vigie/recettes.py), car la ligne de leur doc rate
# sous Ubuntu : dnstwist (+ module DNS), EyeWitness et Metagoofil (dépôt + Python à
# part), PhoneInfoga (programme officiel vérifié), sitespeed.io et Unlighthouse (Node 22
# posé à part si celui d'Ubuntu est trop vieux).
# Depuis le 25/11/2026 : apt passe un par un (fini le « verrou de dpkg »), npm s'installe
# dans le dossier des outils avec Node 22, un outil Python qui rate est retenté avec un
# Python 3.12 à part, et les outils à poser à la main (serveurs, Windows, Kali) sont
# comptés à part : ce ne sont pas des pannes.
# Les outils ACTIFS / offensifs sont installés mais Vigie ne les lance qu'avec une
# autorisation signée. Il ne touche à AUCUNE machine distante : il prépare celle-ci.
set -u

racine="$(cd "$(dirname "$0")" && pwd)"
dest="${1:-}"                       # dossier des outils (optionnel)
export PATH="$HOME/.local/bin:$HOME/go/bin:/usr/lib/go/bin:$PATH"
[ -n "$dest" ] && export PATH="$dest/bin:$PATH"
titre() { printf "\n=== %s ===\n" "$1"; }

if command -v sudo >/dev/null; then SUDO="sudo"; $SUDO -v || true; else SUDO=""; fi
APT=""; command -v apt-get >/dev/null && APT="apt-get"

# Si un dossier cible est donné, TOUT doit y aller (y compris les caches), sinon le
# disque système se remplit. On vérifie d'abord que ce dossier est bien sur un disque
# séparé : sinon on s'arrête, car la personne a oublié de monter le disque dédié.
if [ -n "$dest" ]; then
  titre "Disque cible : $dest"
  $SUDO mkdir -p "$dest" 2>/dev/null && $SUDO chown -R "$USER":"$USER" "$dest" 2>/dev/null || true
  cible_fs="$(df -P "$dest" 2>/dev/null | awk 'NR==2{print $6}')"
  racine_fs="$(df -P / 2>/dev/null | awk 'NR==2{print $6}')"
  libre_go="$(df -PBG "$dest" 2>/dev/null | awk 'NR==2{gsub("G","",$4); print $4}')"
  if [ -z "$cible_fs" ] || [ "$cible_fs" = "$racine_fs" ]; then
    echo "  [STOP] $dest est sur le disque SYSTÈME (/), pas sur un disque séparé."
    echo "         Le disque de 50 Go n'est pas monté. Monte-le d'abord :"
    echo "           sudo mkfs.ext4 /dev/sdc   (⚠ efface le disque — vérifie 'lsblk')"
    echo "           sudo mkdir -p $dest && sudo mount /dev/sdc $dest"
    echo "           sudo chown -R \$USER:\$USER $dest"
    echo "         Puis relance ce script. (J'arrête pour ne pas remplir le système.)"
    exit 1
  fi
  echo "  [ok] $dest est sur un disque séparé (${libre_go:-?} Go libres)"
  # Les caches de compilation (Go surtout) iront aussi sur ce disque.
  export GOCACHE="$dest/cache/go-build" GOMODCACHE="$dest/go/pkg/mod"
  export PIP_CACHE_DIR="$dest/cache/pip" UV_CACHE_DIR="$dest/cache/uv" TMPDIR="$dest/tmp"
  export GOPATH="$dest/go" GOBIN="$dest/bin"
  mkdir -p "$GOCACHE" "$PIP_CACHE_DIR" "$TMPDIR" "$dest/go" "$dest/bin" 2>/dev/null || true
fi

liberer_apt() {
  # Au démarrage, unattended-upgrades tient le verrou tout le temps de l'install, pas
  # seulement au début. On arrête (pour cette session) les mises à jour automatiques
  # afin de libérer apt durant tout le travail. Une VM de labo : sans risque.
  $SUDO systemctl stop unattended-upgrades.service apt-daily.service \
        apt-daily-upgrade.service >/dev/null 2>&1 || true
  $SUDO systemctl stop apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
}

attendre_apt() {
  # Juste après le démarrage, les mises à jour automatiques (unattended-upgrades)
  # tiennent le verrou de dpkg. On attend qu'il se libère (jusqu'à ~3 min) au lieu
  # d'échouer tout de suite avec « Impossible d'obtenir le verrou de dpkg ».
  local i=0
  while $SUDO fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 \
     || $SUDO fuser /var/lib/dpkg/lock >/dev/null 2>&1 \
     || $SUDO fuser /var/lib/apt/lists/lock >/dev/null 2>&1; do
    [ "$i" -eq 0 ] && echo "  … une mise à jour automatique occupe apt, j'attends qu'elle finisse"
    sleep 5; i=$((i + 1))
    if [ "$i" -ge 36 ]; then echo "  [!] apt encore occupé après 3 min, je tente quand même"; break; fi
  done
}

titre "Base (Python, pipx, go, npm, git, curl)"
if [ -z "$APT" ]; then
  echo "  [!] apt introuvable : ce script vise Debian/Ubuntu/Kali"; exit 1
fi
liberer_apt
attendre_apt
$SUDO $APT update -y >/dev/null 2>&1 || true
attendre_apt
# Modules Perl : pour Nikto ; Ruby + addressable : pour WhatWeb (dépôts officiels, recettes
# Vigie).
# build-essential + python3-dev : pour les outils Python qui se compilent (netifaces de
# Responder, yara-python…) quand aucune version toute prête n'existe pour ce Python.
# tor : pour la recherche dark web limitée du combo « Fuites de données » (Robin,
# Darkdump) ; Ubuntu le démarre tout seul (port 9050, cet ordinateur seulement).
# zstd : pour décompresser Ollama (l'IA locale de Robin, plus bas).
$SUDO $APT install -y python3 python3-pip python3-venv python3-dev build-essential \
  pipx golang-go npm git curl unzip jq \
  perl libnet-ssleay-perl libxml-writer-perl libjson-perl ruby ruby-addressable tor zstd \
  || echo "  [!] apt a signalé un souci ; je vérifie quand même les outils de base"

# Secours : si pipx n'est pas venu par apt (vieilles versions), on le pose via pip.
if ! command -v pipx >/dev/null 2>&1; then
  python3 -m pip install --user --upgrade pipx >/dev/null 2>&1 || true
fi
python3 -m pipx ensurepath >/dev/null 2>&1 || true
export PATH="$HOME/.local/bin:$PATH"

titre "Vérification des outils de base"
manque=""
for o in pipx go npm; do
  if command -v "$o" >/dev/null 2>&1; then
    echo "  [ok] $o"
  else
    echo "  [MANQUE] $o"; manque="$manque $o"
  fi
done
if [ -n "$manque" ]; then
  echo
  echo "  Outils de base manquants :$manque"
  echo "  apt était sans doute encore occupé. Attends une minute et relance ce script."
  exit 1
fi

titre "Docker (pour les outils qui tournent en conteneurs : ARTEX, Web-Check, Wazuh…)"
# Le 28/11/2026, sur la VM, ARTEX et d'autres paraissaient « pas installés » : Docker
# manquait. On pose celui d'Ubuntu (docker.io + docker compose), on le démarre avec la
# machine et on donne à ton compte le droit de s'en servir (groupe docker : sur une VM
# de labo, sans risque ; effet complet après redémarrage).
if ! command -v docker >/dev/null 2>&1; then
  attendre_apt
  $SUDO $APT install -y docker.io || echo "  [!] Docker n'a pas pu s'installer"
fi
if command -v docker >/dev/null 2>&1; then
  if ! docker compose version >/dev/null 2>&1 && dpkg -s docker.io >/dev/null 2>&1; then
    attendre_apt
    $SUDO $APT install -y docker-compose-v2 >/dev/null 2>&1 \
      || echo "  [!] le module « docker compose » n'a pas pu s'installer"
  fi
  $SUDO systemctl enable --now docker >/dev/null 2>&1 || true
  if [ -n "$SUDO" ] && ! id -nG "$USER" | tr ' ' '\n' | grep -qx docker; then
    $SUDO usermod -aG docker "$USER" \
      && echo "  [ok] ton compte peut se servir de Docker (redémarre la machine à la fin)"
  fi
  echo "  [ok] Docker présent"
  # 30/11/2026 : l'image d'ARTEX remplissait le disque système (40 Go) jusqu'à 0 octet.
  # Avec un disque dédié, Docker y range désormais tout (images, conteneurs) : réglage
  # « data-root », données déjà là copiées puis vérifiées. Sans effet s'il y est déjà.
  if [ -n "$dest" ]; then
    bash "$racine/deplacer-docker.command" --auto "$dest" \
      || echo "  [!] Docker reste sur le disque système (lance deplacer-docker.command pour réessayer)"
  fi
fi

titre "Vigie"
if [ -d "$racine/vigie" ]; then echo "  [ok] Vigie présent"
else echo "  [!] dossier vigie introuvable à côté de ce script"; exit 1; fi

# fastapi + uvicorn : le proxy-ia de Vigie (compteur de jetons + budget + accords, posé
# devant l'IA pour le moteur d'audit Decepticon). Rien d'autre comme dépendance.
if python3 -c "import fastapi, uvicorn" >/dev/null 2>&1; then
  echo "  [ok] fastapi + uvicorn (pour le proxy-ia) déjà là"
else
  # Python à part : Ubuntu refuse « pip install --user » (externally-managed-environment).
  (cd "$racine" && python3 -c "from vigie import bench_logger; bench_logger.preparer_a_part()") >/dev/null 2>&1 \
    && echo "  [ok] fastapi + uvicorn posés (pour le proxy-ia)" \
    || echo "  [!] fastapi/uvicorn non posés : le proxy-ia réessaiera à son lancement"
fi

titre "Installation de TOUS les outils non payants (ça peut prendre un moment)"
# L'install dure longtemps : sans ça, les droits « sudo » expirent au bout de ~15 min
# et les outils apt installés ensuite (nmap, clamav…) échouent. On garde sudo actif.
if [ -n "$SUDO" ]; then
  ( while true; do sudo -n true 2>/dev/null || exit; sleep 50; done ) &
  SUDO_KEEPALIVE=$!
  trap 'kill "$SUDO_KEEPALIVE" 2>/dev/null' EXIT
fi
dest_arg=""
if [ -n "$dest" ]; then
  echo "  Les outils seront posés dans : $dest"
  dest_arg="--dest $dest"
fi
# Vigie installe tout le catalogue, outils payants écartés, et écrit un bilan.
# Si une install précédente existe, on ne réessaie QUE ce qui avait échoué (rapide).
reprise_arg=""
if [ -f "$HOME/vigie-installation.json" ]; then
  reprise_arg="--reprendre $HOME/vigie-installation.json"
  echo "  (relance ciblée : seuls les outils encore manquants seront réessayés)"
fi
# Mémoire : le 26/11/2026, Ubuntu a TUÉ l'installation (mémoire pleine) avec 6 installations
# de front. Désormais Vigie règle lui-même le nombre d'après la mémoire libre (« auto »),
# et les compilations passent une par une. Pour forcer un nombre :
#   VIGIE_PARALLELE=1 bash installer-linux.command      (le plus sobre, plus lent)
memoire_go="$(awk '/^MemTotal:/{printf "%d", $2/1024/1024}' /proc/meminfo 2>/dev/null)"
if [ -n "$memoire_go" ] && [ "$memoire_go" -lt 4 ]; then
  echo "  [!] Cette machine n'a que ${memoire_go} Go de mémoire : l'installation sera lente."
  echo "      Si c'est une VM, donne-lui 6 Go de mémoire (VMware : Paramètres > Mémoire)."
fi
(cd "$racine" && python3 -m vigie installer --tous --parallele "${VIGIE_PARALLELE:-auto}" \
    $dest_arg $reprise_arg --rapport "$HOME/vigie-installation.json")

titre "IA locale pour Robin (Ollama, gratuit, tout reste sur cet ordinateur)"
# Robin (recherche dark web du combo « Fuites de données ») a besoin d'une IA. Vigie pose
# Ollama par son script officiel (pris dans la publication GitHub d'Ollama, empreinte
# vérifiée) puis UN petit modèle : la VM n'a pas de carte graphique, un gros modèle
# serait trop lent. Les modèles vont sur le disque des outils s'il y en a un (le disque
# système de la VM s'est déjà rempli avec Docker). Pas assez de place = étape sautée.
MODELE_IA="${VIGIE_MODELE_IA:-llama3.2:3b}"
place_go="$(df -Pm "${dest:-$HOME}" 2>/dev/null | awk 'NR==2{print int($4/1024)}')"
if [ -n "$place_go" ] && [ "$place_go" -lt 8 ]; then
  echo "  [!] Moins de 8 Go libres : Ollama n'est pas posé (Robin le dira ; Darkdump marche sans)."
else
  if ! command -v ollama >/dev/null 2>&1; then
    ollama_tmp="$(mktemp -d)"
    base_ollama="https://github.com/ollama/ollama/releases/latest/download"
    if curl -fsSL -o "$ollama_tmp/install.sh" "$base_ollama/install.sh" \
       && curl -fsSL -o "$ollama_tmp/sommes.txt" "$base_ollama/sha256sum.txt"; then
      attendu="$(awk '$2=="./install.sh"{print $1}' "$ollama_tmp/sommes.txt")"
      reel="$(sha256sum "$ollama_tmp/install.sh" | awk '{print $1}')"
      if [ -n "$attendu" ] && [ "$attendu" = "$reel" ]; then
        echo "  Installation d'Ollama (script officiel, empreinte vérifiée)…"
        sh "$ollama_tmp/install.sh" || echo "  [!] Ollama n'a pas pu s'installer"
      else
        echo "  [!] Empreinte du script d'Ollama différente : je ne le lance pas."
      fi
    else
      echo "  [!] Téléchargement d'Ollama raté (internet ?) : relance plus tard."
    fi
    rm -rf "$ollama_tmp"
  fi
  if command -v ollama >/dev/null 2>&1; then
    # Modèles sur le disque des outils (service « ollama » d'Ubuntu, utilisateur ollama).
    if [ -n "$dest" ] && id ollama >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1; then
      $SUDO mkdir -p "$dest/ollama-modeles" /etc/systemd/system/ollama.service.d
      $SUDO chown ollama:ollama "$dest/ollama-modeles"
      printf '[Service]\nEnvironment="OLLAMA_MODELS=%s"\n' "$dest/ollama-modeles" \
        | $SUDO tee /etc/systemd/system/ollama.service.d/vigie.conf >/dev/null
      $SUDO systemctl daemon-reload
      $SUDO systemctl enable ollama >/dev/null 2>&1 || true
      $SUDO systemctl restart ollama || true
    fi
    for _ in $(seq 1 30); do
      curl -fs http://127.0.0.1:11434/api/tags >/dev/null 2>&1 && break; sleep 1
    done
    if ollama list 2>/dev/null | awk 'NR>1{print $1}' | grep -qx "$MODELE_IA"; then
      echo "  [ok] Ollama et le modèle $MODELE_IA sont là"
    else
      echo "  Téléchargement du modèle $MODELE_IA (~2 Go, une seule fois)…"
      ollama pull "$MODELE_IA" && echo "  [ok] Modèle $MODELE_IA prêt" \
        || echo "  [!] Le modèle n'a pas pu être téléchargé : relance ce script plus tard"
    fi
  fi
fi

titre "Decepticon (moteur d'audit) : copie + réglage pour l'IA locale"
# Demande d'Anass (20/12/2026) : que le branchement de Decepticon soit automatique.
# Vigie copie le dépôt OFFICIEL (Apache-2.0, aucun fork) et écrit ses réglages pour qu'il
# n'utilise QUE l'IA locale (Ollama) et le proxy-ia de Vigie — rien ne sort de la machine.
# On ne construit PAS sa pile Docker ici (lourde, plusieurs Go) : la commande « decepticon »
# la construit au 1er lancement. Decepticon reste un outil offensif (GATE) : jamais dans un
# diagnostic ni en automatique ; Anass le lance lui-même, sur une cible autorisée.
place_dec="$(df -Pm "${dest:-$HOME}" 2>/dev/null | awk 'NR==2{print int($4/1024)}')"
if ! command -v git >/dev/null 2>&1; then
  echo "  [!] git manque : je ne peux pas copier Decepticon (il est pourtant dans la base)."
elif [ -n "$place_dec" ] && [ "$place_dec" -lt 3 ]; then
  echo "  [!] Moins de 3 Go libres : je saute Decepticon. Fais de la place puis relance."
else
  (cd "$racine" && python3 -m vigie brancher-decepticon $dest_arg) \
    || echo "  [!] Decepticon n'a pas pu être branché : relance plus tard."
  if ! command -v docker >/dev/null 2>&1; then
    echo "  [!] Rappel : Decepticon a besoin de Docker pour tourner (installé plus haut)."
  fi
fi

titre "Nettoyage des caches de compilation (récupère de la place)"
# Le cache de compilation Go peut peser des dizaines de Go. Les OUTILS déjà posés
# (dans bin/, pipx/) n'en ont plus besoin : on le vide après coup. Rien d'installé
# n'est touché. On garde le cache des modules Go (petit, accélère un ré-essai).
avant="$(df -Pm "${dest:-$HOME}" 2>/dev/null | awk 'NR==2{print $4}')"
go clean -cache >/dev/null 2>&1 || rm -rf "${GOCACHE:-$HOME/.cache/go-build}" 2>/dev/null || true
rm -rf "${PIP_CACHE_DIR:-$HOME/.cache/pip}" 2>/dev/null || true
[ -n "${UV_CACHE_DIR:-}" ] && rm -rf "$UV_CACHE_DIR" 2>/dev/null || true
# Les dossiers provisoires des compilations (go-build…, pip-…) : plus rien ne tourne.
[ -n "$dest" ] && [ -d "$dest/tmp" ] && find "$dest/tmp" -mindepth 1 -maxdepth 1 \
  -exec rm -rf {} + 2>/dev/null || true
rm -rf "$HOME/.cache/go-build" "$HOME/.cache/pip" 2>/dev/null || true   # restes éventuels sur /
apres="$(df -Pm "${dest:-$HOME}" 2>/dev/null | awk 'NR==2{print $4}')"
if [ -n "$avant" ] && [ -n "$apres" ]; then
  echo "  [ok] $(( (apres - avant) / 1024 )) Go récupérés (place libre : $(( apres / 1024 )) Go)"
  if [ "$apres" -lt 8192 ]; then
    echo "  [!] Il reste peu de place sur le disque des outils. Double-clique sur"
    echo "      « liberer-place.command » (dans le dossier de Vigie) pour en récupérer."
  fi
fi

titre "Vérification : ce que Vigie voit maintenant"
# Vigie regarde lui-même quels outils du catalogue sont sur la machine (y compris
# ceux posés à la main avec apt : clamav, yara, tcpdump…).
(cd "$racine" && python3 -m vigie registre 2>/dev/null | tail -1) || true
echo "  Le détail (outil par outil) : onglet « Lancer un outil » de l'interface."

cat <<'TXT'

Terminé. Le détail outil par outil est dans :  ~/vigie-installation.json

Pour lancer Vigie (dans le navigateur) :
  python3 -m vigie interface

Onglet « Lancer un outil » : chaque outil, un par un, sur une cible.
Les outils actifs/offensifs ne partent qu'avec une autorisation signée
(onglet « Outils manuels »).
TXT
