#!/usr/bin/env bash
# Déplace le stockage de Docker (images, conteneurs) sur le GRAND disque, pour de bon.
# Double-clique dessus, ou :  bash deplacer-docker.command [dossier du grand disque]
#
# Pourquoi (30/11/2026, VM Ubuntu) : Docker range tout dans /var/lib/docker, sur le disque
# système (40 Go). Quand ARTEX télécharge son image, ce disque tombe à 0 octet libre, l'outil
# plante, puis la place revient. Le disque des outils (/opt/vigie-outils, 49 Go) a de la place.
#
# Ce que fait ce script, sans rien perdre :
#   1. choisit le grand disque (par défaut /opt/vigie-outils s'il est sur un disque séparé) ;
#   2. vérifie qu'il est bien monté à chaque démarrage, et qu'il a assez de place ;
#   3. arrête Docker, COPIE ses données sur le grand disque (rsync, droits conservés) ;
#   4. dit à Docker d'y ranger tout désormais (/etc/docker/daemon.json, « data-root ») ;
#      si les images sont rangées par containerd (Docker 29 et plus), lui aussi est déplacé ;
#   5. redémarre Docker, vérifie qu'il retrouve TOUTES ses images ;
#   6. seulement alors, efface l'ancienne copie (la place revient sur le disque système).
#      Si une vérification rate : tout est remis comme avant, rien n'est effacé.
#
# --auto : sans question (utilisé par installer-linux.command).
set -u

AUTO=""
[ "${1:-}" = "--auto" ] && { AUTO=1; shift; }
base="${1:-}"

titre() { printf "\n=== %s ===\n" "$1"; }
stop() { echo "  [STOP] $*"; [ -z "$AUTO" ] && { echo; read -r -p "  Appuie sur Entrée pour fermer. " _ || true; }; exit 1; }
fin() { [ -z "$AUTO" ] && { echo; read -r -p "  Appuie sur Entrée pour fermer. " _ || true; }; exit 0; }

if [ "$(id -u)" = "0" ]; then SUDO=""; else SUDO="sudo"; $SUDO -v || stop "il faut ton mot de passe (sudo)."; fi

titre "Docker"
if ! command -v docker >/dev/null 2>&1; then
  echo "  Docker n'est pas installé ici : rien à déplacer."; fin
fi
$SUDO systemctl start docker >/dev/null 2>&1 || true
ancien_docker="$($SUDO docker info -f '{{.DockerRootDir}}' 2>/dev/null)"
[ -n "$ancien_docker" ] || stop "Docker ne répond pas (sudo docker info). Redémarre la machine et relance."
echo "  Docker range ses données dans : $ancien_docker"

# Où ranger ? 1) le dossier donné ; 2) /opt/vigie-outils s'il est sur un disque séparé ;
# 3) sinon le disque séparé (ext4/xfs/btrfs) qui a le plus de place.
racine_fs="$(df -P / | awk 'NR==2{print $6}')"
sur_disque_separe() { local m; m="$(df -P "$1" 2>/dev/null | awk 'NR==2{print $6}')"; [ -n "$m" ] && [ "$m" != "$racine_fs" ]; }
if [ -z "$base" ]; then
  if [ -d /opt/vigie-outils ] && sur_disque_separe /opt/vigie-outils; then
    base=/opt/vigie-outils
  else
    base="$(findmnt -rn -o TARGET,FSTYPE,AVAIL -b | awk '$2 ~ /^(ext4|xfs|btrfs)$/ && $1 != "/" && $1 !~ /^\/(boot|snap|proc|sys|dev|run)/ {print $3, $1}' | sort -rn | head -1 | cut -d' ' -f2-)"
  fi
fi
[ -n "$base" ] || stop "je ne trouve aucun disque séparé du disque système. Monte d'abord le grand disque."
[ -d "$base" ] || stop "le dossier $base n'existe pas."
sur_disque_separe "$base" || stop "$base est sur le disque SYSTÈME (/) : ça ne libérerait rien. Le grand disque n'est pas monté ?"

point="$(df -P "$base" | awk 'NR==2{print $6}')"
type_fs="$(findmnt -rn -o FSTYPE --target "$base")"
case "$type_fs" in
  ext4|xfs|btrfs) ;;
  *) stop "le disque $point est en « $type_fs » : Docker a besoin d'ext4 ou xfs." ;;
esac
if [ "$type_fs" = "xfs" ] && command -v xfs_info >/dev/null && ! xfs_info "$point" 2>/dev/null | grep -q "ftype=1"; then
  stop "le disque $point (xfs) est formaté sans « ftype=1 » : Docker ne peut pas y travailler."
fi

nouveau_docker="$base/docker"
nouveau_ctd="$base/containerd"
echo "  Grand disque : $point ($type_fs) → Docker ira dans $nouveau_docker"

# containerd range-t-il les images (Docker 29+, « containerd image store ») ?
ctd_store=""
# (Seulement le containerd du système, celui d'Ubuntu : s'il est lancé par Docker lui-même,
# il range déjà tout dans le dossier de Docker.)
ancien_ctd=""
if $SUDO docker info -f '{{json .DriverStatus}}' 2>/dev/null | grep -q "io.containerd.snapshotter" \
   && systemctl cat containerd.service >/dev/null 2>&1; then
  ancien_ctd="$($SUDO containerd config dump 2>/dev/null | awk '/^root *=/{gsub(/^root *= *|["\047]/, ""); print; exit}')"
  ancien_ctd="${ancien_ctd:-/var/lib/containerd}"
  if [ -d "$ancien_ctd" ]; then
    ctd_store=1
    echo "  Les images sont rangées par containerd : $ancien_ctd (déplacé aussi)"
  fi
fi

docker_ok=""; ctd_ok=""
[ "$ancien_docker" = "$nouveau_docker" ] && docker_ok=1
{ [ -z "$ctd_store" ] || [ "$ancien_ctd" = "$nouveau_ctd" ]; } && ctd_ok=1
if [ -n "$docker_ok" ] && [ -n "$ctd_ok" ]; then
  echo "  [ok] Docker est DÉJÀ sur le grand disque. Rien à faire."; fin
fi

titre "Le grand disque revient-il tout seul au démarrage ?"
# Sinon, après un redémarrage, Docker écrirait dans un dossier vide… sur le disque système.
if findmnt --fstab -rn -o TARGET | grep -qx "$point"; then
  echo "  [ok] $point est dans /etc/fstab"
else
  source_dev="$(findmnt -rn -o SOURCE --target "$base")"
  uuid="$($SUDO blkid -s UUID -o value "$source_dev" 2>/dev/null)"
  [ -n "$uuid" ] || stop "$point n'est pas monté au démarrage et je ne lis pas son identifiant (UUID)."
  $SUDO cp -a /etc/fstab "/etc/fstab.avant-vigie-$(date +%Y%m%d-%H%M%S)"
  echo "UUID=$uuid $point $type_fs defaults,nofail 0 2" | $SUDO tee -a /etc/fstab >/dev/null
  $SUDO systemctl daemon-reload 2>/dev/null || true
  findmnt --verify --tab-file /etc/fstab >/dev/null 2>&1 || echo "  [!] fstab : vérification à relire (copie de l'ancien gardée)"
  echo "  [ok] ajouté à /etc/fstab (UUID=$uuid, nofail) : il sera monté à chaque démarrage"
fi

titre "Place nécessaire"
taille_ko=0
[ -z "$docker_ok" ] && [ -d "$ancien_docker" ] && taille_ko=$(( taille_ko + $($SUDO du -sxk "$ancien_docker" | cut -f1) ))
[ -z "$ctd_ok" ] && [ -d "$ancien_ctd" ] && taille_ko=$(( taille_ko + $($SUDO du -sxk "$ancien_ctd" | cut -f1) ))
libre_ko="$(df -Pk "$base" | awk 'NR==2{print $4}')"
echo "  À copier : $(( taille_ko / 1024 )) Mo — libre sur le grand disque : $(( libre_ko / 1024 / 1024 )) Go"
[ "$libre_ko" -gt $(( taille_ko + 2*1024*1024 )) ] || stop "pas assez de place sur $point (il faut la copie + 2 Go de marge)."

nb_images_avant="$($SUDO docker images -aq 2>/dev/null | sort -u | wc -l)"
nb_volumes_avant="$($SUDO docker volume ls -q 2>/dev/null | wc -l)"
echo "  Docker a $nb_images_avant image(s) et $nb_volumes_avant volume(s) : on vérifiera qu'ils sont tous là après."
if [ -n "$($SUDO docker ps -q 2>/dev/null)" ]; then
  echo "  [!] des conteneurs tournent (ex. ARTEX) : ils vont s'arrêter pendant la copie."
fi
if [ -z "$AUTO" ]; then
  echo; read -r -p "  On y va ? Appuie sur Entrée (Ctrl+C pour annuler). " _ || true
fi

command -v rsync >/dev/null 2>&1 || { echo "  pose de rsync…"; { $SUDO apt-get install -y rsync || { $SUDO apt-get update && $SUDO apt-get install -y rsync; }; } >/dev/null 2>&1 || stop "rsync n'a pas pu s'installer."; }

titre "Arrêt de Docker"
$SUDO systemctl stop docker.socket docker >/dev/null 2>&1
[ -z "$ctd_ok" ] && $SUDO systemctl stop containerd >/dev/null 2>&1
systemctl is-active --quiet docker && stop "Docker refuse de s'arrêter."

stamp="$(date +%Y%m%d-%H%M%S)"
copie() {  # copie fidèle : droits, liens, attributs, fichiers creux (images)
  $SUDO mkdir -p "$2" && $SUDO chmod 710 "$2"
  $SUDO rsync -aHAXS --numeric-ids --info=progress2 "$1"/ "$2"/
}
titre "Copie sur le grand disque (ça peut prendre plusieurs minutes)"
if [ -z "$docker_ok" ]; then copie "$ancien_docker" "$nouveau_docker" || { $SUDO systemctl start docker; stop "la copie de Docker a raté (rien n'a été effacé)."; }; fi
if [ -z "$ctd_ok" ]; then copie "$ancien_ctd" "$nouveau_ctd" || { $SUDO systemctl start containerd docker; stop "la copie de containerd a raté (rien n'a été effacé)."; }; fi

titre "Réglages"
[ -f /etc/docker/daemon.json ] && $SUDO cp -a /etc/docker/daemon.json "/etc/docker/daemon.json.avant-vigie-$stamp"
[ -f /etc/containerd/config.toml ] && $SUDO cp -a /etc/containerd/config.toml "/etc/containerd/config.toml.avant-vigie-$stamp"
remettre() {  # retour à la situation d'avant, sans rien effacer
  echo "  Je remets tout comme avant…"
  $SUDO systemctl stop docker.socket docker containerd >/dev/null 2>&1
  if [ -f "/etc/docker/daemon.json.avant-vigie-$stamp" ]; then $SUDO cp -a "/etc/docker/daemon.json.avant-vigie-$stamp" /etc/docker/daemon.json
  else $SUDO rm -f /etc/docker/daemon.json; fi
  [ -f "/etc/containerd/config.toml.avant-vigie-$stamp" ] && $SUDO cp -a "/etc/containerd/config.toml.avant-vigie-$stamp" /etc/containerd/config.toml
  $SUDO rm -f /etc/systemd/system/docker.service.d/vigie-grand-disque.conf /etc/systemd/system/containerd.service.d/vigie-grand-disque.conf
  $SUDO systemctl daemon-reload; $SUDO systemctl start containerd docker >/dev/null 2>&1
}
$SUDO mkdir -p /etc/docker
# daemon.json : on garde les réglages existants, on change seulement « data-root ».
$SUDO python3 - "$nouveau_docker" <<'PY' || { remettre; stop "daemon.json illisible : rien n'a été changé."; }
import json, os, sys
f = "/etc/docker/daemon.json"
d = {}
if os.path.exists(f) and open(f).read().strip():
    d = json.load(open(f))
d["data-root"] = sys.argv[1]
open(f, "w").write(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
PY
echo "  [ok] /etc/docker/daemon.json : data-root = $nouveau_docker"
if [ -z "$ctd_ok" ]; then
  $SUDO mkdir -p /etc/containerd
  # config.toml : « root » doit être tout en haut, avant la première [section].
  $SUDO python3 - "$nouveau_ctd" <<'PY' || { remettre; stop "config de containerd illisible : rien n'a été changé."; }
import os, re, sys
f = "/etc/containerd/config.toml"
lignes = open(f).read().splitlines() if os.path.exists(f) else []
nouvelle = 'root = "%s"' % sys.argv[1]
for i, l in enumerate(lignes):
    if l.lstrip().startswith("["):
        lignes.insert(i, nouvelle); break
    if re.match(r"\s*root\s*=", l):
        lignes[i] = nouvelle; break
else:
    lignes.append(nouvelle)
open(f, "w").write("\n".join(lignes) + "\n")
PY
  echo "  [ok] /etc/containerd/config.toml : root = $nouveau_ctd"
fi
# Docker (et containerd) attendent que le grand disque soit monté avant de démarrer.
for svc in docker $( [ -z "$ctd_ok" ] && echo containerd ); do
  $SUDO mkdir -p "/etc/systemd/system/$svc.service.d"
  printf '[Unit]\nRequiresMountsFor=%s\n' "$base" | $SUDO tee "/etc/systemd/system/$svc.service.d/vigie-grand-disque.conf" >/dev/null
done
$SUDO systemctl daemon-reload

titre "Redémarrage de Docker et vérification"
$SUDO systemctl start containerd >/dev/null 2>&1 || true
$SUDO systemctl start docker || { remettre; stop "Docker ne redémarre pas avec le nouveau dossier. Tout est remis comme avant."; }
sleep 2
racine_vue="$($SUDO docker info -f '{{.DockerRootDir}}' 2>/dev/null)"
nb_images_apres="$($SUDO docker images -aq 2>/dev/null | sort -u | wc -l)"
nb_volumes_apres="$($SUDO docker volume ls -q 2>/dev/null | wc -l)"
echo "  Docker Root Dir : $racine_vue"
echo "  Images : $nb_images_avant avant → $nb_images_apres après ; volumes : $nb_volumes_avant → $nb_volumes_apres"
if [ "$racine_vue" != "$nouveau_docker" ] || [ "$nb_images_apres" -lt "$nb_images_avant" ] || [ "$nb_volumes_apres" -lt "$nb_volumes_avant" ]; then
  remettre; stop "la vérification a raté. Tout est remis comme avant ; la copie reste dans $base (à effacer plus tard)."
fi
echo "  [ok] Docker tourne sur le grand disque et retrouve tout."

titre "Place rendue au disque système"
# L'ancien dossier est vidé (il reste vide, au cas où un outil le chercherait).
if [ -z "$docker_ok" ] && [ "$ancien_docker" != "$nouveau_docker" ]; then
  $SUDO find "$ancien_docker" -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null
fi
if [ -z "$ctd_ok" ] && [ "$ancien_ctd" != "$nouveau_ctd" ]; then
  $SUDO find "$ancien_ctd" -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null
fi
df -h / "$point" | awk 'NR==1{print "  "$0; next}{print "  "$0}'
echo
echo "  [ok] Fini. Docker range maintenant tout sur $point."
echo "       Tu peux relancer ARTEX depuis Vigie (onglet « Ouvrir un outil »)."
fin
