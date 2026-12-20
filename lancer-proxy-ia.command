#!/usr/bin/env bash
# Lance le proxy-ia de Vigie pour Decepticon (le moteur d'audit).
# Double-clique dessus, ou :  bash lancer-proxy-ia.command
#
# Le proxy se met ENTRE Decepticon et l'IA locale (Ollama) : il compte les jetons, tient
# le budget du run, et te demande ton accord dans ce terminal avant une action qui casse.
# Rien ne sort de la machine (RGPD).
#
# Decepticon tourne dans Docker : le proxy écoute donc aussi pour les conteneurs de CETTE
# machine (« --ecoute-docker »), mais reste fermé au reste du réseau (un filtre refuse
# toute autre adresse). Garde ce terminal ouvert : les demandes d'accord s'affichent ici.
set -u
racine="$(cd "$(dirname "$0")" && pwd)"
export PATH="$HOME/.local/bin:$PATH"

if ! python3 -c "import fastapi, uvicorn" >/dev/null 2>&1; then
  echo "Il manque fastapi et uvicorn. Je les pose…"
  python3 -m pip install --user fastapi uvicorn || {
    echo "Échec. Lance à la main :  python3 -m pip install --user fastapi uvicorn"; exit 1; }
fi

echo "Démarrage du proxy-ia (Ctrl+C pour arrêter)…"
cd "$racine" && exec python3 -m vigie proxy-ia --ecoute-docker
