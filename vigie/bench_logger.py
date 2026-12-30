"""Proxy de mesure entre le moteur d'audit (Decepticon) et l'IA locale (Ollama).

Ce fichier n'existait pas encore dans le dépôt : il est écrit d'après la description
d'Anass (10/12/2026) : un proxy FastAPI « compatible OpenAI » posé devant Ollama
(127.0.0.1:11434), qui note chaque appel dans un CSV (horodatage, run_id, outil, modèle,
tokens entrée/sortie, latence).

Ajouts du 10/12/2026 :
  - PLAFOND DE BUDGET : un compteur cumulé par run (en-tête `x-run-id`). Au-delà de
    MAX_TOKENS_PAR_RUN (5 000 000), le proxy ne transmet plus rien à l'IA et répond
    proprement à l'agent « budget atteint, arrête-toi » (une réponse normale, pas une
    erreur : l'agent ne plante pas). Le compteur est relu dans le CSV au démarrage :
    redémarrer le proxy ne remet pas le compteur à zéro.
  - DEMANDE D'ACCORD : si l'IA demande une action destructive (outil `bash` avec
    `rm -rf`, `DROP TABLE`, `systemctl restart`…), le proxy pose la question à
    l'opérateur dans son terminal avant de rendre la réponse à l'agent (voir approvals.py).
    Refus ou pas de réponse = l'action est retirée de la réponse.
  - IA LOCALE UNIQUEMENT (RGPD) : le proxy refuse de démarrer si l'IA visée n'est pas sur
    cette machine, sauf réglage explicite `VIGIE_IA_LOCALE=0`.
  - CONFINEMENT : le proxy n'écoute que sur 127.0.0.1.

Lancement : `python3 -m vigie proxy-ia` (ou le double-clic `lancer-proxy-ia.command`).
Dépendances : fastapi + uvicorn (rien d'autre ; l'appel vers Ollama passe par urllib).
S'ils manquent, Vigie les pose dans un Python à part (voir relancer_a_part).
"""
import csv
import datetime
import ipaddress
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

MAX_TOKENS_PAR_RUN = 5_000_000
HOTE = "127.0.0.1"
PORT = 8790
AMONT = os.environ.get("VIGIE_IA_AMONT", "http://127.0.0.1:11434/v1")
CSV = os.environ.get("VIGIE_BENCH_CSV", os.path.join("journal", "bench_results.csv"))
DELAI_AMONT = 600   # secondes : un modèle 7B sur 8 Go peut être lent

COLONNES = ["horodatage", "run_id", "evenement", "outil", "modele", "tokens_entree",
            "tokens_sortie", "latence_ms", "cumul_run", "qui", "action", "decision", "detail"]

MESSAGE_BUDGET = ("BUDGET ATTEINT pour ce run ({max} tokens). Arrête-toi maintenant : "
                  "n'appelle plus d'outil et rends ton rapport avec ce que tu as déjà trouvé.")

_VERROU_CSV = threading.Lock()


class ConfigRefusee(ValueError):
    """Réglage dangereux refusé (écoute hors de la machine, IA hors de la machine)."""


def _maintenant():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


# ---------------------------------------------------------------------------
# Le CSV (partagé avec approvals.py)
def noter(ligne, chemin=None):
    """Ajoute une ligne au CSV (crée le fichier et son en-tête au besoin)."""
    chemin = chemin or CSV
    complet = {c: ligne.get(c, "") for c in COLONNES}
    complet["horodatage"] = complet["horodatage"] or _maintenant()
    with _VERROU_CSV:
        dossier = os.path.dirname(os.path.abspath(chemin))
        os.makedirs(dossier, exist_ok=True)
        nouveau = not os.path.exists(chemin) or os.path.getsize(chemin) == 0
        with open(chemin, "a", newline="", encoding="utf-8") as fichier:
            ecrivain = csv.DictWriter(fichier, fieldnames=COLONNES)
            if nouveau:
                ecrivain.writeheader()
            ecrivain.writerow(complet)
    return complet


def lire_csv(chemin=None):
    chemin = chemin or CSV
    try:
        with open(chemin, newline="", encoding="utf-8") as fichier:
            return list(csv.DictReader(fichier))
    except OSError:
        return []


def tokens_par_run(chemin=None):
    """{run_id: tokens entrée + sortie} d'après le CSV (appels seulement)."""
    total = {}
    for ligne in lire_csv(chemin):
        if ligne.get("evenement") != "appel":
            continue
        try:
            n = int(ligne.get("tokens_entree") or 0) + int(ligne.get("tokens_sortie") or 0)
        except ValueError:
            continue
        total[ligne["run_id"]] = total.get(ligne["run_id"], 0) + n
    return total


# ---------------------------------------------------------------------------
# Le budget
class Budget:
    """Compteur cumulé de tokens par run, sûr entre plusieurs appels en même temps."""

    def __init__(self, maximum=None, depart=None):
        if maximum is None:                       # le plafond réglé dans cles_ia.py (T2)
            from . import cles_ia
            maximum = cles_ia.budget_par_run()
        self.maximum = int(maximum)
        self._cumul = dict(depart or {})
        self._verrou = threading.Lock()

    def cumul(self, run_id):
        with self._verrou:
            return self._cumul.get(run_id, 0)

    def reste(self, run_id):
        return max(0, self.maximum - self.cumul(run_id))

    def epuise(self, run_id):
        return self.cumul(run_id) >= self.maximum

    def ajouter(self, run_id, tokens):
        with self._verrou:
            self._cumul[run_id] = self._cumul.get(run_id, 0) + max(0, int(tokens))
            return self._cumul[run_id]


# ---------------------------------------------------------------------------
# Confinement
def _est_locale(hote):
    hote = (hote or "").strip("[]").lower()
    if hote == "localhost":
        return True
    try:
        return ipaddress.ip_address(hote).is_loopback
    except ValueError:
        return False


def _est_prive(hote):
    """Loopback OU adresse privée (RFC 1918 / 172.16-31 : le pont Docker). JAMAIS une
    adresse publique : un voisin du réseau ne doit pas pouvoir s'en servir."""
    hote = (hote or "").strip("[]").lower()
    if hote == "localhost":
        return True
    try:
        adresse = ipaddress.ip_address(hote)
    except ValueError:
        return False
    return adresse.is_loopback or adresse.is_private


def adresse_pont_docker():
    """L'adresse de l'hôte vue depuis un conteneur Docker (passerelle du pont docker0),
    pour le message d'aide. "" si on ne la trouve pas."""
    try:
        with open("/proc/net/route", encoding="ascii") as fichier:
            for ligne in fichier.read().splitlines()[1:]:
                champs = ligne.split()
                if len(champs) > 2 and champs[0].startswith("docker") and champs[1] == "00000000":
                    octets = bytes.fromhex(champs[2])
                    return ".".join(str(o) for o in reversed(octets))
    except (OSError, ValueError):
        pass
    return ""


def verifier_config(hote=HOTE, amont=AMONT, locale_seulement=None, ecoute_docker=False):
    """Refuse d'écouter hors de la machine, et (par défaut) une IA hors de la machine.

    ecoute_docker=True : le proxy écoute aussi pour les conteneurs Docker de CETTE
    machine (Decepticon tourne dans Docker). Il reste fermé au reste du réseau : un
    filtre (voir creer_app) refuse toute adresse qui n'est pas locale ou privée."""
    if not ecoute_docker and not _est_locale(hote):
        raise ConfigRefusee(f"Le proxy n'écoute que sur 127.0.0.1 (demandé : {hote}). "
                            "Confinement : personne d'autre sur le réseau ne doit l'utiliser.")
    if locale_seulement is None:
        locale_seulement = os.environ.get("VIGIE_IA_LOCALE", "1") != "0"
    hote_amont = urllib.parse.urlparse(amont).hostname
    if locale_seulement and not _est_locale(hote_amont):
        raise ConfigRefusee(f"« IA locale uniquement » est activé, mais l'IA visée est sur "
                            f"{hote_amont}. Les données des clients ne doivent pas sortir de "
                            "cette machine. (Pour l'autoriser quand même : VIGIE_IA_LOCALE=0.)")


# ---------------------------------------------------------------------------
# Les réponses
def _estimer_tokens(texte):
    return max(1, len(texte or "") // 4)   # ~4 caractères par token : ordre de grandeur


def reponse_texte(modele, texte, raison="stop"):
    """Une réponse OpenAI normale contenant seulement du texte (budget, refus…)."""
    return {"id": "vigie-" + uuid.uuid4().hex[:12], "object": "chat.completion",
            "created": int(time.time()), "model": modele or "vigie",
            "choices": [{"index": 0, "finish_reason": raison,
                         "message": {"role": "assistant", "content": texte}}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}


def en_flux(reponse):
    """Réponse complète -> morceaux « text/event-stream » (si l'agent a demandé stream)."""
    choix = reponse["choices"][0]
    message = choix.get("message") or {}
    delta = {"role": "assistant", "content": message.get("content") or ""}
    if message.get("tool_calls"):
        delta["tool_calls"] = [dict(appel, index=i)
                               for i, appel in enumerate(message["tool_calls"])]
    base = {"id": reponse.get("id"), "object": "chat.completion.chunk",
            "created": reponse.get("created", int(time.time())), "model": reponse.get("model")}
    yield "data: " + json.dumps(dict(base, choices=[{"index": 0, "delta": delta,
                                                      "finish_reason": None}])) + "\n\n"
    fin = dict(base, choices=[{"index": 0, "delta": {},
                               "finish_reason": choix.get("finish_reason", "stop")}])
    if reponse.get("usage"):
        fin["usage"] = reponse["usage"]
    yield "data: " + json.dumps(fin) + "\n\n"
    yield "data: [DONE]\n\n"


def envoyer_amont(chemin, corps, amont=None):
    """Appel vers Ollama (format OpenAI), sans flux. Rend le JSON de la réponse."""
    url = (amont or AMONT).rstrip("/") + chemin
    requete = urllib.request.Request(url, data=json.dumps(corps).encode("utf-8"),
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(requete, timeout=DELAI_AMONT) as reponse:
        return json.loads(reponse.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# Le cœur : un appel de l'agent
def traiter(corps, entetes, budget, envoyer=envoyer_amont, approuver=None, csv_chemin=None):
    """Traite UN appel /v1/chat/completions. Rend la réponse (dict, format OpenAI).
    Ne lève jamais d'erreur vers l'agent pour le budget : il reçoit « budget atteint »."""
    entetes = {k.lower(): v for k, v in (entetes or {}).items()}
    run_id = (entetes.get("x-run-id") or "sans-run").strip()[:80]
    outil = (entetes.get("x-tool-name") or "").strip()[:80]
    modele = corps.get("model", "")

    if budget.epuise(run_id):
        noter({"run_id": run_id, "evenement": "budget_atteint", "outil": outil,
               "modele": modele, "cumul_run": budget.cumul(run_id),
               "detail": f"appel refusé : plafond de {budget.maximum} tokens atteint"},
              csv_chemin)
        return reponse_texte(modele, MESSAGE_BUDGET.format(max=f"{budget.maximum:,}"
                                                           .replace(",", " ")))

    envoi = dict(corps)
    envoi["stream"] = False            # on lit la réponse entière (tokens exacts, accord)
    envoi.pop("stream_options", None)
    reste = budget.reste(run_id)
    demande = envoi.get("max_tokens") or envoi.get("max_completion_tokens")
    if not demande or int(demande) > reste:
        envoi["max_tokens"] = reste    # une seule réponse ne peut pas crever le plafond

    debut = time.monotonic()
    try:
        reponse = envoyer("/chat/completions", envoi)
    except (urllib.error.URLError, OSError, ValueError) as erreur:
        noter({"run_id": run_id, "evenement": "erreur_ia", "outil": outil, "modele": modele,
               "latence_ms": round((time.monotonic() - debut) * 1000),
               "cumul_run": budget.cumul(run_id), "detail": str(erreur)[:300]}, csv_chemin)
        raise
    latence = round((time.monotonic() - debut) * 1000)

    usage = reponse.get("usage") or {}
    entree = usage.get("prompt_tokens")
    sortie = usage.get("completion_tokens")
    if entree is None:
        entree = _estimer_tokens(json.dumps(corps.get("messages", []), ensure_ascii=False))
    if sortie is None:
        sortie = _estimer_tokens(json.dumps(reponse.get("choices", []), ensure_ascii=False))
    cumul = budget.ajouter(run_id, int(entree) + int(sortie))
    noter({"run_id": run_id, "evenement": "appel", "outil": outil, "modele": modele,
           "tokens_entree": entree, "tokens_sortie": sortie, "latence_ms": latence,
           "cumul_run": cumul}, csv_chemin)

    from . import approvals
    approvals.filtrer_reponse(reponse, run_id=run_id, approuver=approuver,
                              csv_chemin=csv_chemin)
    return reponse


# ---------------------------------------------------------------------------
# Le serveur
def creer_app(budget=None, amont=None, csv_chemin=None, pour_docker=False):
    """L'application FastAPI (importée ici seulement : les tests du cœur s'en passent).

    pour_docker=True : on ajoute un filtre qui refuse toute requête venue d'ailleurs que
    de la machine ou d'une adresse privée (les conteneurs Docker locaux). Le reste du
    réseau ne peut pas s'en servir, même si le proxy écoute sur toutes les interfaces."""
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse, StreamingResponse

    budget = budget or Budget(depart=tokens_par_run(csv_chemin))
    app = FastAPI(title="Vigie — proxy de mesure IA")

    if pour_docker:
        @app.middleware("http")
        async def _seulement_local(requete: Request, suite):
            client = requete.client.host if requete.client else ""
            if not _est_prive(client):
                return JSONResponse(status_code=403, content={"error": {
                    "message": "Proxy réservé à cette machine (adresse refusée).",
                    "type": "hors_machine"}})
            return await suite(requete)

    def _envoyer(chemin, corps):
        return envoyer_amont(chemin, corps, amont)

    @app.get("/sante")
    def sante():
        return {"etat": "ok", "plafond_par_run": budget.maximum}

    @app.get("/v1/models")
    def modeles():
        url = (amont or AMONT).rstrip("/") + "/models"
        with urllib.request.urlopen(url, timeout=30) as reponse:
            return JSONResponse(json.loads(reponse.read().decode("utf-8")))

    @app.post("/v1/chat/completions")
    async def chat(requete: Request):
        corps = await requete.json()
        entetes = dict(requete.headers)
        from starlette.concurrency import run_in_threadpool
        try:
            reponse = await run_in_threadpool(traiter, corps, entetes, budget, _envoyer,
                                              None, csv_chemin)
        except (urllib.error.URLError, OSError, ValueError) as erreur:
            return JSONResponse(status_code=502, content={"error": {
                "message": f"L'IA locale (Ollama) ne répond pas : {erreur}",
                "type": "ia_injoignable"}})
        if corps.get("stream"):
            return StreamingResponse(en_flux(reponse), media_type="text/event-stream")
        return JSONResponse(reponse)

    return app


MODULES = ("fastapi", "uvicorn")
DOSSIER_A_PART = os.path.join("~", ".local", "share", "vigie", "proxy-ia")


def preparer_a_part(executer=subprocess.run):
    """Pose fastapi et uvicorn dans un Python à part, rend le chemin de ce Python.

    Pourquoi à part : Ubuntu et Homebrew refusent « pip install --user »
    (externally-managed-environment). Aucun mot de passe à taper."""
    dossier = os.path.expanduser(DOSSIER_A_PART)
    python = os.path.join(dossier, "bin", "python")
    essai = [python, "-c", "import " + ", ".join(MODULES)]
    if os.path.exists(python) and executer(essai, capture_output=True).returncode == 0:
        return python
    print("Il manque deux petits modules (fastapi et uvicorn). Je les pose, une minute…",
          flush=True)
    for ligne in ([sys.executable, "-m", "venv", "--clear", dossier],
                  [python, "-m", "pip", "install", "--quiet",
                   "--disable-pip-version-check", *MODULES]):
        fait = executer(ligne, capture_output=True, text=True)
        if fait.returncode:
            detail = ((fait.stderr or "") + (fait.stdout or "")).strip()[-600:]
            raise ConfigRefusee("Les modules du proxy n'ont pas pu être posés. Vérifie "
                                "internet, puis relance.\nDétail technique : " + detail)
    return python


def relancer_a_part(arguments):
    """Relance la même commande avec le Python à part (celui-ci n'a pas les modules)."""
    if os.environ.get("VIGIE_PROXY_A_PART"):   # déjà relancé : ne jamais tourner en rond
        raise ConfigRefusee("Le proxy n'a pas démarré : ses modules restent introuvables.")
    python = preparer_a_part()
    racine = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    chemins = [racine] + [c for c in [os.environ.get("PYTHONPATH")] if c]
    os.execve(python, [python, "-m", "vigie", *arguments],
              dict(os.environ, VIGIE_PROXY_A_PART="1", PYTHONPATH=os.pathsep.join(chemins)))


def lancer(hote=HOTE, port=PORT, amont=None, ecoute_docker=False):
    """Lance le proxy. ecoute_docker=True : joignable par les conteneurs Docker de cette
    machine (pour Decepticon), fermé au reste du réseau (filtre dans creer_app)."""
    if ecoute_docker and hote == HOTE:
        hote = "0.0.0.0"   # écoute partout, mais le filtre ne laisse passer que le local
    verifier_config(hote, amont or AMONT, ecoute_docker=ecoute_docker)
    import fastapi  # noqa: F401 - absent : on le sait AVANT d'annoncer « prêt »
    import uvicorn
    affichage = "127.0.0.1" if not ecoute_docker else (adresse_pont_docker() or hote)
    print(f"Proxy de mesure prêt : http://{affichage}:{port}/v1  ->  IA : {amont or AMONT}")
    print(f"Plafond par run : {MAX_TOKENS_PAR_RUN:,} tokens. Journal : {CSV}".replace(",", " "))
    if ecoute_docker:
        print("Mode Docker : joignable par Decepticon (conteneurs de cette machine), "
              "fermé au reste du réseau.")
    print("Garde ce terminal ouvert : les demandes d'accord s'afficheront ici.")
    uvicorn.run(creer_app(amont=amont, pour_docker=ecoute_docker),
                host=hote, port=port, log_level="warning")


if __name__ == "__main__":
    lancer()
