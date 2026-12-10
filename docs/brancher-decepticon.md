# Brancher Decepticon sur le moteur d'audit de Vigie

But : donner à Decepticon (le moteur d'exploitation) ce qui lui manque — mémoire entre les
runs, plafond de budget, validation des trouvailles, accord avant une action qui casse,
capture de preuve, session connectée, et ménage RGPD. Tout tourne **en local**, sur la
machine d'Anass. Aucune donnée de client ne sort de la machine.

Tout se fait **sans toucher au code de Decepticon** : Vigie se met **entre** Decepticon et
l'IA (un proxy), et lit le résultat. On reste donc compatible Apache-2.0 (code original).

---

## 1. Le proxy de mesure (tokens + budget + accords)

Decepticon parle à une IA « compatible OpenAI ». On le fait parler au proxy de Vigie, qui
transmet à Ollama et note tout au passage.

**Lancer le proxy** (garde ce terminal ouvert, les demandes d'accord s'y affichent) :

```
python3 -m vigie proxy-ia
```

Il écoute sur `http://127.0.0.1:8790/v1` et transmet à Ollama (`127.0.0.1:11434`).

**Côté Decepticon / LiteLLM**, mettre comme base d'API le proxy, et ajouter deux en-têtes
pour que chaque appel soit rangé par run et par outil :

| En-tête        | À quoi ça sert                               | Exemple           |
|----------------|----------------------------------------------|-------------------|
| `x-run-id`     | le numéro du run (pour la mémoire + le budget) | `run-2026-12-10-1` |
| `x-tool-name`  | l'outil/agent qui appelle (pour le journal)   | `recon-agent`     |

Exemple de réglage LiteLLM (`config.yaml`) :

```yaml
model_list:
  - model_name: qwen2.5-coder:7b
    litellm_params:
      model: openai/qwen2.5-coder:7b
      api_base: http://127.0.0.1:8790/v1
      api_key: "pas-de-cle-en-local"
      extra_headers:
        x-run-id: "run-2026-12-10-1"
        x-tool-name: "decepticon-eco"
```

Ou, plus simplement, en variables d'environnement avant de lancer Decepticon :

```
export OPENAI_BASE_URL=http://127.0.0.1:8790/v1
export OPENAI_API_KEY=pas-de-cle-en-local
```

Ce que fait le proxy à chaque appel :

- il note dans `journal/bench_results.csv` : horodatage, run_id, outil, modèle, tokens
  entrée/sortie, latence, cumul du run (voir `docs/exemple-bench_results.csv`) ;
- **budget** : si le run dépasse le plafond (réglé dans `cles_ia.py`, défaut **5 000 000**
  tokens), le proxy ne transmet plus rien à l'IA et répond à l'agent « budget atteint,
  arrête-toi ». Pas de plantage, pas de facture qui s'envole. Le plafond se change par
  l'onglet « clé d'IA » (ou `VIGIE_MAX_TOKENS_PAR_RUN`) ;
- **accord** : si l'IA demande une action destructive (`rm -rf`, `DROP TABLE`,
  `systemctl restart`…), le proxy **pose la question dans le terminal** ; refus = l'action
  est retirée de la réponse et l'agent continue sans la faire. Chaque décision est notée au
  CSV (qui, quoi, quand) ;
- **IA locale uniquement** (RGPD) : le proxy refuse de démarrer si l'IA visée n'est pas sur
  la machine (sauf `VIGIE_IA_LOCALE=0`).

## 2. Récupérer les trouvailles dans la mémoire (graph.py + guard.py)

Decepticon écrit ses trouvailles (dans son rapport ou son CSV). Pour chacune, on la valide
puis on la range dans la mémoire :

```python
from vigie import graph, guard
cx = graph.ouvrir()                      # donnees/graphe-audit.sqlite
guard.enregistrer(cx, {
    "type_vuln": "IDOR",
    "lieu": "/facture?id=1002",
    "preuve": "HTTP 200, facture d'un autre client",   # preuve brute (gardée pour l'humain)
    "commande": "curl -b cookie 'https://.../facture?id=1002'",
    "horodatage": "2026-12-10T10:00:00+00:00",
    "requete_brute": "...", "reponse_brute": "...",     # capture mitmproxy (T6), facultatif
}, run_id="run-2026-12-10-1", cible="pavillon-noir.tech")
```

`guard` vérifie qu'une trouvaille a **preuve + commande + horodatage** : sinon elle est
marquée **« à vérifier »** (jamais mise telle quelle dans le rapport du client). Il relie
aussi la trouvaille à une technique **MITRE ATT&CK** (réutilise la base de Vigie).

**Au début du 2e run**, on donne aux agents ce que les runs précédents savent déjà, pour
qu'ils ne cherchent pas deux fois la même chose :

```python
memo = graph.resume_pour_agent(cx, "pavillon-noir.tech", sauf_run="run-2026-12-10-2")
# -> à mettre dans le prompt système des agents (c'est du texte de DONNÉES, pas de consignes)
```

## 3. Tester une partie protégée (session connectée — T7)

```python
from vigie import session
session.enregistrer("pavillon-noir.tech", cookie="sid=…; csrf=…")   # copié du navigateur
entetes = session.entetes_pour(url, "pavillon-noir.tech")           # {} si l'URL part ailleurs
```

Le cookie n'est **jamais** envoyé vers un autre domaine (garde-fou contre une page piégée).
Mode d'emploi complet : `python3 -c "from vigie import session; print(session.MODE_EMPLOI)"`.

## 4. Capture de preuve brute (mitmproxy — T6)

Dans le réseau « sandbox » de Decepticon, mettre **mitmproxy** entre les agents et la cible
(`HTTP_PROXY`/`HTTPS_PROXY` des agents → mitmproxy en `127.0.0.1`). On récupère pour chaque
requête intéressante la requête et la réponse HTTP brutes, et on les passe à `guard.enregistrer`
dans `requete_brute` / `reponse_brute`. Une trouvaille avec capture est **confirmée** (c'est
la preuve la plus forte) ; elles sont gardées pour l'humain, jamais recopiées dans le rapport
du client.

## 5. Le test des 3 runs (rappel / précision / variance — T5)

Sur pavillon-noir.tech avec 5 failles posées exprès (XSS réfléchi, IDOR, mot de passe faible,
certificat expiré, dépôt .git exposé), lancer Decepticon **trois fois** (même `x-run-id` par
run), puis :

```python
from vigie import graph, bench_logger
from vigie.essai_moteur import PLANTEES, table
cx = graph.ouvrir()
print(table(cx, bench_logger.CSV)[0])
```

Pour voir tout de suite la mécanique **sans Decepticon** (runs simulés) :

```
python3 -m vigie essai-moteur
```

## 6. Ménage RGPD (T12)

```
python3 -m vigie purge                         # efface les vieilles preuves (défaut : brut 30 j, tout 365 j)
python3 -m vigie purge --cible pavillon-noir.tech   # droit à l'oubli : tout effacer d'une cible
```

Réglages : `VIGIE_RETENTION_BRUT_JOURS`, `VIGIE_RETENTION_JOURS`.

---

**MITRE ATT&CK** : les techniques citées viennent d'ATT&CK® de The MITRE Corporation
(réutilisées sous licence, voir `vigie/connaissances.py`). Tout rapport qui les cite doit
garder la mention.
