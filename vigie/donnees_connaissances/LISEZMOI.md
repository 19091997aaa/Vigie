# Base de connaissances de Vigie

Petite base embarquée (< 200 Ko) : quand Vigie trouve un problème, elle y associe un
scénario clair et ses conséquences pour un dirigeant. Lue par `vigie/connaissances.py`,
utilisée par tous les rapports (diagnostic, rapport fusionné, bilan d'une cible) et par
« Ce qui peut se passer » sous chaque résultat d'outil.

- `scenarios.json` : les scénarios métier (récit, ce qui le rend possible, ce que ça coûte,
  signes, premiers réflexes, prévention), reliés aux constats de Vigie (`constats` = clés,
  `motifs` = expressions lues dans le titre), aux failles F01-F34 et aux cas réels.
  Ajouter un scénario = ajouter une entrée ; les tests vérifient les liens.
- `attack.json` : les techniques MITRE ATT&CK utiles à ces scénarios, en français.
  Les champs `nom_officiel`, `tactiques`, `url`, `qui`, `source`, `texte_officiel` et `meta`
  sont remplis par `chantier/attack.py` depuis les données officielles ; les champs `*_fr`
  sont écrits à la main.

Mentions :
© The MITRE Corporation. This work is reproduced and distributed with the permission of
The MITRE Corporation. MITRE ATT&CK® est une marque déposée de The MITRE Corporation.
Jeux de traces cités : splunk/attack_data, licence Apache 2.0.
