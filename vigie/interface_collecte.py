"""L'onglet « Collecte manuelle » : coller les sorties d'outils, puis un seul rapport.

La mécanique (ranger, lire, faire le rapport) est dans collecte.py. Ici :
- le choix de la cible (ou une collecte déjà commencée) ;
- le formulaire d'un bloc : titre, outil (Vigie devine si on ne sait pas), texte collé,
  fichier choisi (lu par la page, rien n'est envoyé ailleurs) ou capture d'écran collée ;
- les blocs déjà collés, chacun avec « Ce que ça veut dire » en français ;
- le bouton « Générer le rapport ».
"""
import html
import os
import urllib.parse

from . import collecte, interface_bilan, lectures

CSS = """
.collecte-form label { display:block; font-weight:700; margin:10px 0 4px; }
.collecte-form input[type=text], .collecte-form textarea {
  display:block; width:100%; box-sizing:border-box; padding:9px 11px; font:inherit;
  font-weight:400; border:1px solid var(--trait); border-radius:8px; }
.collecte-form textarea { min-height:190px; font:13px/1.45 ui-monospace,Menlo,Consolas,monospace; }
.collecte-form small { display:block; font-weight:400; color:#5c6676; margin-top:3px; }
.collecte-form input[type=file] { margin-top:4px; font-weight:400; }
.apercu-image { display:none; margin:8px 0; }
.apercu-image img { max-width:100%; max-height:260px; border:1px solid var(--trait);
  border-radius:8px; }
.blocs { list-style:none; padding:0; margin:0; }
.bloc { border:1px solid var(--trait); border-radius:12px; padding:12px 16px; margin:12px 0; }
.bloc h3 { margin:0 0 2px; }
.bloc .quand { font-size:13px; color:#5c6676; margin:0 0 8px; }
.bloc .lecture { padding:10px 14px; border-radius:10px; background:#f4f6fa; margin:6px 0 10px;
  line-height:1.55; overflow-wrap:anywhere; }
.bloc .lecture p { margin:4px 0; }
.bloc .lecture p:first-child { font-weight:700; }
.bloc .lecture ul { margin:6px 0 2px; padding-left:20px; }
.bloc .risques { padding:10px 14px; border-radius:10px; border-left:4px solid #b3261e;
  background:#fbeceb; color:#5a1410; margin:0 0 10px; line-height:1.5; }
.bloc .risques-titre { font-weight:700; margin:0 0 4px; color:#8a1d16; }
.bloc .risques ul { margin:4px 0 0; padding-left:20px; }
.bloc img { max-width:100%; max-height:320px; border:1px solid var(--trait); border-radius:8px; }
.bloc details summary { cursor:pointer; font-weight:700; margin:6px 0; }
.bloc pre { white-space:pre-wrap; word-break:break-word; max-height:320px; overflow:auto;
  background:#f7f8fa; padding:8px 10px; border-radius:8px; font-size:12.5px; }
.bloc form { display:inline; }
.bloc .retirer { background:none; border:0; color:#b3261e; font:inherit; font-size:13px;
  cursor:pointer; text-decoration:underline; padding:0; }
.badge-lu { display:inline-block; font-size:11px; font-weight:800; padding:2px 7px;
  border-radius:6px; background:#e6f2ec; color:#2e7d4f; vertical-align:middle; }
.badge-simple { background:#fdf3e1; color:#9a5f00; }
.generer { border:2px solid #13294b; border-radius:12px; padding:14px 16px; margin:20px 0; }
.generer label { font-weight:400; display:flex; gap:8px; align-items:flex-start; margin:6px 0; }
.generer input[type=checkbox] { width:auto; margin-top:3px; }
.etapes { padding-left:20px; } .etapes li { margin:3px 0; }
"""

_MAX_BRUT = 30_000


def _page(titre, sous_titre, corps, message="", ok=""):
    contenu = interface_bilan._entete(titre, sous_titre).replace(
        "</style></head>", CSS + "</style></head>", 1)
    return contenu + interface_bilan._bandeau(message, ok) + corps + interface_bilan._PIED


def _choix_cible(cible=""):
    e = html.escape
    return f"""<form method="get" action="/collecte" class="collecte-form">
<label>La cible (le site ou le domaine que tu as analysé)
<input type="text" name="cible" value="{e(cible, quote=True)}" placeholder="pavillon-noir.tech"
 required></label>
<div class="boutons"><button type="submit">Commencer la collecte</button></div></form>"""


def page(dossier, message="", ok=""):
    """L'accueil de l'onglet : comment ça marche, la cible, les collectes en cours."""
    liste = collecte.cibles(dossier)
    en_cours = ""
    if liste:
        cartes = "".join(
            f"<li><a href='/collecte?cible={urllib.parse.quote(nom)}'>{html.escape(nom)}"
            f"<small>{n} bloc{'s' if n > 1 else ''} collé{'s' if n > 1 else ''}</small></a></li>"
            for nom, n in liste)
        en_cours = f"<h2>Reprendre une collecte</h2><ul class='cibles-liste'>{cartes}</ul>"
    corps = ("""<p>Tu as lancé un outil <b>en dehors de Vigie</b> (SpiderFoot, Nmap, ZAP,
Unlighthouse, ARTEX…) ? Colle ici ce qu'il a écrit. Vigie le range, le traduit en français,
et à la fin il fait <b>un seul rapport</b> avec tout.</p>
<ol class="etapes"><li>Choisis la cible.</li>
<li>Pour chaque outil : colle sa sortie (texte, JSON), choisis son fichier, ou colle une
capture d'écran. Donne-lui un titre.</li>
<li>Clique « Générer le rapport ».</li></ol>"""
             + "<h2>Nouvelle collecte</h2>" + _choix_cible() + en_cours)
    return _page("Collecte manuelle", "Colle les sorties de tes outils, Vigie fait le rapport",
                 corps, message, ok)


def _formulaire(cible):
    e = html.escape
    options = "".join(f"<option value='{e(n, quote=True)}'>" for n in collecte.outils_proposes())
    return f"""<h2>Ajouter un bloc</h2>
<form method="post" action="/collecte/ajouter" class="collecte-form" id="form-bloc">
<input type="hidden" name="cible" value="{e(cible, quote=True)}">
<label>Titre du bloc <small>Exemple : « Scan des portes du site », « Rapport ZAP du 30/11 ».</small>
<input type="text" name="titre" maxlength="120" placeholder="Résultat SpiderFoot"></label>
<label>Outil <small>Choisis dans la liste ou tape son nom. Laisse vide : Vigie devine.</small>
<input type="text" name="outil" list="outils-connus" maxlength="60"
 placeholder="Je ne sais pas : Vigie devine"></label>
<datalist id="outils-connus">{options}</datalist>
<label>La sortie de l'outil <small>Colle le texte ici (Ctrl+V). Une capture d'écran se colle
aussi ici.</small><textarea name="contenu" id="contenu-bloc"
 placeholder="Colle ici ce que l'outil a écrit…"></textarea></label>
<label>… ou choisis un fichier <small>Texte, JSON, XML, CSV, ou une image (PNG, JPEG).</small>
<input type="file" id="fichier-bloc"></label>
<input type="hidden" name="image" id="image-bloc">
<div class="apercu-image" id="apercu-bloc"><img alt="Capture collée"></div>
<div class="boutons"><button type="submit">Ajouter ce bloc</button></div>
</form>
<script>
(function () {{
  var form = document.getElementById("form-bloc"), zone = document.getElementById("contenu-bloc");
  var image = document.getElementById("image-bloc"), apercu = document.getElementById("apercu-bloc");
  function montrer(donnee) {{
    image.value = donnee; apercu.style.display = "block";
    apercu.querySelector("img").src = donnee;
  }}
  function lireImage(fichier) {{
    var l = new FileReader(); l.onload = function () {{ montrer(l.result); }};
    l.readAsDataURL(fichier);
  }}
  zone.addEventListener("paste", function (ev) {{
    var items = (ev.clipboardData || {{}}).items || [];
    for (var i = 0; i < items.length; i++) {{
      if (items[i].type.indexOf("image/") === 0) {{
        ev.preventDefault(); lireImage(items[i].getAsFile()); return;
      }}
    }}
  }});
  document.getElementById("fichier-bloc").addEventListener("change", function () {{
    var f = this.files[0]; if (!f) {{ return; }}
    if (f.type.indexOf("image/") === 0) {{ lireImage(f); return; }}
    var l = new FileReader(); l.onload = function () {{ zone.value = l.result; }};
    l.readAsText(f);
  }});
}})();
</script>"""


def _bloc(b, cible):
    e = html.escape
    q = b.get("quand") or ""
    quand = f"{q[8:10]}/{q[5:7]}/{q[:4]} à {q[11:16]}" if len(q) >= 16 else q
    lu = collecte.sait_lire(b.get("outil"))
    badge = ("<span class='badge-lu'>lu par Vigie</span>" if lu else
             "<span class='badge-lu badge-simple'>résumé simple</span>")
    if b.get("image_base64") and not (b.get("sortie") or "").strip():
        badge = "<span class='badge-lu badge-simple'>capture</span>"
    image = ""
    if b.get("image_base64") and (b.get("type_image") or "") in collecte.TYPES_IMAGE:
        image = (f"<p><img alt='{e(b.get('titre', ''), quote=True)}' "
                 f"src='data:{b['type_image']};base64,{b['image_base64']}'></p>")
    brut = ""
    sortie = b.get("sortie") or ""
    if sortie.strip():
        coupe = sortie[:_MAX_BRUT]
        suite = (f"\n… ({len(sortie) - _MAX_BRUT} caractères de plus, gardés pour le "
                 "rapport)") if len(sortie) > _MAX_BRUT else ""
        brut = (f"<details><summary>Détail technique (ce qui a été collé)</summary>"
                f"<pre>{e(coupe + suite)}</pre></details>")
    actif = (f"<p class='av-petit'>Outil actif lancé hors de Vigie : il ne compte pas comme "
             "une autorisation signée, et ne va jamais dans un diagnostic gratuit.</p>"
             if b.get("garde") == collecte.GARDE_ACTIF else "")
    return (f"<li class='bloc'><h3>{e(b.get('titre') or b.get('outil') or 'Bloc')} {badge}</h3>"
            f"<p class='quand'>{e(b.get('outil', ''))} · ajouté le {e(quand)} · "
            f"<form method='post' action='/collecte/retirer'>"
            f"<input type='hidden' name='cible' value='{e(cible, quote=True)}'>"
            f"<input type='hidden' name='id' value='{e(b['id'], quote=True)}'>"
            f"<button class='retirer' type='submit'>retirer ce bloc</button></form></p>"
            f"{lectures.en_html(collecte.resumer(b, cible))}{image}{actif}{brut}</li>")


def page_cible(dossier, cible, message="", ok=""):
    """La collecte d'une cible : le formulaire, les blocs, le bouton du rapport."""
    e = html.escape
    liste = collecte.blocs(dossier, cible)
    morceaux = []
    if liste:
        morceaux.append(f"<h2>Les blocs collés ({len(liste)})</h2><ul class='blocs'>"
                        + "".join(_bloc(b, cible) for b in liste) + "</ul>")
        morceaux.append(f"""<div class="generer"><h2>Générer le rapport</h2>
<p>Vigie réunit tous les blocs : les points vus par plusieurs outils n'apparaissent
qu'une fois (« vu par »), les plus graves d'abord, avec pour chacun « Ce qui peut se
passer » pour le dirigeant. Deux documents : technique et dirigeant (et leur PDF si
Chrome est installé).</p>
<form method="post" action="/collecte/rapport">
<input type="hidden" name="cible" value="{e(cible, quote=True)}">
<label><input type="checkbox" name="avec_vigie" value="1"> Ajouter aussi les outils que
Vigie a lancés lui-même sur cette cible (Lancer un outil, Combos)</label>
<div class="boutons"><button type="submit">Générer le rapport</button></div></form>
<p class="av-petit">Relis toujours le rapport avant de l'envoyer.</p></div>""")
    else:
        morceaux.append("<p>Aucun bloc pour l'instant. Colle la sortie de ton premier outil "
                        "ci-dessous.</p>")
    morceaux.append(_formulaire(cible))
    morceaux.append(f"<p><a href='/collecte'>Autre cible</a> · <a href='/bilan?cible="
                    f"{urllib.parse.quote(cible)}'>Bilan de cette cible</a></p>")
    return _page(f"Collecte : {cible}", f"{len(liste)} bloc{'s' if len(liste) > 1 else ''} "
                 f"collé{'s' if len(liste) > 1 else ''}", "".join(morceaux), message, ok)


def page_rapport(cible, fait):
    """Après « Générer le rapport » : les liens vers les documents écrits."""
    e = html.escape
    nom = fait["nom"]
    liens = [f"<li><a href='/rapport/{nom}' target='_blank'>Rapport technique</a> (pour toi "
             "et le prestataire)</li>",
             f"<li><a href='/rapport/{nom}/rapport-executif.html' target='_blank'>Rapport "
             "dirigeant</a> (pour le client)</li>"]
    for pdf in fait["pdf"]:
        quoi = "dirigeant" if "executif" in pdf else "technique"
        liens.append(f"<li><a href='/rapport/{nom}/{e(pdf)}' target='_blank'>PDF {quoi}</a></li>")
    raison = (f"<p class='av-petit'>Pas de PDF : {e(fait['pdf_raison'])}</p>"
              if fait.get("pdf_raison") else "")
    corps = (f"<p>Les documents sont dans le dossier « rapports/{e(nom)} ».</p>"
             f"<ul>{''.join(liens)}</ul>{raison}"
             f"<p><a href='/collecte?cible={urllib.parse.quote(cible)}'>Retour à la "
             "collecte</a> (tu peux ajouter des blocs et refaire le rapport)</p>")
    return _page(f"Rapport de {cible}", "Prêt à relire", corps,
                 ok="Rapport écrit. Relis-le avant de l'envoyer.")


def _champs(texte):
    c = urllib.parse.parse_qs(texte, keep_blank_values=True)
    return {k: (v[0] if v else "") for k, v in c.items()}


def lire_cible(requete):
    return (_champs(requete).get("cible") or "").strip()[:200]


def lire_ok(requete):
    """La phrase « bloc ajouté » repassée dans l'adresse après un ajout (texte seul)."""
    return (_champs(requete).get("ok") or "").strip()[:300]


def ajouter(dossier, corps):
    """Ajoute le bloc envoyé. Renvoie (cible, phrase). Lève collecte.CollecteImpossible."""
    c = _champs(corps)
    cible = (c.get("cible") or "").strip()[:200]
    bloc = collecte.ajouter(dossier, cible, c.get("outil", ""), c.get("titre", ""),
                            c.get("contenu", ""), c.get("image", ""))
    devine = "" if (c.get("outil") or "").strip() else f" (outil reconnu : {bloc['outil']})"
    return cible, f"Bloc « {bloc['titre']} » ajouté{devine}."


def retirer(dossier, corps):
    c = _champs(corps)
    titre = collecte.retirer(dossier, c.get("id", ""))
    return (c.get("cible") or "").strip()[:200], f"Bloc « {titre} » retiré."


def faire_rapport(dossier, corps, sortie):
    """Écrit le rapport. Renvoie (cible, fait)."""
    c = _champs(corps)
    cible = (c.get("cible") or "").strip()[:200]
    return cible, collecte.faire_rapport(dossier, cible, sortie,
                                         avec_vigie=c.get("avec_vigie") == "1")


# Les fichiers d'un rapport que l'interface peut servir (en plus de rapport.html).
FICHIERS_RAPPORT = {"rapport-executif.html": "text/html", "rapport.pdf": "application/pdf",
                    "rapport-executif.pdf": "application/pdf"}


def fichier_rapport(sortie, nom, fichier):
    """(octets ou texte, type) d'un fichier d'un rapport, ou None."""
    if fichier not in FICHIERS_RAPPORT:
        return None
    chemin = os.path.join(sortie, nom, fichier)
    if not os.path.isfile(chemin):
        return None
    if fichier.endswith(".pdf"):
        with open(chemin, "rb") as f:
            return f.read(), FICHIERS_RAPPORT[fichier]
    with open(chemin, encoding="utf-8") as f:
        return f.read(), FICHIERS_RAPPORT[fichier]
