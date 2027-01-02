"""La page « Ai-je fuité ? » (/ai-je-fuite) : mot de passe et adresse, réponse en français.

Depuis l'ordinateur de Vigie seulement (interface.py) : en mode réseau local, un mot de passe
tapé sur le téléphone passerait en clair sur le Wi-Fi.
"""
import html
import urllib.parse

from . import ai_je_fuite, fuites, rapport

CSS = """
.corps form { display:grid; gap:12px; margin:8px 0 14px; }
.corps label { display:grid; gap:6px; font-weight:700; font-size:14px; }
.corps input { font:inherit; padding:12px 14px; border:1.5px solid #cfd6e1; border-radius:10px; }
.corps label.choix { display:flex; gap:10px; align-items:flex-start; font-weight:400; }
.corps label.choix input { margin-top:4px; }
.corps button { font:inherit; font-weight:800; padding:13px 18px; border:0; border-radius:10px;
  background:#14213d; color:#fff; cursor:pointer; }
.petit { font-size:13.5px; color:#3c4656; line-height:1.5; }
.rep { padding:14px 18px; border-radius:10px; border-left:4px solid #1e7a46; background:#e6f2ec;
  margin:8px 0 16px; line-height:1.55; }
.rep.mal { border-color:#b3261e; background:#fbeceb; }
.rep.doute { border-color:#9a5f00; background:#fcf0dc; }
.rep b.gros { font-size:18px; }
"""


def _rep(genre, titre, suite):
    return f"<div class='rep {genre}' role='status'><b class='gros'>{titre}</b><br>{suite}</div>"


def _pas_verifie(erreur):
    titre = "À corriger" if isinstance(erreur, ai_je_fuite.Refus) else "Pas pu vérifier"
    return _rep("doute", titre, html.escape(str(erreur)))


def page(rep_mdp="", rep_adresse="", adresse=""):
    source = (ai_je_fuite.SOURCE_HIBP + " (ta clé)" if fuites.cle()
              else ai_je_fuite.SOURCE_XON + " (gratuit, sans clé)")
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vigie - Ai-je fuité ?</title><style>{rapport.CSS}{CSS}</style></head><body><main>
<div class="couv"><div class="enseigne">{rapport.LOGO}<div class="mot">Vigie<small>Sécurité</small></div></div>
<h1>Ai-je fuité ?</h1>
<div class="meta"><span>Ton mot de passe ou ton adresse dans une fuite connue</span></div></div>
<div class="corps">
<h2>Mon mot de passe</h2>{rep_mdp}
<form method="post" action="/ai-je-fuite/mot-de-passe" autocomplete="off">
<label>Mot de passe à vérifier
<input name="secret" type="password" required maxlength="500" autocomplete="off"></label>
<button type="submit">Vérifier ce mot de passe</button></form>
<p class="petit">Ton mot de passe ne sort pas de cet ordinateur et Vigie ne le garde pas. Seuls
5 caractères de son empreinte (un code calculé à partir de lui) partent chez Have I Been Pwned :
impossible de retrouver ton mot de passe avec ça.</p>
<h2>Mon adresse e-mail</h2>{rep_adresse}
<form method="post" action="/ai-je-fuite/adresse">
<label>Ton adresse e-mail
<input name="adresse" type="email" required maxlength="200" value="{html.escape(adresse, quote=True)}"
placeholder="prenom@gmail.com" autocapitalize="none"></label>
<label class="choix"><input type="checkbox" name="accord" value="oui" required>
<span>C'est ma propre adresse.</span></label>
<button type="submit">Vérifier mon adresse</button></form>
<p class="petit">Source : {html.escape(source)}. L'adresse lui est envoyée pour la recherche.
Pour l'adresse d'un client, avec son accord écrit : combo
<a href="/combos">« Fuites de données »</a>.</p>
</div></main></body></html>"""


def _champ(corps, nom):
    return urllib.parse.parse_qs(corps, keep_blank_values=True).get(nom, [""])[0]


def verifier_mot_de_passe(corps):
    try:
        fois = ai_je_fuite.mot_de_passe(_champ(corps, "secret"))
    except (ai_je_fuite.Refus, ai_je_fuite.PasVerifie) as erreur:
        return page(rep_mdp=_pas_verifie(erreur))
    if fois:
        nombre = f"{fois:,}".replace(",", " ")
        return page(rep_mdp=_rep(
            "mal", "Oui, ce mot de passe a fuité.",
            f"Il apparaît {nombre} fois dans les fuites connues. Les pirates l'essaient en "
            "premier. <b>Change-le partout où tu l'utilises</b>, avec un mot de passe différent "
            "pour chaque site."))
    return page(rep_mdp=_rep(
        "", "Non, pas vu dans les fuites connues.",
        "Ça ne prouve pas qu'il est solide : garde-le long, et différent pour chaque site."))


def verifier_adresse(corps):
    saisie = _champ(corps, "adresse")[:200]
    try:
        r = ai_je_fuite.adresse(saisie, accord=_champ(corps, "accord") == "oui")
    except (ai_je_fuite.Refus, ai_je_fuite.PasVerifie) as erreur:
        return page(rep_adresse=_pas_verifie(erreur), adresse=saisie)
    e, liste = html.escape, r["fuites"]
    if not liste:
        return page(rep_adresse=_rep(
            "", "Non, pas vue dans les fuites connues.",
            f"Vérifié chez {e(r['source'])}. Une fuite récente peut ne pas encore y être."),
            adresse=saisie)
    puces = "".join(
        f"<li><b>{e(f['nom'])}</b>{' (' + e(f['date'][:4]) + ')' if f.get('date') else ''}"
        f"{' : ' + e(', '.join(f['donnees'])) if f['donnees'] else ''}</li>" for f in liste)
    conseil = ("<b>Des mots de passe ou des données sensibles sont partis.</b> Change le mot de "
               "passe de ces sites, et partout où tu as mis le même."
               if any(f["mots_de_passe"] for f in liste)
               else "Méfie-toi des faux messages qui citent ces sites.")
    s = "s" if len(liste) > 1 else ""
    return page(rep_adresse=_rep(
        "mal", f"Oui, ton adresse est dans {len(liste)} fuite{s} connue{s}.",
        f"{conseil} Active aussi la double vérification.<ul>{puces}</ul>"
        f"Source : {e(r['source'])}."), adresse=saisie)
