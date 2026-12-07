"""La page « Relier GHunt à un compte Google » (/ghunt), puis le lancement de GHunt.

Tout en français, sans aucune commande à taper (Anass, 01/12/2026). Deux étapes :
  1. relier GHunt, une seule fois, à un compte Google JETABLE, grâce à l'extension
     officielle « GHunt Companion » (mode écoute, ou texte copié-collé) ;
  2. lancer GHunt sur une adresse, avec l'accord écrit de la personne.
Les formulaires de connexion ne marchent que depuis l'ordinateur où tourne Vigie
(routes vérifiées dans interface.py), jamais depuis le téléphone.
"""
import html
import urllib.parse

from . import ghunt, rapport

CSS = """
.etapes { line-height: 1.6; }
.etapes li { margin: 0 0 10px; }
.etape-ghunt { padding: 14px 18px; border-radius: 10px; background: #f4f6fa; margin: 10px 0 16px;
  line-height: 1.55; }
.etape-ghunt h3 { margin: 0 0 6px; }
.attention { padding: 12px 16px; border-radius: 10px; border-left: 4px solid #9a5f00;
  background: #fcf0dc; margin: 8px 0 14px; line-height: 1.5; }
.etat-ok { padding: 12px 16px; border-radius: 10px; border-left: 4px solid #1e7a46;
  background: #e6f2ec; margin: 8px 0 14px; }
.etat-non { padding: 12px 16px; border-radius: 10px; border-left: 4px solid #b3261e;
  background: #fbeceb; margin: 8px 0 14px; }
.refus { padding: 13px 16px; border-radius: 10px; border-left: 4px solid #b3261e;
  background: #fbeceb; color: #5a1410; margin: 4px 0 14px; line-height: 1.5; }
textarea { width: 100%; min-height: 90px; box-sizing: border-box; font-size: 13px; }
.petit { font-size: 13px; color: #3c4656; }
.etape-ghunt form, .etat-ok form, .attention form { display: grid; gap: 10px; margin: 6px 0 10px; }
.etape-ghunt label { display: grid; gap: 6px; font-weight: 700; font-size: 14px; }
.etape-ghunt input[name=cible] { font: inherit; padding: 11px 13px; border: 1.5px solid #cfd6e1;
  border-radius: 10px; }
.etape-ghunt label.accord, label.accord { display: flex; gap: 8px; align-items: flex-start; font-weight: 400;
  font-size: 14px; margin: 8px 0; }
label.accord input { width: auto; margin-top: 3px; }
button { font: inherit; font-size: 15px; font-weight: 800; padding: 11px 16px; border: 0;
  border-radius: 10px; background: #14213d; color: #fff; cursor: pointer; justify-self: start; }
button:disabled { background: #9aa3b2; cursor: not-allowed; }
"""


def _etat():
    e = html.escape
    if not ghunt.commande():
        return ("<div class='etat-non'><b>GHunt n'est pas installé sur cet ordinateur.</b> "
                "Relance l'installeur de Vigie (le fichier « installer-… » à "
                "double-cliquer), puis reviens ici.</div>")
    if ghunt.ECOUTE.get("etat") == "attente":
        return ("<div class='attention'><b>Vigie attend l'extension…</b> Clique maintenant "
                "sur l'icône « GHunt Companion » dans la barre du navigateur, puis sur son "
                "bouton qui envoie la connexion à GHunt. Cette page se met à jour toute "
                "seule (10 minutes au plus).<form method='post' action='/ghunt/annuler'>"
                "<button type='submit'>Arrêter d'attendre</button></form></div>")
    if ghunt.connecte():
        compte = ghunt.compte_relie()
        qui = " ".join(x for x in (compte.get("nom", ""),
                                   f"({compte['email']})" if compte.get("email") else "")
                       if x)
        depuis = f", depuis le {compte['depuis']}" if compte.get("depuis") else ""
        return (f"<div class='etat-ok'><b>✓ GHunt est relié à un compte Google</b>"
                f"{(' : ' + e(qui)) if qui else ''}{e(depuis)}. Tu peux passer à l'étape 2."
                "<form method='post' action='/ghunt/delier' style='margin-top:8px'>"
                "<button type='submit'>Délier ce compte</button></form></div>")
    return ("<div class='etat-non'><b>✗ GHunt n'est pas encore relié à un compte Google.</b> "
            "Fais l'étape 1 ci-dessous, une seule fois.</div>")


def page(message="", ok="", adresse=""):
    e = html.escape
    bandeau = ""
    if message:
        bandeau = f"<div class='refus'><b>Ça n'a pas marché :</b><br>{e(message)}</div>"
    elif ok:
        bandeau = f"<div class='etat-ok'>{e(ok)}</div>"
    if ghunt.ECOUTE.get("etat") in ("fait", "rate") and not (message or ok):
        texte = ghunt.ECOUTE.get("message", "")
        bandeau = (f"<div class='etat-ok'>{e(texte)}</div>" if ghunt.ECOUTE["etat"] == "fait"
                   else f"<div class='refus'><b>Ça n'a pas marché :</b><br>{e(texte)}</div>")
        ghunt.ECOUTE.update(etat="", message="")
    rafraichir = ("<meta http-equiv='refresh' content='3'>"
                  if ghunt.ECOUTE.get("etat") == "attente" else "")
    relie = ghunt.connecte()
    lancer_desactive = "" if relie else " disabled"
    note_lancer = "" if relie else ("<p class='petit'>Le bouton s'active une fois l'étape 1 "
                                    "faite.</p>")
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">{rafraichir}
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vigie - GHunt</title><style>{rapport.CSS}{CSS}</style></head><body><main>
<div class="couv"><div class="enseigne">{rapport.LOGO}<div class="mot">Vigie<small>Sécurité</small></div></div>
<h1>GHunt : ce que Google montre d'une adresse</h1>
<div class="meta"><span>Photo, avis Google Maps, agenda public, services utilisés</span></div></div>
<div class="corps">{bandeau}
<p>GHunt regarde ce que <b>Google montre publiquement</b> sur une adresse e-mail rattachée à
un compte Google (souvent une adresse Gmail) : la photo de profil, les avis et photos
laissés sur Google Maps, un agenda public, les services Google utilisés. Il ne modifie rien
et ne prévient pas la personne.</p>
<p><b>Pour marcher, GHunt doit être relié une fois à un compte Google.</b> Google ne répond
qu'à quelqu'un de connecté.</p>
{_etat()}

<div class="etape-ghunt"><h3>Étape 1 : relier GHunt à un compte Google (une seule fois)</h3>
<div class="attention"><b>Utilise un compte Google jetable</b>, créé juste pour ça. Pas ton
compte personnel, pas celui d'un client. GHunt garde sur cet ordinateur une clé qui ouvre ce
compte. Vigie ne la recopie jamais (ni dans son dossier, ni à l'écran), mais un compte jetable
ne risque rien s'il se perd. Google peut aussi bloquer un compte qui pose beaucoup de
questions.</div>
<ol class="etapes">
<li><b>Crée un compte Google jetable</b> : <a href="{ghunt.LIEN_COMPTE}" target="_blank"
rel="noopener">accounts.google.com/signup</a>. Note son mot de passe dans ton gestionnaire.</li>
<li><b>Dans Firefox ou Chrome de cet ordinateur</b>, connecte-toi à ce compte jetable (par
exemple sur gmail.com).</li>
<li><b>Installe l'extension officielle « GHunt Companion »</b> dans ce même navigateur : les
liens vers Firefox et Chrome sont sur sa page officielle,
<a href="{ghunt.LIEN_EXTENSION}" target="_blank" rel="noopener">github.com/mxrch/ghunt_companion</a>
(ouvre la page, descends jusqu'aux liens d'installation, clique celui de ton navigateur).</li>
<li><b>Envoie la connexion à GHunt</b>, au choix :
<p><b>Façon A (la plus simple)</b> : clique ici sur « Attendre l'extension », puis, tout de
suite, sur l'icône GHunt Companion du navigateur et sur son bouton qui <i>synchronise</i> /
envoie la connexion à GHunt (« listening mode »).</p>
<form method="post" action="/ghunt/ecouter"><button type="submit">Attendre l'extension</button></form>
<p><b>Façon B</b> : dans l'extension, choisis de <i>copier</i> la connexion (un long texte de
lettres et de chiffres, c'est normal), puis colle-la ici et valide <b>tout de suite</b> (elle
n'est valable que quelques minutes).</p>
<form method="post" action="/ghunt/relier">
<textarea name="texte" autocomplete="off" spellcheck="false"
placeholder="Colle ici le texte copié depuis GHunt Companion"></textarea>
<button type="submit">Relier GHunt</button></form></li>
</ol>
<p class="petit">Ce texte ne sert qu'une fois : Vigie le donne à GHunt et ne le garde pas.</p>
</div>

<div class="etape-ghunt"><h3>Étape 2 : lancer GHunt sur une adresse</h3>
<form method="post" action="/outil/lancer">
<input type="hidden" name="nom" value="GHunt">
<label>Adresse e-mail à vérifier<input name="cible" required value="{e(adresse, quote=True)}"
placeholder="prenom.nom@gmail.com"></label>
<label class="accord"><input type="checkbox" name="accord" value="oui" required>
{e(ghunt.ACCORD)}</label>
<button type="submit"{lancer_desactive}>Lancer GHunt</button></form>{note_lancer}
<p class="petit">Chercher des informations sur quelqu'un sans son accord est interdit
(vie privée, RGPD). La case cochée est notée au journal de Vigie. GHunt n'est jamais lancé
dans le diagnostic gratuit à froid.</p>
</div>
<p><a href="/outils-un">Lancer un autre outil</a> · <a href="/">Accueil</a></p></div>
</main></body></html>"""


def _champ(corps, nom):
    return (urllib.parse.parse_qs(corps, keep_blank_values=True).get(nom, [""])[0] or "")


def relier(corps):
    """POST /ghunt/relier : le texte copié depuis l'extension."""
    try:
        return page(ok=ghunt.relier(_champ(corps, "texte")))
    except ghunt.Refus as erreur:
        return page(message=str(erreur))


def ecouter():
    try:
        ghunt.ecouter()
        return page()
    except ghunt.Refus as erreur:
        return page(message=str(erreur))


def annuler():
    ghunt.annuler_ecoute()
    return page(ok="Attente arrêtée. Rien n'a changé.")


def delier():
    return page(ok=ghunt.delier())
