"""L'onglet « Combos » : plusieurs outils enchaînés sur une cible, en un clic.

Les combos et leurs garde-fous sont dans combos.py. Ici : la page qui les présente, le
lancement en arrière-plan (un outil après l'autre) et la page de résultat, qui se met à
jour toute seule pendant que ça tourne.
"""
import html
import secrets
import threading
import urllib.parse

from . import avancement, bilan, combos, consensus, enchainement, interface_bilan, interface_outils, \
    installer_web, lancer_seul, manuel, mes_cibles, presence, rapport, verdict

LANCEMENTS = {}
VERROU = threading.Lock()

CSS = """
.combos { display:grid; grid-template-columns:repeat(auto-fill,minmax(300px,1fr)); gap:14px; }
.combo { border:1px solid var(--trait); border-radius:12px; padding:16px 18px; background:#fff; }
.combo h2 { margin:6px 0 4px; font-size:18px; text-transform:none; letter-spacing:0;
  color:#13294b; display:block; }
.combo h2::after, .combo h2::before { display:none; content:none; }
.combo form label { display:block; font-weight:700; }
.combo input[name=cible] { display:block; width:100%; box-sizing:border-box; padding:9px 10px;
  margin:4px 0 8px; border:1px solid var(--trait); border-radius:8px; font:inherit; font-weight:400; }
.combo button { padding:10px 16px; border-radius:9px; border:0; background:#13294b; color:#fff;
  font:inherit; font-weight:700; cursor:pointer; }
.combo .but { font-size:14px; color:#3c4656; margin:6px 0 10px; line-height:1.45; }
.combo .note { font-size:13px; color:#5c6676; margin:8px 0; }
.combo ol { margin:4px 0 10px 20px; padding:0; font-size:14px; }
.combo label.accord { display:flex; font-weight:400; gap:8px; align-items:flex-start; font-size:13px; margin:8px 0; }
.combo .accord input { width:auto; margin-top:3px; }
.genre { display:inline-block; font-size:11px; font-weight:800; letter-spacing:.04em;
  padding:2px 8px; border-radius:6px; }
.g-passif { background:#e6f2ec; color:#2e7d4f; }
.g-personne { background:#fcf0dc; color:#9a5f00; }
.g-actif { background:#fbeceb; color:#8a1d16; }
.m-installe { font-size:11px; font-weight:800; padding:1px 6px; border-radius:6px;
  background:#2e7d4f; color:#fff; margin-left:6px; }
.m-absent { font-size:11px; font-weight:800; padding:1px 6px; border-radius:6px;
  background:#eceef1; color:#5c6676; margin-left:6px; }
.etapes { list-style:none; padding:0; margin:8px 0 16px; }
.etapes li { padding:8px 12px; border:1px solid var(--trait); border-radius:10px; margin:6px 0; }
.etapes .fait { border-color:#9fcfb3; background:#f2f9f5; }
.etapes .rate { border-color:#e6b9b5; background:#fdf4f3; }
.etapes .en_cours { border-color:#1c4e8a; background:#eef3fa; }
.etapes .saute { color:#5c6676; background:#f6f7f9; }
.etapes small { display:block; color:#3c4656; margin-top:3px; }
.trouvailles td { padding:4px 10px 4px 0; vertical-align:top; font-size:14px; }
.trouvailles .qui { color:#5c6676; font-size:12.5px; }
.outil-detail { border-top:1px solid var(--trait); padding:10px 0; }
.combo fieldset.modes { border:1px solid var(--trait); border-radius:8px; padding:6px 10px; margin:4px 0 10px; }
.combo fieldset.modes legend { font-weight:700; font-size:13px; padding:0 4px; }
.combo label.mode { display:flex; font-weight:400; gap:8px; align-items:flex-start; font-size:13px; margin:6px 0; }
.combo .mode input { width:auto; margin-top:3px; }
"""

_SYMBOLE = {"attente": "○", "en_cours": "✱", "fait": "✓", "rate": "✗", "saute": "–"}


def _champs(corps):
    return urllib.parse.parse_qs(corps, keep_blank_values=True)


def _badge(nom, etats):
    """Le badge d'un outil du combo. Les contrôles écrits dans Vigie (Vigie e-mails, Have
    I Been Pwned) n'ont rien à installer : « fourni avec Vigie ». Ce qui manque encore
    (clé HIBP payante, IA de Robin) est dit à côté, pas en « pas installé »."""
    from . import darkweb, fuites
    internes = {o["nom"] for o in lancer_seul.INTERNES}
    if nom in internes and nom not in darkweb.NOMS:
        texte = "<span class='m-installe'>fourni avec Vigie</span>"
        if nom == "Have I Been Pwned (adresse)" and not fuites.resume()["presente"]:
            texte += "<span class='m-absent'>sans clé payante : pas vérifié</span>"
        return texte
    if not etats.get(nom):
        texte = "<span class='m-absent'>pas installé</span>"
        if installer_web.proposable(nom):
            texte += installer_web.bouton(nom, "/combos")
        return texte
    texte = "<span class='m-installe'>installé</span>"
    if nom == darkweb.NOM_ROBIN and not darkweb.modele_ollama():
        texte += "<span class='m-absent'>il manque son IA (Ollama)</span>"
    return texte


def _carte(combo, etats):
    e = html.escape
    def badge(nom):
        return _badge(nom, etats)

    precisions = {"instagram": " <i>(seulement si le pseudo peut être un compte Instagram ; "
                               "jamais lancé tout seul)</i>",
                  combos.SECOURS: " <i>(en secours : seulement si Consensus n'est pas "
                                  "installé, plante ou ne trouve rien, ou si tu coches sa "
                                  "case)</i>"}
    outils = "".join(
        f"<li>{e(nom)}{precisions.get(quoi, '')}"
        + ("" if quoi == "instagram" else badge(nom)) + "</li>"
        for nom, quoi in combo["etapes"])
    outils += "".join(
        f"<li>{e(nom)} <i>(à part, en même temps, sur sa propre page)</i>"
        + _badge(nom, etats) + "</li>"
        for nom, *_ in combo.get("a_part", ()))
    exemple = {"domaine": "pavillon-noir.tech", "pseudo": "un pseudo",
               "email": "contact@exemple.fr",
               "domaine_ou_email": "pavillon-noir.tech ou contact@pavillon-noir.tech"}[
        combo["cible"]]
    accord = ""
    phrase = combos.accord_de(combo)
    if combo.get("adresse"):
        accord = ("<label>Adresse e-mail à vérifier <i>(facultatif)</i>"
                  "<input name='adresse' placeholder='contact@pavillon-noir.tech'></label>"
                  "<p class='note'>Avec une adresse, Vigie cherche aussi ses comptes "
                  "(Blackbird) et ses fuites de données (Have I Been Pwned). Seulement avec "
                  "l'accord écrit de la personne, ou ta propre adresse.</p>")
    if phrase:
        accord += (f"<label class='accord'><input type='checkbox' name='accord' value='oui'>"
                   f"<span>{e(phrase)}</span></label>")
    if combo.get("darkweb"):
        accord += _bloc_darkweb()
    for nom in combo.get("forcer", ()):
        accord += (f"<label class='accord'><input type='checkbox' name='forcer' "
                   f"value='{e(nom, quote=True)}'><span>Lancer aussi {e(nom)}, même si "
                   "Consensus a déjà trouvé des comptes (plus long).</span></label>")
    if any(nom.startswith("Have I Been Pwned (adresse)") for nom, _ in combo["etapes"]):
        accord += _bloc_cle_hibp()
    modes = combos.MODES.get(combo.get("modes"), {})
    if modes:
        accord = _bloc_modes(modes) + accord
    note = f"<p class='note'>{e(combo['note'])}</p>" if combo.get("note") else ""
    manque = ""
    if combo.get("manquants"):
        manque = ("<p class='note'>Absent du catalogue : "
                  + e(", ".join(combo["manquants"])) + ".</p>")
    return f"""<div class="combo" id="combo-{combo['id']}">
<span class="genre g-{combo['genre']}">{e(combos.GENRES[combo['genre']])}</span>
<h2>{e(combo['titre'])}</h2><p class="but">{e(combo['but'])}</p>
<b>Les outils, dans l'ordre :</b><ol>{outils}</ol>{note}{manque}
<form method="post" action="/combo/lancer">
<input type="hidden" name="combo" value="{combo['id']}">
<label>Cible<input name="cible" placeholder="{e(exemple, quote=True)}"></label>{accord}
<button type="submit">Lancer ce combo</button></form></div>"""


def _bloc_modes(modes):
    """Le choix du mode (rapide / complet), le premier coché par défaut."""
    e = html.escape
    choix = "".join(
        f"<label class='mode'><input type='radio' name='mode' value='{e(cle, quote=True)}'"
        + (" checked" if i == 0 else "") + f"><span><b>{e(m['titre'])}</b> : "
        f"{e(m['phrase'])}</span></label>"
        for i, (cle, m) in enumerate(modes.items()))
    return f"<fieldset class='modes'><legend>Mode</legend>{choix}</fieldset>"


def _bloc_darkweb():
    """L'option dark web du combo « Fuites de données » : décochée par défaut."""
    from . import darkweb
    tor = darkweb.tor_disponible()
    etat = ("Tor est lancé sur cet ordinateur." if tor else
            "Tor n'est pas lancé sur cet ordinateur : sans lui, Robin et Darkdump ne partent "
            "pas (le reste du combo tourne). L'installeur de Vigie le pose sur Linux.")
    return ("<details class='note'><summary><b>Option avancée : recherche dark web (avec "
            "Tor)</b></summary><p>Robin (avec une IA sur cet ordinateur) et Darkdump "
            "cherchent si la cible est citée sur le dark web. Seulement sur <b>tes propres "
            "cibles</b> ou avec la case d'<b>accord écrit</b> cochée. Jamais dans le "
            "diagnostic gratuit. Vigie ne garde aucune donnée volée : le genre de page et le "
            f"nombre d'indices seulement.</p><p>{html.escape(etat)}</p>"
            "<label class='accord'><input type='checkbox' name='darkweb' value='oui'>"
            f"<span>{html.escape(darkweb.PHRASE)}</span></label></details>")


def _bloc_cle_hibp():
    """La clé Have I Been Pwned (facultative) : saisie une fois, gardée sur la machine."""
    from . import fuites
    etat = fuites.resume()
    if etat["presente"]:
        texte = (f"Clé Have I Been Pwned enregistrée (finit par « {html.escape(etat['fin'])} »)."
                 " Les fuites des adresses sont vérifiées.")
    else:
        texte = ("Pas de clé Have I Been Pwned : les fuites d'une adresse ne seront pas "
                 "vérifiées (le reste tourne). La clé est payante, sur "
                 "haveibeenpwned.com/API/Key.")
    return ("<details class='note'><summary>Clé Have I Been Pwned (facultatif)</summary>"
            f"<p>{texte}</p></details>")


def formulaire_cle_hibp():
    """Le formulaire de la clé (hors de la carte : un seul formulaire par carte)."""
    from . import fuites
    etat = fuites.resume()
    effacer = ("<button type='submit' name='effacer' value='oui'>Retirer la clé</button>"
               if etat["presente"] else "")
    return f"""<div class="combo" id="cle-hibp"><h2>Clé Have I Been Pwned (facultatif)</h2>
<p class="but">Pour savoir si une adresse e-mail est dans une fuite de données, Have I Been
Pwned demande une clé API (sur haveibeenpwned.com/API/Key : pas de clé gratuite pour une vraie
adresse, la plus petite formule coûte environ 4 € par mois). Sans clé, les
combos tournent quand même ; seule cette vérification est notée « pas vérifiée ». La
vérification du <b>domaine</b> (le site a-t-il été piraté ?) n'a pas besoin de clé.</p>
<p class="note">{'Clé enregistrée (finit par « ' + html.escape(etat['fin']) + ' »).'
                 if etat['presente'] else 'Aucune clé enregistrée.'}
La clé reste sur cet ordinateur (jamais sur GitHub, jamais réaffichée).</p>
<form method="post" action="/combos/cle-hibp">
<label>Ta clé<input name="cle" type="password" autocomplete="off"></label>
<button type="submit">Garder la clé</button> {effacer}</form></div>"""


def enregistrer_cle_hibp(corps):
    """Garde (ou retire) la clé HIBP. Renvoie la page des combos avec un message."""
    from . import fuites
    c = _champs(corps)
    if (c.get("effacer", [""])[0] or "") == "oui":
        fuites.effacer()
        return page(info="Clé Have I Been Pwned retirée.")
    try:
        fuites.enregistrer(c.get("cle", [""])[0])
    except fuites.Refus as erreur:
        return page(str(erreur))
    return page(info="Clé Have I Been Pwned gardée : les fuites des adresses seront "
                     "vérifiées au prochain combo.")


def page(message="", info=""):
    bandeau = ""
    if message:
        bandeau = ("<div class='refus'><b>Pourquoi ça ne part pas :</b><br>"
                   f"{html.escape(message)}</div>")
    if info:
        bandeau += f"<div class='reussi'><p>{html.escape(info)}</p></div>"
    etats = presence.etat()
    cartes = "".join(_carte(c, etats) for c in combos.resume_combos())
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vigie - Combos</title><style>{rapport.CSS}{interface_outils.CSS}{CSS}{installer_web.CSS}</style></head><body><main>
<div class="couv"><div class="enseigne">{rapport.LOGO}<div class="mot">Vigie<small>Sécurité</small></div></div>
<h1>Combos d'outils</h1><div class="meta"><span>Plusieurs outils, une cible, un clic</span></div></div>
<div class="corps">{bandeau}
<p>Un combo lance plusieurs outils <b>l'un après l'autre</b> sur la même cible, sans
fenêtre (ça ménage la mémoire), puis <b>regroupe</b> ce qu'ils ont trouvé, sans doublons,
en disant quel outil a vu quoi. Un outil pas installé est simplement signalé.</p>
<p>Les combos <b>actifs</b> ne partent que sur <b>tes propres cibles</b> (à déclarer dans
<a href="/manuel">Outils manuels</a>). Les combos sur une <b>personne</b> demandent son
accord écrit. Aucun outil offensif n'est jamais lancé par un combo.</p>
<div class="combos">{cartes}{formulaire_cle_hibp()}</div>
<p><a href="/outils-un">Lancer un seul outil</a> · <a href="/">Accueil</a></p></div>
</main></body></html>"""


def fusionner(combo, cible, lances, rapports="rapports"):
    """Pour un combo « rapport » : le bilan commun des lancements de CE combo (sans
    doublons, recoupé, bilan.regrouper) et le rapport habituel écrit tout seul.
    Renvoie (regroupé, nom du rapport ou "")."""
    if not combo.get("rapport") or not lances:
        return None, ""
    cle = bilan.cle_cible(cible)
    regroupe = bilan.regrouper(lances, cle)
    try:
        nom = bilan.faire_rapport(regroupe, cle, rapports)
    except Exception:          # le bilan reste affiché même si l'écriture rate
        nom = ""
    return regroupe, nom


def lancer(corps, dossier_cibles=None, journal="journal", resultats=None,
           rapports="rapports"):
    """Vérifie puis lance un combo en arrière-plan. Renvoie l'identifiant de suivi.
    Lève combos.Refus (raison en français) si le combo ne peut pas partir."""
    c = _champs(corps)
    ident_combo = (c.get("combo", [""])[0] or "").strip()[:40]
    cible = (c.get("cible", [""])[0] or "").strip()[:200]
    accord = (c.get("accord", [""])[0] or "") == "oui"
    adresse = (c.get("adresse", [""])[0] or "").strip()[:200]
    darkweb = (c.get("darkweb", [""])[0] or "") == "oui"
    mode = (c.get("mode", [""])[0] or "").strip()[:20]
    forcer = [n for n in c.get("forcer", []) if n]

    def propre(nom, cible_outil):
        return interface_outils.verifier_propre_cible(nom, cible_outil, dossier_cibles)

    plan = combos.preparer(ident_combo, cible, accord=accord, propre=propre,
                           adresse=adresse, darkweb=darkweb, forcer=forcer,
                           mode=mode)
    combo = plan["combo"]
    if darkweb and combo.get("darkweb"):
        # Chaque demande de recherche dark web est notée, partie ou non.
        manuel._journal(journal, {
            "combo": combo["titre"], "cible": plan["cible"], "dark_web": "demandé",
            "confirmation": darkweb_phrase(),
            "outils": [{"outil": e["outil"], "garde": e.get("garde", ""),
                        "saute": e["saute"], "raison": e["raison"]}
                       for e in plan["etapes"] if e.get("darkweb")],
            "depuis": "Combos"})
    if accord and combos.accord_de(combo):
        note = {"combo": combo["titre"], "cible": plan["cible"],
                "accord": combos.accord_de(combo), "depuis": "Combos"}
        if plan.get("adresse"):
            note["adresse"] = plan["adresse"]
        manuel._journal(journal, note)
    ident = secrets.token_urlsafe(9)
    etapes = [{"outil": e["outil"], "cible": e["cible"],
               "etat": "saute" if e["saute"] else "attente", "raison": e["raison"],
               "explication": [], "resultat": "", "brut": "", "reussi": False,
               "commande": "", "lance_par_vigie": False, "saute": e["saute"],
               "a_part": e.get("a_part", False), "page": "", "entree": "",
               "secours": e.get("secours", False)}
              for e in plan["etapes"]]
    with VERROU:
        LANCEMENTS[ident] = {"etat": "en_cours", "combo": combo, "cible": plan["cible"],
                             "etapes": etapes, "suivi": None, "regroupe": None,
                             "mode": plan.get("mode", "")}

    def travail():
        sorties = []
        lances = []            # au format des lancements gardés (bilan.enregistrer)
        precedentes = {}       # sorties des outils réussis, pour les étapes enchaînées
        comptes = {}           # compte rendu de chaque outil lancé (Consensus : secours)
        fils = [_demarrer_a_part(ident, etape, prevu, combo, journal, resultats)
                for etape, prevu in zip(etapes, plan["etapes"]) if prevu.get("a_part")]
        for etape, prevu in zip(etapes, plan["etapes"]):
            if prevu.get("a_part"):
                continue
            if prevu["saute"]:
                sorties.append({"outil": etape["outil"], "saute": True})
                continue
            nom = etape["outil"]
            garde = prevu.get("garde") or ("propre cible" if prevu["propre"] else "passif")
            en_plus = {}
            if prevu.get("reglage"):
                # Mode rapide / complet, ou Nuclei « secrets » : ligne et temps ajustés.
                en_plus["reglage"] = prevu["reglage"]
                if enchainement.delai(nom, prevu["reglage"]):
                    en_plus["delai"] = enchainement.delai(nom, prevu["reglage"])
            if prevu.get("secours"):
                # Sherlock / Maigret : seulement si Consensus manque, plante ou ne trouve
                # rien, ou si la case « lancer aussi … » est cochée (07/12/2026).
                part, phrase = consensus.decision_secours(nom, comptes.get("Consensus"),
                                                          prevu.get("force"))
                if not part:
                    with VERROU:
                        etape.update(etat="saute", raison=phrase, saute=True)
                    sorties.append({"outil": nom, "saute": True})
                    continue
                with VERROU:
                    etape["entree"] = phrase
            if prevu.get("chaine"):
                # Étape enchaînée : elle reçoit ce que les précédentes ont trouvé.
                try:
                    entree = enchainement.entree(prevu["chaine"], nom, plan["cible"],
                                                 precedentes, propre,
                                                 mode=plan.get("mode")
                                                 or enchainement.MODE_PAR_DEFAUT)
                except Exception as erreur:     # on repart de la cible du combo
                    entree = {"cibles": [], "ports": [], "ecartes": [], "saute": "",
                              "phrase": f"Entrée non calculée ({erreur}) : testé sur "
                                        f"{plan['cible']} seulement."}
                if prevu["chaine"] == "sous_domaines":
                    precedentes["_hotes"] = entree["cibles"] or [plan["cible"]]
                with VERROU:
                    etape["entree"] = entree["phrase"]
                if entree["saute"]:
                    with VERROU:
                        etape.update(etat="saute", raison=entree["saute"], saute=True)
                    sorties.append({"outil": nom, "saute": True})
                    continue
                if entree["cibles"]:
                    en_plus["cibles"] = entree["cibles"]
                if entree["ports"]:
                    en_plus["ports"] = entree["ports"]
            suivi = avancement.Suivi(habituel=avancement.habituel(journal, nom))
            with VERROU:
                etape["etat"] = "en_cours"
                LANCEMENTS[ident]["suivi"] = suivi
            if prevu["propre"]:
                note = {"outil": nom, "cible": etape["cible"], "resultat": "lancé",
                        "autorisation": ("accord écrit (case cochée)"
                                         if prevu.get("garde") == "accord écrit" else
                                         "propre cible (" + mes_cibles.ATTESTATION + ")"),
                        "depuis": "Combos : " + combo["titre"]}
                if en_plus.get("cibles"):
                    note["cibles"] = en_plus["cibles"]
                if en_plus.get("reglage"):
                    note["reglage"] = en_plus["reglage"]
                manuel._journal(journal, note)
            try:
                compte = lancer_seul.lancer(nom, etape["cible"], propre_ok=prevu["propre"],
                                            suivi=suivi, **en_plus)
                comptes[nom] = compte
                bon = combos.reussi(compte)
                if compte.get("lance"):
                    bilan.enregistrer(resultats, nom, etape["cible"], compte.get("sortie"),
                                      compte.get("erreurs"), "Combo : " + combo["titre"],
                                      garde,
                                      compte.get("commande", ""), bon)
                brut = compte.get("sortie") or ""
                if compte.get("erreurs") and compte["erreurs"] not in brut:
                    brut += "\n" + compte["erreurs"]
                maj = {"etat": "fait" if bon else "rate", "reussi": bon,
                       "lance_par_vigie": True,
                       "explication": compte.get("explication", []),
                       "resultat": compte.get("traduction") if bon else "",
                       "brut": brut.strip(), "commande": compte.get("commande", "")}
                if bon and not compte.get("depasse"):
                    avancement.noter(journal, compte["outil"], compte.get("secondes"))
                # Pour l'étape suivante : un outil qui a tourné sans erreur compte, même
                # s'il n'a rien écrit (Naabu n'écrit rien quand aucune porte n'est ouverte).
                if bon or (compte.get("lance") and not compte.get("code")
                           and not compte.get("panne") and not compte.get("depasse")):
                    precedentes[nom.lower()] = compte.get("sortie") or ""
                    lances.append({"outil": compte.get("outil") or nom,
                                   "cible": etape["cible"], "sortie": compte.get("sortie"),
                                   "garde": garde})
                sorties.append({"outil": nom, "reussi": bon, "lance_par_vigie": True,
                                "sortie": compte.get("sortie") or "",
                                "cible": etape["cible"],
                                "absent": bool(compte.get("absent"))})
            except Exception as erreur:   # un outil qui plante n'arrête pas le combo
                maj = {"etat": "rate", "lance_par_vigie": True, "explication": [str(erreur)]}
                sorties.append({"outil": nom, "reussi": False, "lance_par_vigie": True,
                                "sortie": ""})
            with VERROU:
                etape.update(maj)
                LANCEMENTS[ident]["suivi"] = None
        # Les outils lancés à part : on attend la fin de leur temps maximum (ils sont
        # coupés à ce moment-là en gardant ce qu'ils ont trouvé), avec une marge.
        for etape, (fil, delai) in zip([x for x in etapes if x["a_part"]], fils):
            if fil is None:
                continue
            with VERROU:
                if etape["etat"] == "en_cours":
                    etape["attente"] = True
            fil.join(delai + 180)
            with VERROU:
                compte = etape.pop("compte", None)
                if fil.is_alive():
                    etape.update(etat="rate", lance_par_vigie=True, explication=[
                        f"{etape['outil']} n'a pas fini à temps : il est laissé de côté "
                        "dans ce rapport. Son résultat arrivera sur sa propre page."])
            if compte is None:
                sorties.append({"outil": etape["outil"], "reussi": False,
                                "lance_par_vigie": True, "sortie": ""})
                continue
            bon = etape["reussi"]
            sorties.append({"outil": etape["outil"], "reussi": bon,
                            "lance_par_vigie": True, "sortie": compte.get("sortie") or ""})
            if bon:
                lances.append({"outil": compte.get("outil") or etape["outil"],
                               "cible": etape["cible"], "sortie": compte.get("sortie"),
                               "garde": "propre cible" if etape.get("propre")
                               else "passif"})
        regroupe = combos.regrouper(combo, plan["cible"], sorties)
        try:
            conclusion = verdict.conclure(combo, plan["cible"], sorties)
        except Exception:      # la conclusion ne doit jamais casser la page du combo
            conclusion = None
        with VERROU:
            LANCEMENTS[ident]["etat"] = "fusion" if combo.get("rapport") else "fini"
            LANCEMENTS[ident]["regroupe"] = regroupe
            LANCEMENTS[ident]["conclusion"] = conclusion
        fusion, nom_rapport = fusionner(combo, plan["cible"], lances, rapports)
        with VERROU:
            LANCEMENTS[ident].update(etat="fini", fusion=fusion, rapport=nom_rapport)

    threading.Thread(target=travail, daemon=True).start()
    return ident


def darkweb_phrase():
    from . import darkweb
    return darkweb.PHRASE


def _demarrer_a_part(ident, etape, prevu, combo, journal, resultats):
    """Lance un outil « à part » (SpiderFoot) : en même temps que les autres, sur sa
    propre page de suivi (/outil/resultat/<id>), coupé à son temps maximum.
    Renvoie (fil d'exécution, temps maximum) ou (None, 0) s'il n'a pas pu partir."""
    nom, variante = etape["outil"], prevu.get("variante")
    lecteur = lancer_seul._lecteur(nom)
    version = getattr(lecteur, "VARIANTES", {}).get(variante, {})
    titre = version.get("titre", nom)
    delai = version.get("delai") or lancer_seul.fiche_claire(nom).get("delai") \
        or lancer_seul.DELAI
    etape["propre"] = prevu["propre"]
    if prevu["propre"]:
        manuel._journal(journal, {
            "outil": titre, "cible": etape["cible"], "resultat": "lancé",
            "autorisation": "propre cible (" + mes_cibles.ATTESTATION + ")",
            "depuis": "Combos : " + combo["titre"]})

    def fin(compte):
        with VERROU:
            if compte is None:
                etape.update(etat="rate", lance_par_vigie=True,
                             explication=[f"{titre} a planté (voir sa page)."])
                return
            bon = combos.reussi(compte)
            brut = compte.get("sortie") or ""
            if compte.get("erreurs") and compte["erreurs"] not in brut:
                brut += "\n" + compte["erreurs"]
            etape.update(etat="fait" if bon else "rate", reussi=bon, lance_par_vigie=True,
                         partiel=bool(compte.get("depasse")),
                         explication=compte.get("explication", []),
                         resultat=compte.get("traduction") if bon else "",
                         brut=brut.strip(), commande=compte.get("commande", ""),
                         compte=compte)

    try:
        page_id, fil = interface_outils.demarrer(
            nom, etape["cible"], etape["cible"], prevu["propre"], journal, resultats,
            "Combo : " + combo["titre"], variante=variante, titre=titre, fin=fin)
    except Exception as erreur:            # n'empêche pas les autres outils
        with VERROU:
            etape.update(etat="rate", lance_par_vigie=True, explication=[str(erreur)])
        return None, 0
    with VERROU:
        etape.update(etat="en_cours", page=page_id, titre=titre, delai=delai)
    return fil, delai


def _fusion(regroupe, nom_rapport, cible):
    """Le bilan fusionné d'un combo « rapport » : phrases, trouvailles par genre (même
    tableau que « Bilan d'une cible »), et le lien vers le rapport écrit."""
    e = html.escape
    morceaux = ["<h2>Rapport fusionné</h2><div class='reussi'>"
                + "".join(f"<p>{e(p)}</p>" for p in regroupe["phrases"]) + "</div>"]
    if nom_rapport:
        morceaux.append(f"<p class='lien-rapport'><a href='/rapport/{e(nom_rapport, quote=True)}'>"
                        "Ouvrir le rapport (technique + dirigeant)</a> · relis-le avant de "
                        "l'envoyer.</p>")
    else:
        morceaux.append("<p class='av-petit'>Le rapport n'a pas pu être écrit : fais-le "
                        "depuis « Bilan d'une cible ».</p>")
    for genre in bilan.ORDRE_GENRES:
        liste = regroupe["genres"].get(genre)
        if liste:
            morceaux.append(f"<h2>{e(bilan.GENRES[genre])} ({len(liste)})</h2>"
                            + interface_bilan._tableau(liste))
    q = urllib.parse.quote(bilan.cle_cible(cible))
    morceaux.append(f"<p class='av-petit'>Tous les lancements sur cette cible (même "
                    f"anciens) : <a href='/bilan?cible={q}'>Bilan d'une cible</a>.</p>")
    return "".join(morceaux)


def _ligne_etape(etape, suivi):
    e = html.escape
    texte = f"{_SYMBOLE[etape['etat']]} <b>{e(etape['outil'])}</b> sur {e(etape['cible'])}"
    detail = {"attente": ("En attente : seulement si Consensus n'est pas installé, plante "
                          "ou ne trouve rien (ou si tu as coché sa case)."
                          if etape.get("secours") else "En attente."), "fait": "Terminé.",
              "rate": "N'a pas donné de résultat (voir plus bas).",
              "saute": "Sauté : " + etape.get("raison", "")}.get(etape["etat"], "")
    if etape.get("a_part"):
        temps = lancer_seul.duree(etape.get("delai")) or "son temps maximum"
        texte = (f"{_SYMBOLE[etape['etat']]} <b>{e(etape.get('titre') or etape['outil'])}"
                 f"</b> sur {e(etape['cible'])} <i>(à part)</i>")
        if etape["etat"] == "en_cours":
            detail = (f"Tourne en même temps que les autres. Coupé au bout de {temps} s'il "
                      "n'a pas fini, en gardant ce qu'il a trouvé.")
            if etape.get("attente"):
                detail = "Les autres outils ont fini : Vigie attend SpiderFoot. " + detail
        elif etape["etat"] == "fait" and etape.get("partiel"):
            detail = f"Coupé au bout de {temps} : ce qu'il avait trouvé est gardé."
        if etape.get("page"):
            texte += (f" · <a href='/outil/resultat/{e(etape['page'], quote=True)}' "
                      "target='_blank'>voir sa page à part</a>")
    elif etape["etat"] == "en_cours" and suivi is not None:
        av = suivi.etat()
        detail = f"En cours ({av['ecoule']}). {av['phrase']} {av['activite']}"
    if etape.get("entree") and etape["etat"] != "saute":
        detail = etape["entree"] + " " + detail
    return f"<li class='{etape['etat']}'>{texte}<small>{e(detail)}</small></li>"


def page_resultat(ident):
    with VERROU:
        etat = LANCEMENTS.get(ident)
        if etat is None:
            return None
        etat = dict(etat, etapes=[dict(x) for x in etat["etapes"]])
    e = html.escape
    combo = etat["combo"]
    en_cours = etat["etat"] in ("en_cours", "fusion")
    rafraichir = "<meta http-equiv='refresh' content='3'>" if en_cours else ""
    faits = sum(1 for x in etat["etapes"] if x["etat"] in ("fait", "rate", "saute"))
    titre = (f"En cours : {faits} outil{'s' if faits > 1 else ''} sur "
             f"{len(etat['etapes'])} fini{'s' if faits > 1 else ''}" if en_cours
             else "Terminé")
    morceaux = []
    if etat["etat"] == "fusion":
        titre = "Tous les outils ont fini : Vigie fusionne leurs résultats"
    modes = combos.MODES.get(combo.get("modes"), {})
    mode = (f"<span>Mode : {e(modes[etat['mode']]['titre'])}</span>"
            if etat.get("mode") in modes else "")
    if en_cours:
        morceaux.append("<p>Les outils tournent l'un après l'autre. Cette page se met à "
                        "jour toute seule. La conclusion s'affichera ici à la fin.</p>")
    elif etat.get("conclusion"):
        # La réponse unique d'abord (demande d'Anass, 30/11/2026) ; le détail en dessous.
        morceaux.append("<h2>La conclusion</h2>" + verdict.en_html(etat["conclusion"]))
        morceaux.append("<h2>Le détail</h2>")
    morceaux.append("<ul class='etapes'>" + "".join(
        _ligne_etape(x, etat.get("suivi")) for x in etat["etapes"]) + "</ul>")
    fusion = etat.get("fusion")
    regroupe = None if fusion else etat.get("regroupe")
    if fusion:
        morceaux.append(_fusion(fusion, etat.get("rapport", ""), etat["cible"]))
    elif combo.get("rapport") and not en_cours:
        morceaux.append("<div class='refus'>Aucun outil n'a donné de résultat : rien à "
                        "fusionner. Regarde plus bas ce qui s'est passé pour chacun.</div>")
    if regroupe:
        morceaux.append("<h2>Ce que les outils ont trouvé ensemble</h2><div class='reussi'>"
                        + "".join(f"<p>{e(p)}</p>" for p in regroupe["bilan"]) + "</div>")
        for bloc in regroupe["blocs"]:
            lignes = "".join(
                f"<tr><td>{e(chose)}</td><td class='qui'>vu par {e(', '.join(qui))}</td></tr>"
                for chose, qui in bloc["lignes"])
            reste = (f"<p class='av-petit'>… et {bloc['reste']} autres (détail de chaque "
                     "outil plus bas).</p>" if bloc["reste"] else "")
            morceaux.append(f"<h2>{e(bloc['titre'])}</h2>"
                            f"<table class='trouvailles'>{lignes}</table>{reste}")
    if not en_cours:
        morceaux.append("<h2>Outil par outil</h2>")
        for x in etat["etapes"]:
            if x["etat"] == "saute":
                continue
            bloc = [f"<div class='outil-detail'><h3>{e(x['outil'])}</h3>"]
            if x.get("entree"):
                bloc.append(f"<p class='av-petit'>{e(x['entree'])}</p>")
            if x.get("explication"):
                classe = "reussi" if x.get("reussi") else "explication"
                bloc.append(f"<div class='{classe}'>"
                            + "".join(f"<p>{e(p)}</p>" for p in x["explication"]) + "</div>")
            if x.get("resultat"):
                from . import lectures
                bloc.append(lectures.en_html(x["resultat"]))
            if x.get("brut") or x.get("commande"):
                detail = (f"Commande : {x['commande']}\n\n" if x.get("commande") else "") \
                    + (x.get("brut") or "")
                bloc.append("<details class='brut'><summary>Détail technique (sortie brute, "
                            f"en anglais)</summary><pre>{e(detail)}</pre></details>")
            morceaux.append("".join(bloc) + "</div>")
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">{rafraichir}
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vigie - {e(combo['titre'])}</title><style>{rapport.CSS}{interface_outils.CSS}{CSS}{interface_bilan.CSS}{verdict.CSS}</style></head><body><main>
<div class="couv"><div class="enseigne">{rapport.LOGO}<div class="mot">Vigie<small>Sécurité</small></div></div>
<h1>{e(combo['titre'])} sur {e(etat['cible'])}</h1><div class="meta"><span>{e(titre)}</span>{mode}</div></div>
<div class="corps">{''.join(morceaux)}
<p><a href="/combos">Lancer un autre combo</a> · <a href="/">Accueil</a></p></div></main></body></html>"""
