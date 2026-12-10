"""Combo « Fuites de données » (07/12/2026) : HIBP, theHarvester, et l'option dark web
(Robin, Darkdump) gardée par la case dark web + propre cible ou accord écrit + Tor."""
import json
import os
import tempfile
import time
import unittest
from unittest import mock

from vigie import combos, darkweb, diag_gratuit, interface_combos, lancer_seul, lectures, \
    registre, verdict
from vigie.modeles import CRITIQUE, INFO

COMBO = combos.PAR_ID["fuites"]
DOMAINE = "pavillon-noir.tech"
ADRESSE = "contact@pavillon-noir.tech"
DARKWEB = ("Robin (dark web)", "Darkdump (dark web)")


def pas_a_moi(nom, cible):
    if lancer_seul.info(nom)["autorisation_requise"]:
        raise lancer_seul.Refus("pas une de tes cibles")
    return False


def a_moi(nom, cible):
    return bool(lancer_seul.info(nom)["autorisation_requise"])


def outils(plan, saute=None):
    return [e["outil"] for e in plan["etapes"] if saute is None or e["saute"] == saute]


class Definition(unittest.TestCase):
    def test_ordre_et_genre(self):
        self.assertEqual(COMBO["titre"], "Fuites de données")
        self.assertEqual(COMBO["genre"], "passif")
        self.assertEqual([n for n, _ in COMBO["etapes"]],
                         ["Have I Been Pwned", "Have I Been Pwned (adresse)", "theHarvester",
                          "Robin (dark web)", "Darkdump (dark web)"])
        self.assertIn("fuites", verdict.QUESTIONS)

    def test_jamais_dans_le_diagnostic_gratuit(self):
        noms = {n.lower() for n in diag_gratuit.noms_famille()}
        self.assertNotIn("darkdump", noms)
        self.assertTrue(diag_gratuit.OUTILS["Robin"]["ecarte"])
        for nom in DARKWEB:
            self.assertIsNone(registre.charger and next(
                (o for o in registre.charger() if o["nom"] == nom), None))

    def test_jamais_lances_tels_quels(self):
        # Les outils du catalogue (Robin, Darkdump) : refusés dans « Lancer un outil ».
        for nom in ("Robin", "Darkdump"):
            self.assertFalse(lancer_seul.lancable_ici(nom))
            with self.assertRaises(lancer_seul.Refus):
                lancer_seul.preparer(nom, DOMAINE, propre_ok=True)
        # Les contrôles de Vigie : seulement avec une autorisation (propre cible / accord).
        for nom in DARKWEB:
            with self.assertRaises(lancer_seul.Refus):
                lancer_seul.preparer(nom, DOMAINE)
            self.assertEqual(lancer_seul.preparer(nom, ADRESSE, propre_ok=True)["cible"],
                             ADRESSE)


class GardeFous(unittest.TestCase):
    def test_passif_par_defaut_sur_un_domaine(self):
        plan = combos.preparer("fuites", "https://Pavillon-Noir.tech/", tor=lambda: True)
        self.assertEqual(plan["cible"], DOMAINE)
        self.assertEqual(outils(plan), ["Have I Been Pwned", "theHarvester"])

    def test_adresse_sans_accord_pas_cherchee_dans_les_fuites(self):
        plan = combos.preparer("fuites", ADRESSE, tor=lambda: True)
        cibles = {e["outil"]: e["cible"] for e in plan["etapes"]}
        self.assertEqual(cibles["Have I Been Pwned"], DOMAINE)
        self.assertEqual(cibles["theHarvester"], DOMAINE)
        self.assertEqual(outils(plan, saute=True), ["Have I Been Pwned (adresse)"])
        with_accord = combos.preparer("fuites", ADRESSE, accord=True, tor=lambda: True)
        self.assertEqual(outils(with_accord, saute=True), [])

    def test_dark_web_jamais_sans_la_case(self):
        plan = combos.preparer("fuites", DOMAINE, accord=True, propre=a_moi,
                               tor=lambda: True)
        self.assertFalse(set(DARKWEB) & set(outils(plan)))

    def test_dark_web_ni_propre_ni_accord_saute(self):
        plan = combos.preparer("fuites", DOMAINE, darkweb=True, propre=pas_a_moi,
                               tor=lambda: True)
        sautes = [e for e in plan["etapes"] if e["outil"] in DARKWEB]
        self.assertEqual(len(sautes), 2)
        self.assertTrue(all(e["saute"] for e in sautes))
        self.assertIn("accord écrit", sautes[0]["raison"])
        # Le défaut (aucune vérification possible) ne vaut PAS « propre cible ».
        plan = combos.preparer("fuites", DOMAINE, darkweb=True, tor=lambda: True)
        self.assertTrue(all(e["saute"] for e in plan["etapes"] if e["outil"] in DARKWEB))

    def test_dark_web_propre_cible(self):
        plan = combos.preparer("fuites", ADRESSE, darkweb=True, propre=a_moi,
                               tor=lambda: True)
        etapes = {e["outil"]: e for e in plan["etapes"]}
        for nom in DARKWEB:
            self.assertFalse(etapes[nom]["saute"])
            self.assertTrue(etapes[nom]["propre"])
            self.assertEqual(etapes[nom]["garde"], "propre cible")
            self.assertEqual(etapes[nom]["cible"], ADRESSE)

    def test_dark_web_avec_accord_ecrit(self):
        plan = combos.preparer("fuites", DOMAINE, accord=True, darkweb=True,
                               propre=pas_a_moi, tor=lambda: True)
        etapes = {e["outil"]: e for e in plan["etapes"]}
        for nom in DARKWEB:
            self.assertFalse(etapes[nom]["saute"])
            self.assertEqual(etapes[nom]["garde"], "accord écrit")

    def test_dark_web_sans_tor_saute(self):
        plan = combos.preparer("fuites", DOMAINE, darkweb=True, propre=a_moi,
                               tor=lambda: False)
        for e in plan["etapes"]:
            if e["outil"] in DARKWEB:
                self.assertTrue(e["saute"])
                self.assertIn("Tor", e["raison"])
        self.assertIn("Have I Been Pwned", outils(plan, saute=False))


class Masquage(unittest.TestCase):
    def test_aucune_donnee_volee_gardee(self):
        texte = ("dump: jean@victime.fr password: Secret123 5f4dcc3b5aa765d61d8327deb882cf99 "
                 "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.onion/x "
                 + ADRESSE)
        propre = darkweb.masquer(texte, ADRESSE)
        for interdit in ("jean@victime.fr", "Secret123", "5f4dcc3b", "abcdefghijklmnop"):
            self.assertNotIn(interdit, propre)
        self.assertIn(ADRESSE, propre)

    def test_darkdump_garde_le_nombre_pas_la_valeur(self):
        brut = {"results": [{
            "title": "pavillon-noir.tech combolist", "url": "http://x.onion",
            "description": "leak of pavillon-noir.tech", "severity": "CRITICAL",
            "category": "leak-index",
            "artefacts": {"emails": ["a@b.fr", "c@d.fr"],
                          "hashes": [{"type": "md5", "value": "0" * 32}],
                          "password_hints": ["hunter2"]}}]}
        mentions = darkweb.lire_darkdump(brut, DOMAINE)
        self.assertEqual(mentions[0]["indices"], 4)
        self.assertEqual(mentions[0]["gravite"], "grave")
        self.assertEqual(mentions[0]["genre"], "index de fuites")
        self.assertTrue(mentions[0]["cite_la_cible"])
        texte = json.dumps(mentions)
        for interdit in ("a@b.fr", "hunter2", "0" * 32, "onion"):
            self.assertNotIn(interdit, texte)

    def test_darkdump_lance_sur_ahmia_par_tor_et_efface_le_brut(self):
        vus = {}

        def faux(commande, **options):
            vus["commande"] = commande
            fichier = commande[commande.index("-o") + 1]
            vus["fichier"] = fichier
            with open(fichier, "w", encoding="utf-8") as f:
                json.dump({"results": [{"title": "x", "category": "forum",
                                        "severity": "HIGH", "artefacts": {}}]}, f)
            return mock.Mock(stdout="", stderr="", returncode=0)
        with mock.patch.object(darkweb, "tor_disponible", return_value=True):
            r = darkweb.darkdump(DOMAINE, commande="/bin/darkdump", executer=faux)
        c = vus["commande"]
        self.assertIn("--breach", c)
        self.assertEqual(c[c.index("-e") + 1], "ahmia")     # moteur filtré seulement
        self.assertIn("-p", c)                              # par Tor
        self.assertNotIn("--breach-deep", c)                # jamais les pages ouvertes
        self.assertFalse(os.path.exists(vus["fichier"]))    # brut effacé
        self.assertEqual(r["mentions"][0]["genre"], "forum")

    def test_darkdump_sans_tor(self):
        with mock.patch.object(darkweb, "tor_disponible", return_value=False):
            r = darkweb.darkdump(DOMAINE, commande="/bin/darkdump",
                                 executer=lambda *a, **k: self.fail("lancé sans Tor"))
        self.assertIn("Tor", r["erreur"])

    def test_robin_sans_ia(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "vigie-venv", "bin"))
            open(os.path.join(d, "pipeline.py"), "w").close()
            open(os.path.join(d, "vigie-venv", "bin", "python"), "w").close()
            with mock.patch.dict(os.environ, {"VIGIE_ROBIN": d}), \
                    mock.patch.object(darkweb, "tor_disponible", return_value=True), \
                    mock.patch.object(darkweb, "modele_ollama", return_value=""):
                r = darkweb.robin(DOMAINE, executer=lambda *a, **k: self.fail("lancé"))
        self.assertIn("Ollama", r["erreur"])

    def test_robin_resume_masque(self):
        sortie = json.dumps({"statut": "ok", "resultats": 12,
                             "resume": "Fuite: admin@pavillon-noir.tech pass: azerty123",
                             "sources": [{"titre": "Forum leak pavillon-noir.tech"}]})
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "vigie-venv", "bin"))
            open(os.path.join(d, "pipeline.py"), "w").close()
            open(os.path.join(d, "vigie-venv", "bin", "python"), "w").close()
            with mock.patch.dict(os.environ, {"VIGIE_ROBIN": d}), \
                    mock.patch.object(darkweb, "tor_disponible", return_value=True), \
                    mock.patch.object(darkweb, "modele_ollama", return_value="llama3.1"):
                r = darkweb.robin(DOMAINE, executer=lambda *a, **k: mock.Mock(
                    stdout="journal\n" + sortie, stderr=""))
        self.assertNotIn("azerty123", r["resume"])
        self.assertNotIn("admin@", r["resume"])
        self.assertEqual(len(r["mentions"]), 1)


# Sorties d'exemple (comme les écrivent python3 -m vigie fuites / darkweb).
HIBP_DOMAINE = json.dumps({"outil": "Have I Been Pwned", "genre": "domaine", "cible": DOMAINE,
                           "fuites": [{"nom": "PavillonShop", "date": "2021-03-02",
                                       "donnees": ["adresses e-mail", "mots de passe"],
                                       "mots_de_passe": True, "comptes": 1200}]})
HIBP_ADRESSE = json.dumps({"outil": "Have I Been Pwned (adresse)", "genre": "adresse",
                           "cible": ADRESSE, "fuites": [
                               {"nom": "Canva", "date": "2019-05-24",
                                "donnees": ["adresses e-mail", "mots de passe"],
                                "mots_de_passe": True}]})
DARKDUMP = json.dumps({"outil": "Darkdump (dark web)", "source": darkweb.SOURCE,
                       "cible": ADRESSE, "mentions": [
                           {"titre": "Canva breach full dump", "genre": "index de fuites",
                            "gravite": "grave", "indices": 3, "cite_la_cible": True},
                           {"titre": "pavillon-noir.tech combolist 2025",
                            "genre": "site de copie de texte (paste)", "gravite": "grave",
                            "indices": 2, "cite_la_cible": True}]})
ROBIN = json.dumps({"outil": "Robin (dark web)", "source": darkweb.SOURCE, "cible": ADRESSE,
                    "mentions": [{"titre": "pavillon-noir.tech combolist 2025",
                                  "genre": "page trouvée par l'IA", "gravite": "",
                                  "indices": 0, "cite_la_cible": True}],
                    "resume": "Une liste circule."})


def _ok(nom, sortie, cible=ADRESSE):
    return {"outil": nom, "reussi": True, "lance_par_vigie": True, "sortie": sortie,
            "cible": cible}


SORTIES = [_ok("Have I Been Pwned", HIBP_DOMAINE, DOMAINE),
           _ok("Have I Been Pwned (adresse)", HIBP_ADRESSE),
           _ok("Robin (dark web)", ROBIN), _ok("Darkdump (dark web)", DARKDUMP)]


class Regroupement(unittest.TestCase):
    def test_une_ligne_par_fuite_avec_sa_source(self):
        fuites = combos.fuites_sans_doublon(SORTIES)
        par_nom = {f["nom"]: f for f in fuites}
        # Canva : vu par HIBP (surface) ET Darkdump (dark web) = une seule ligne.
        self.assertEqual(par_nom["Canva"]["sources"],
                         {combos.SOURCE_SURFACE, combos.SOURCE_DARKWEB})
        # La même page du dark web vue par Robin et Darkdump = une seule ligne.
        dw = [f for f in fuites if f["genre"] == "dark web"]
        self.assertEqual(len(dw), 1)
        self.assertEqual(dw[0]["outils"], {"Robin (dark web)", "Darkdump (dark web)"})
        self.assertEqual(len(fuites), 3)

    def test_bilan_affiche_les_sources(self):
        r = combos.regrouper(COMBO, ADRESSE, SORTIES)
        lignes = [chose for b in r["blocs"] for chose, _ in b["lignes"]]
        self.assertEqual(len(lignes), 3)
        self.assertTrue(any("Source : surface web et dark web (Robin/Darkdump)" in l
                            for l in lignes))
        self.assertTrue(any(l.endswith("Source : surface web") for l in lignes))
        self.assertTrue(any(l.endswith("Source : dark web (Robin/Darkdump)") for l in lignes))
        self.assertIn("3 fuites différentes", " ".join(r["bilan"]))


class Lectures(unittest.TestCase):
    def test_darkweb_en_francais(self):
        l1, l2, puces, cles = lectures.LECTURES["darkdump (dark web)"](DARKDUMP, ADRESSE)
        self.assertIn("2 pages du dark web", l1)
        self.assertIn("Source : dark web (Robin/Darkdump)", l2)
        self.assertEqual(cles[0][0], "fuite_darkweb")
        self.assertTrue(any("jamais recopiés" in p for p in puces))

    def test_darkweb_rien_ou_panne(self):
        rien = json.dumps({"outil": "Darkdump (dark web)", "source": darkweb.SOURCE,
                           "cible": DOMAINE, "mentions": [
                               {"titre": "autre chose", "cite_la_cible": False}]})
        l1, _, _, cles = lectures.LECTURES["darkdump (dark web)"](rien, DOMAINE)
        self.assertIn("aucune page", l1)
        self.assertEqual(cles, [])
        panne = json.dumps({"outil": "Robin (dark web)", "source": darkweb.SOURCE,
                            "cible": DOMAINE, "erreur": darkweb.SANS_TOR})
        l1, _, puces, _ = lectures.LECTURES["robin (dark web)"](panne, DOMAINE)
        self.assertIn("pas pu", l1)
        self.assertIn("pas pu vérifier", puces[0])

    def test_hibp_dit_sa_source(self):
        _, _, puces, _ = lectures.LECTURES["have i been pwned"](HIBP_DOMAINE, DOMAINE)
        self.assertIn("Source : surface web (Have I Been Pwned).", puces)


class Conclusion(unittest.TestCase):
    def test_une_seule_reponse_avec_les_sources(self):
        c = verdict.conclure(COMBO, ADRESSE, SORTIES)
        self.assertEqual(c["question"], "Vos données ont-elles fuité ?")
        self.assertEqual(c["niveau"], "urgent")     # mots de passe de l'adresse
        titres = {p["cle"]: p["titre"] for p in c["problemes"]}
        self.assertIn("Source : surface web", titres["fuite_site"])
        self.assertIn("Source : surface web et dark web", titres["fuite_adresse"])
        self.assertIn("Darkdump (dark web)", [o for p in c["problemes"]
                                               if p["cle"] == "fuite_adresse"
                                               for o in p["outils"]])
        # Le dark web ne compte que la page qui n'est pas déjà une fuite connue.
        self.assertIn("1 page du dark web", titres["fuite_darkweb"])
        self.assertIn("Source : dark web (Robin/Darkdump)", titres["fuite_darkweb"])
        self.assertTrue(c["actions"])

    def test_dark_web_deja_connu_pas_compte_deux_fois(self):
        seul = json.dumps({"outil": "Darkdump (dark web)", "source": darkweb.SOURCE,
                           "cible": ADRESSE, "mentions": [
                               {"titre": "Canva breach full dump", "genre": "forum",
                                "gravite": "grave", "indices": 1, "cite_la_cible": True}]})
        c = verdict.conclure(COMBO, ADRESSE, [_ok("Have I Been Pwned (adresse)",
                                                  HIBP_ADRESSE),
                                              _ok("Darkdump (dark web)", seul)])
        cles = [p["cle"] for p in c["problemes"]]
        self.assertNotIn("fuite_darkweb", cles)
        self.assertIn("fuite_adresse", cles)

    def test_rien_trouve(self):
        vide = json.dumps({"outil": "Have I Been Pwned", "genre": "domaine",
                           "cible": DOMAINE, "fuites": []})
        c = verdict.conclure(COMBO, DOMAINE, [_ok("Have I Been Pwned", vide, DOMAINE)])
        self.assertEqual(c["niveau"], "bon")
        self.assertTrue(c["verdict"].startswith("Non"))

    def test_mention_douteuse_reste_a_surveiller(self):
        douteux = json.dumps({"outil": "Robin (dark web)", "source": darkweb.SOURCE,
                              "cible": DOMAINE, "mentions": [
                                  {"titre": "liste", "gravite": "", "cite_la_cible": True}]})
        c = verdict.conclure(COMBO, DOMAINE, [_ok("Robin (dark web)", douteux, DOMAINE)])
        self.assertEqual(c["problemes"][0]["niveau"], INFO)
        self.assertNotEqual(c["problemes"][0]["niveau"], CRITIQUE)


class Interface(unittest.TestCase):
    def test_carte_avec_option_dark_web_decochee(self):
        with mock.patch.object(interface_combos.presence, "etat", return_value={}), \
                mock.patch.object(darkweb, "tor_disponible", return_value=False):
            page = interface_combos.page()
        carte = page[page.index("id=\"combo-fuites\""):]
        carte = carte[:carte.index("</form>")]
        self.assertIn("name='darkweb'", carte)
        self.assertNotIn("checked", carte)
        self.assertIn(darkweb.PHRASE.replace("'", "&#x27;"), carte)
        self.assertIn("Tor n&#x27;est pas lancé", carte)

    def test_lancement_dark_web_note_au_journal(self):
        lances = []

        def faux(nom, cible, propre_ok=False, suivi=None):
            lances.append((nom, propre_ok))
            sortie = {"Have I Been Pwned": HIBP_DOMAINE, "Darkdump (dark web)": DARKDUMP,
                      "Robin (dark web)": ROBIN}.get(nom, "")
            return {"lance": True, "code": 0, "sortie": sortie, "outil": nom,
                    "explication": ["ok"], "traduction": "résumé", "commande": nom}
        with tempfile.TemporaryDirectory() as journal, \
                mock.patch.object(lancer_seul, "lancer", side_effect=faux), \
                mock.patch.object(darkweb, "tor_disponible", return_value=True):
            ident = interface_combos.lancer(
                f"combo=fuites&cible={DOMAINE}&accord=oui&darkweb=oui", None, journal)
            for _ in range(100):
                if interface_combos.LANCEMENTS[ident]["etat"] == "fini":
                    break
                time.sleep(0.05)
            page = interface_combos.page_resultat(ident)
            with open(os.path.join(journal, "lancements.jsonl"), encoding="utf-8") as f:
                notes = [json.loads(l) for l in f if l.strip()]
        self.assertEqual([n for n, _ in lances],
                         ["Have I Been Pwned", "theHarvester", "Robin (dark web)",
                          "Darkdump (dark web)"])
        self.assertTrue(all(ok for n, ok in lances if n in DARKWEB))
        self.assertTrue(any(n.get("dark_web") == "demandé" for n in notes))
        self.assertTrue(any(n.get("autorisation") == "accord écrit (case cochée)"
                            for n in notes))
        self.assertIn("Source : dark web (Robin/Darkdump)", page)
        self.assertIn("Vos données ont-elles fuité ?", page)


class PresenceOutilsCombos(unittest.TestCase):
    """08/12/2026 : sur la VM, l'onglet Combos disait « pas installé » pour Have I Been
    Pwned, Vigie e-mails, Robin et Darkdump : ils n'étaient pas dans presence.etat()."""

    def test_controles_de_vigie_toujours_la(self):
        from vigie import presence
        with mock.patch.object(darkweb, "dossier_robin", return_value=""), \
                mock.patch.object(darkweb, "commande_darkdump", return_value=""):
            etats = presence.etat_internes()
        self.assertTrue(etats["Vigie e-mails"])
        self.assertTrue(etats["Have I Been Pwned"])
        self.assertTrue(etats["Have I Been Pwned (adresse)"])
        self.assertFalse(etats["Robin (dark web)"])
        self.assertFalse(etats["Darkdump (dark web)"])

    def test_robin_trouve_sur_le_disque_des_outils(self):
        # Pendant l'interface, VIGIE_OUTILS_RACINE n'existe pas : Robin posé dans
        # /opt/vigie-outils (« --dest ») doit quand même être trouvé.
        with tempfile.TemporaryDirectory() as d:
            robin = os.path.join(d, "Robin")
            os.makedirs(os.path.join(robin, "vigie-venv", "bin"))
            open(os.path.join(robin, "pipeline.py"), "w").close()
            open(os.path.join(robin, "vigie-venv", "bin", "python"), "w").close()
            env = {k: v for k, v in os.environ.items()
                   if k not in ("VIGIE_ROBIN", "VIGIE_OUTILS_RACINE")}
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(darkweb, "_racines", return_value=["/nulle-part", d]):
                self.assertEqual(darkweb.dossier_robin(), robin)

    def test_robin_sans_python_a_part_pas_installe(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "pipeline.py"), "w").close()
            with mock.patch.dict(os.environ, {"VIGIE_ROBIN": d}), \
                    mock.patch.object(darkweb, "_racines", return_value=[]):
                self.assertEqual(darkweb.dossier_robin(), "")

    def test_modele_conseille_prefere(self):
        reponse = mock.MagicMock()
        reponse.__enter__.return_value.read.return_value = json.dumps(
            {"models": [{"name": "mistral:7b"}, {"name": darkweb.MODELE_CONSEILLE}]}).encode()
        from vigie import cles_ia
        with mock.patch.dict(os.environ, {"ROBIN_MODEL": ""}), \
                mock.patch.object(cles_ia, "lire", return_value=None), \
                mock.patch("urllib.request.urlopen", return_value=reponse):
            self.assertEqual(darkweb.modele_ollama(), darkweb.MODELE_CONSEILLE)

    def test_badges_de_la_carte(self):
        from vigie import interface_combos, fuites
        etats = {"Robin (dark web)": True, "Darkdump (dark web)": False}
        with mock.patch.object(fuites, "resume", return_value={"presente": False}), \
                mock.patch.object(darkweb, "modele_ollama", return_value=""):
            self.assertIn("fourni avec Vigie", interface_combos._badge("Have I Been Pwned", etats))
            hibp = interface_combos._badge("Have I Been Pwned (adresse)", etats)
            self.assertIn("fourni avec Vigie", hibp)
            self.assertIn("sans clé payante", hibp)
            self.assertIn("fourni avec Vigie", interface_combos._badge("Vigie e-mails", etats))
            robin = interface_combos._badge("Robin (dark web)", etats)
            self.assertIn("installé", robin)
            self.assertIn("Ollama", robin)
            self.assertIn("pas installé",
                          interface_combos._badge("Darkdump (dark web)", etats))


if __name__ == "__main__":
    unittest.main()
